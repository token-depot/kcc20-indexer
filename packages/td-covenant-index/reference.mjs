// The pinned Argent PublicMint KCC20 holder (also used by kUSDT).
// The caller supplies accepted bodies, authentic outpoints and network context.
// Only ordinary transfers are interpreted here, never issuer or signing rights.
import {createHash} from 'node:crypto';
import {hex, readKccInvocation, readKccPushes} from '../programs/kcc20-program-reader.mjs';

const digest = 'b5f93220b005f39ece92347f5226b2dd4b2f8f8c65b38b359c95133fdcf1c41e';
const widths = [8,32,1,1,32,32];
const zero = '00'.repeat(32);
const max = (1n << 63n) - 1n;
const hash = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const carrier = s => typeof s === 'string' && /^[1-9][0-9]{0,19}$/.test(s) && BigInt(s) < (1n << 64n);
const position = n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
function check(ok) { if (!ok) throw Error('Unsupported reference transfer'); }

function holder(fields) {
  check(fields.length === 6 && widths.every((width,i) => fields[i].length === width));
  const [amount,owner,scheme,borrow,guard,extension] = fields;
  const value = Buffer.from(amount).readBigUInt64LE();
  // A borrowed cell needs additional guard state beyond this reader's records.
  check(value <= max && scheme[0] <= 4 && borrow[0] === 0 && hex(guard) === zero);
  return {role:'holder', ownerHex:hex(owner), ownerScheme:scheme[0],
    extensionCommitmentHex:hex(extension), amountRaw:String(value)};
}

// Check authorization shape only. Signature execution belongs to consensus.
function authorize(state, witness, prior, spent) {
  if (state.ownerScheme === 0) {
    check(witness.length === 65 && witness[64] === 1);
  } else if (state.ownerScheme === 3) {
    const i = witness[0];
    check(witness.length === 1 && i < prior.length &&
      (prior[i] ?? spent?.[i])?.scriptPublicKey === '0000aa20'+state.ownerHex+'87');
  } else if (state.ownerScheme === 4) {
    check(witness.length === 0 && prior.some(p => p?.cid === state.ownerHex));
  } else {
    // P2PKH requires a separately qualified unkeyed BLAKE3 implementation.
    check(false);
  }
}

/** Bytes are inert data. The pin fixes template, state descriptor, tags and 3/3 bounds. */
export function createReferenceDecoder(k, bytes) {
  if (typeof k?.payToScriptHashScript !== 'function' || !(bytes instanceof Uint8Array) ||
      bytes.length !== 114694) throw Error('Invalid reference artifact');
  const copy = Buffer.from(bytes);
  if (createHash('sha256').update(copy).digest('hex') !== digest) throw Error('Invalid reference artifact');
  const {compiled,entries} = JSON.parse(copy.toString('utf8')).sil_abi.contracts.KCC20;
  const code = Buffer.from(compiled.bytecode), template = Buffer.from(compiled.template_hash);
  const {offset,len} = compiled.state_span;
  const prefix = code.subarray(0,offset), suffix = code.subarray(offset+len);

  function program(fields) {
    return Buffer.concat([prefix,...[template,...fields].flatMap(b => [Buffer.of(b.length),b]),suffix]);
  }
  function lock(redeem) {
    const spk = k.payToScriptHashScript(redeem);
    try {
      check(spk.version === 0 && /^aa20[0-9a-f]{64}87$/.test(spk.script));
      return '0000'+spk.script;
    } finally { spk.free(); }
  }
  function group(tx, prior, cid, inputs) {
    const indices = [];
    tx.outputs.forEach((o,i) => {
      if (o.covenant?.covenantId !== cid) return;
      check(inputs.includes(o.covenant.authorizingInput) && carrier(o.value));
      indices.push(i);
    });
    check(inputs.length <= 3 && indices.length >= 1 && indices.length <= 3);
    let columns, extension, total = 0n;
    for (const i of inputs) {
      const previous = prior[i], script = tx.inputs[i].signatureScript;
      check(typeof script === 'string' && script.length <= 16384);
      const {redeem,tag,args} = readKccInvocation(script);
      check(redeem.length === code.length);
      const fields = readKccPushes(redeem.subarray(offset,offset+len),'state',7).slice(1);
      const state = holder(fields);
      check(program(fields).equals(redeem) && lock(redeem) === previous.scriptPublicKey);
      for (const [name,value] of Object.entries(state)) {
        if (previous[name] != null) check(previous[name] === value);
      }
      if (i === inputs[0]) {
        check(tag === entries.transfer.dispatch_tag && args.length === 7 &&
          widths.every((w,j) => args[j].length === w*indices.length) && args[6][0] === 0);
        columns = args.slice(0,6);
        extension = state.extensionCommitmentHex;
        authorize(state,args[6].subarray(1),prior,tx.spent);
      } else {
        check(tag === entries.transfer_delegator.dispatch_tag && args.length === 1);
        authorize(state,args[0],prior,tx.spent);
      }
      check(state.extensionCommitmentHex === extension);
      total += BigInt(state.amountRaw);
    }
    check(total <= max);
    const rows = indices.map((index,i) => {
      const fields = columns.map((b,j) => b.subarray(i*widths[j],(i+1)*widths[j]));
      const state = holder(fields);
      const {scriptPublicKey,value} = tx.outputs[index];
      check(state.extensionCommitmentHex === extension && lock(program(fields)) === scriptPublicKey);
      total -= BigInt(state.amountRaw);
      return {transactionId:tx.id,index,cid,scriptPublicKey,value,...state,kind:'transfer'};
    });
    check(total === 0n);
    return rows;
  }

  function decode(tx,prior) {
    const groups = new Map(), seen = new Set();
    try {
      check(tx.version === 1 && hash(tx.id) && Array.isArray(prior) && Array.isArray(tx.inputs) &&
        tx.inputs.length === prior.length && prior.length <= 64 && Array.isArray(tx.outputs) &&
        tx.outputs.length <= 64 && (tx.spent == null ||
          (Array.isArray(tx.spent) && tx.spent.length === prior.length)));
      for (const [i,input] of tx.inputs.entries()) {
        const point = input.transactionId+':'+input.index;
        check(hash(input.transactionId) && position(input.index) && !seen.has(point));
        seen.add(point);
        const previous = prior[i], spent = tx.spent?.[i];
        if (!previous) {
          check(spent?.covenantId == null);
          continue;
        }
        const {cid,scriptPublicKey,value} = previous;
        check(hash(cid) && previous.transactionId === input.transactionId &&
          previous.index === input.index && carrier(value) && (!spent ||
            (spent.covenantId === cid && spent.scriptPublicKey === scriptPublicKey && spent.value === value)));
        if (!groups.has(cid)) groups.set(cid,[]);
        groups.get(cid).push(i);
      }
    } catch { return []; }
    const rows = [];
    for (const [cid,inputs] of groups) {
      try { rows.push(...group(tx,prior,cid,inputs)); }
      catch { /* One unsupported family cannot displace an independent transfer. */ }
    }
    return rows.sort((a,b) => a.index-b.index);
  }

  // Read a revealed launch cell only from its accepted spend. The hash,
  // complete reference program and transfer entry must all agree.
  decode.revealedHolder = (input,scriptPublicKey) => {
    try {
      check(typeof input.signatureScript==='string' && input.signatureScript.length<=16384);
      const {redeem,tag}=readKccInvocation(input.signatureScript);
      check(tag===entries.transfer.dispatch_tag || tag===entries.transfer_delegator.dispatch_tag);
      check(redeem.length===code.length && lock(redeem)===scriptPublicKey);
      const fields=readKccPushes(redeem.subarray(offset,offset+len),'state',7).slice(1);
      check(program(fields).equals(redeem));
      return holder(fields);
    } catch { return null; }
  };
  decode.verifyOutput = record => {
    try {
      const {cid,role,ownerHex,ownerScheme,extensionCommitmentHex,amountRaw,scriptPublicKey} = record;
      check(hash(cid) && role === 'holder' && hash(ownerHex) && hash(extensionCommitmentHex) &&
        position(ownerScheme) && ownerScheme <= 4 && typeof amountRaw === 'string' &&
        /^(0|[1-9][0-9]{0,18})$/.test(amountRaw) && BigInt(amountRaw) <= max);
      const raw = Buffer.alloc(8);
      raw.writeBigUInt64LE(BigInt(amountRaw));
      return lock(program([raw,Buffer.from(ownerHex,'hex'),Buffer.of(ownerScheme),
        Buffer.of(0),Buffer.alloc(32),Buffer.from(extensionCommitmentHex,'hex')])) === scriptPublicKey;
    } catch { return false; }
  };
  // The kUSDT issuer also hands off ordinary holder cells. Authenticate
  // the exact output program independently. This does not classify the
  // issuer's allowance, collateral or any change to aggregate supply.
  decode.kusdtAllocation=(tx,prior)=>{
    try{
      const cid='50b3477e7368d0c5bfbd64483b4607350ec411377972f33e40b2d4b6d1513fd3';
      const old=prior[0],entry=tx.inputs[0],o=tx.outputs[1];
      check(tx.version===1&&hash(tx.id)&&entry.index===0&&old?.cid===cid&&
        entry.transactionId===old.transactionId&&old.index===0&&entry.signatureScript.length<=32768&&
        tx.outputs[0].covenant?.covenantId===cid&&tx.outputs[0].covenant.authorizingInput===0&&
        o.covenant?.covenantId===cid&&o.covenant.authorizingInput===0&&carrier(o.value)&&
        tx.outputs.filter(x=>x.covenant?.covenantId===cid).length===2);
      const fields=readKccPushes(Buffer.from(entry.signatureScript,'hex'),'arguments',16);
      check(fields.length===16&&hex(fields[14])==='d6ab264c'&&fields[15].length===8499&&
        lock(fields[15])===old.scriptPublicKey&&prefix.equals(fields[12])&&suffix.equals(fields[13]));
      const state=holder(fields.slice(3,9));
      const row={transactionId:tx.id,index:1,cid,scriptPublicKey:o.scriptPublicKey,value:o.value,...state,kind:'allocation'};
      check(state.extensionCommitmentHex===zero&&state.amountRaw!=='0'&&decode.verifyOutput(row));
      return [row];
    }catch{return []}
  };
  return decode;
}
