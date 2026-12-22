// Public OMA Final v1 transitions only. The caller authenticates the ordered
// accepted bodies (including witnesses), network, spent outpoints and genesis
// bindings. This is neither a VM nor a statement that a holder is still live.
import {createHash} from 'node:crypto';
import {hex, readKccPushes} from '../programs/kcc20-program-reader.mjs';

const artifactPin = 'cfc59381ae12eb1b87b0309cc3fa6946be5c312ddd2b80555559a8dd4b7d5db9';
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const max = (1n << 63n) - 1n;
const widths = [8,32,1,1,32,32];
const zero = '00'.repeat(32);

function check(ok, code) {
  if (!ok) throw new Error(code);
}

function pushes(text) {
  check(typeof text === 'string' && text.length <= 131072 && text.length % 2 === 0 &&
    /^[0-9a-f]+$/.test(text), 'witness-encoding');
  return readKccPushes(Buffer.from(text,'hex'),'arguments',11).map(b => Buffer.from(b));
}

function signature(b) {
  check(b.length === 65 && b[64] === 1, 'signature-shape');
}

// Issue and Burn use minimal positive ScriptNums, unlike the 8-byte states.
function quantity(b) {
  check(b.length && b.length <= 8 && !(b.at(-1) & 128) &&
    (b.at(-1) || (b.length > 1 && (b.at(-2) & 128))), 'quantity');
  let n = 0n;
  for (let i=b.length-1; i>=0; i--) n = (n << 8n) + BigInt(b[i]);
  return n;
}

function fixed(raw) {
  check(typeof raw === 'string' && /^(0|[1-9][0-9]{0,18})$/.test(raw) && BigInt(raw) <= max, 'amount');
  const result = Buffer.alloc(8);
  result.writeBigUInt64LE(BigInt(raw));
  return result;
}

const positive = value => typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) &&
  BigInt(value) < 1n << 64n;
const key = value => Buffer.from(value,'hex');
const native = owner => '000020'+owner+'ac';

function holder([amount,owner,scheme,borrow,guard,extension]) {
  check([amount,owner,scheme,borrow,guard,extension].every((b,i) => b.length === widths[i]) &&
    borrow[0] === 0 && hex(guard) === zero, 'holder-state');
  return {role:'holder',ownerHex:hex(owner),amountRaw:String(amount.readBigUInt64LE()),
    ownerScheme:scheme[0],extensionCommitmentHex:hex(extension)};
}

function template({bytecode,state_span:span}) {
  const bytes = Buffer.from(bytecode);
  return {prefix:bytes.subarray(0,span.offset),suffix:bytes.subarray(span.offset+span.len),
    start:span.offset,end:span.offset+span.len,size:bytes.length};
}

export function createOmaDecoder(k,artifactBytes) {
  check(typeof k?.payToScriptHashScript === 'function' && artifactBytes instanceof Uint8Array &&
    artifactBytes.byteLength === 195797, 'oma-artifact');
  const bytes = Buffer.from(artifactBytes);
  check(createHash('sha256').update(bytes).digest('hex') === artifactPin, 'oma-artifact');
  const {KCC20,IssuerMinter} = JSON.parse(bytes.toString('utf8')).sil_abi.contracts;
  const tokenHash = Buffer.from(KCC20.compiled.template_hash);
  const programs = {holder:template(KCC20.compiled),minter:template(IssuerMinter.compiled)};
  const tags = new Map([
    [KCC20.entries.transfer.dispatch_tag,'transfer'],
    [KCC20.entries.burn.dispatch_tag,'burn'],
    [IssuerMinter.entries.mint.dispatch_tag,'issue'],
    [IssuerMinter.entries.rotate_owner.dispatch_tag,'chown'],
  ]);

  function lock(redeem) {
    const script = k.payToScriptHashScript(redeem);
    try {
      check(script.version === 0 && /^aa20[0-9a-f]{64}87$/.test(script.script), 'p2sh');
      return '0000'+script.script;
    } finally { script.free(); }
  }

  // A script-controlled holder points to a separate authority input. It
  // may carry a long PQ witness. Commit to its last pushed redeem script,
  // without interpreting its policy or granting a public-key balance.
  function authorityLock(text) {
    check(typeof text === 'string' && text.length <= 524288 && text.length%2===0 &&
      /^[0-9a-f]+$/.test(text),'authority-encoding');
    const b = Buffer.from(text,'hex');
    let count=0, last;
    for (let i=0; i<b.length;) {
      check(++count<=256,'authority-arguments');
      const start=i, op=b[i++];
      let n=0;
      if (op<76) n=op;
      else if (op<=78) {
        const size=1<<(op-76);
        check(i+size<=b.length,'authority-length');
        n=b.readUIntLE(i,size);
        i+=size;
      }
      check(i+n<=b.length,'authority-push');
      i+=n;
      [last]=readKccPushes(b.subarray(start,i),'arguments',1);
    }
    check(last?.length,'authority-program');
    return lock(last);
  }

  // Recompile from the pinned template for both revealed and created cells.
  function program(s) {
    check(hash(s.ownerHex) && s.ownerHex !== zero && hash(s.extensionCommitmentHex), 'state-identifiers');
    const owner = key(s.ownerHex), extension = key(s.extensionCommitmentHex);
    let fields;
    if (s.role === 'minter') {
      const cap = fixed(s.maxSupplyRaw), remaining = fixed(s.remainingRaw);
      check(s.amountRaw === '0' && s.ownerScheme === 0 && s.maxSupplyRaw !== '0' &&
        BigInt(s.remainingRaw) <= BigInt(s.maxSupplyRaw), 'allowance');
      fields = [tokenHash,cap,remaining,owner,extension];
    } else {
      check(s.role === 'holder' && s.amountRaw !== '0' && [0,3].includes(s.ownerScheme), 'holder');
      fields = [tokenHash,fixed(s.amountRaw),owner,Buffer.of(s.ownerScheme),Buffer.of(0),Buffer.alloc(32),extension];
    }
    const {prefix,suffix} = programs[s.role];
    return Buffer.concat([prefix,...fields.flatMap(b => [Buffer.of(b.length),b]),suffix]);
  }

  function reveal(redeem,role,input,previous,spent) {
    const t = programs[role];
    check(redeem.length === t.size && hash(previous.cid) &&
      input.transactionId === previous.transactionId && input.index === previous.index, 'previous-output');
    const fields = readKccPushes(redeem.subarray(t.start,t.end),'state',7).map(b => Buffer.from(b));
    check(fields.length === (role === 'holder' ? 7 : 5), 'program-state');
    const state = role === 'holder' ? holder(fields.slice(1)) : {
      role,ownerHex:hex(fields[3]),ownerScheme:0,amountRaw:'0',extensionCommitmentHex:hex(fields[4]),
      maxSupplyRaw:String(fields[1].readBigUInt64LE()),remainingRaw:String(fields[2].readBigUInt64LE()),
    };
    check(program(state).equals(redeem) && lock(redeem) === previous.scriptPublicKey, 'previous-commitment');
    const opaque = previous.role !== 'holder' && previous.role !== 'minter';
    if (opaque && previous.genesis === true) {
      check(input.index === (role === 'minter' ? 0 : 1) && state.ownerScheme === 0, 'genesis-role');
    } else if (opaque) {
      check(previous.verifiedInput === true && spent?.covenantId === previous.cid &&
        spent.scriptPublicKey === previous.scriptPublicKey && positive(previous.value) &&
        spent.value === previous.value, 'missing-lineage');
    }
    for (const [field,value] of Object.entries(state)) {
      if (opaque && (field === 'role' || previous[field] == null)) continue;
      check(previous[field] === value, 'prior-state-conflict');
    }
    return {state,opaque};
  }

  function inspect(tx,prior) {
    check(tx.version === 1 && hash(tx.id) && Array.isArray(tx.inputs) && Array.isArray(tx.outputs) &&
      tx.inputs.length === prior.length && prior.length <= 16 && tx.outputs.length <= 16, 'transaction-shape');
    const cid = prior[0]?.cid;
    check(hash(cid), 'missing-leader');
    const seen = new Set();
    const calls = [];
    const recovered = [];
    let kind,authority=-1;
    for (const [i,input] of tx.inputs.entries()) {
      const point = input.transactionId+':'+input.index;
      check(hash(input.transactionId) && Number.isInteger(input.index) && input.index >= 0 &&
        input.index <= 0xffffffff && !seen.has(point), 'input-point');
      seen.add(point);
      const previous = prior[i];
      if (i===authority) {
        const expected = '0000aa20'+calls[0].state.ownerHex+'87';
        const spent = tx.spent?.[i];
        check((spent || previous) && (!spent || spent.covenantId!==cid && spent.scriptPublicKey===expected) &&
          (!previous || previous.cid!==cid && previous.scriptPublicKey===expected &&
            previous.transactionId===input.transactionId && previous.index===input.index) &&
          authorityLock(input.signatureScript)===expected,'script-authority');
        continue;
      }
      if (previous == null) continue;
      check(i === calls.length && i < 8 && previous.cid === cid, 'mixed-inputs');
      const args = pushes(input.signatureScript);
      const redeem = args.pop(), tag = args.pop();
      check(tag?.length === 4, 'entrypoint');
      if (i === 0) {
        kind = tags.get(hex(tag));
        check(kind && args.length === {transfer:7,burn:8,issue:9,chown:2}[kind], 'entrypoint');
      } else {
        check(['transfer','burn'].includes(kind) && hex(tag) === KCC20.entries.transfer_delegator.dispatch_tag &&
          args.length === 1, 'delegator');
        signature(args[0]);
      }
      const role = ['issue','chown'].includes(kind) ? 'minter' : 'holder';
      const {state,opaque} = reveal(redeem,role,input,previous,tx.spent?.[i]);
      if (i===0 && kind==='transfer' && state.ownerScheme===3) {
        check(args[6].length===2 && args[6][1]===1 && prior.length>=2,'authority-selector');
        authority=1;
      }
      if (opaque) recovered.push({...state,cid,inputIndex:i,transactionId:input.transactionId,index:input.index,
        scriptPublicKey:previous.scriptPublicKey,value:previous.value,kind:previous.genesis?'deploy':'reveal'});
      calls.push({state,args});
    }
    const {state:source,args} = calls[0];
    const {ownerHex,extensionCommitmentHex} = source;
    const indices = [];
    tx.outputs.forEach((o,index) => {
      check(positive(o.value), 'carrier');
      if (o.covenant == null) return;
      // An OMA vault deposit can also create a separate covenant from a
      // native funding input. It is not part of the token successor group.
      const {covenantId,authorizingInput} = o.covenant;
      if (authority===authorizingInput && authority>=0 && hash(covenantId) && covenantId!==cid &&
        covenantId===(prior[authority]?.cid ?? tx.spent?.[authority]?.covenantId)) return;
      if (kind === 'transfer' && hash(covenantId) && covenantId !== cid &&
        Number.isInteger(authorizingInput) && authorizingInput >= calls.length &&
        authorizingInput < prior.length) {
        const {transactionId,index:sourceIndex} = tx.inputs[authorizingInput];
        const claimed = k.covenantId({transactionId,index:sourceIndex},
          [{index,output:{value:BigInt(o.value),scriptPublicKey:o.scriptPublicKey}}]);
        try { check(claimed.toString() === covenantId, 'unmatched-companion'); }
        finally { claimed.free(); }
        return;
      }
      check(o.covenant.covenantId === cid && o.covenant.authorizingInput === 0, 'output-binding');
      indices.push(index);
    });
    const rows = [];
    function emit(index,state) {
      const {value,scriptPublicKey} = tx.outputs[index];
      check(state.extensionCommitmentHex === extensionCommitmentHex &&
        lock(program(state)) === scriptPublicKey, 'successor-commitment');
      rows.push({...state,cid,index,kind,transactionId:tx.id,value,scriptPublicKey});
    }

    if (source.role === 'minter') {
      const size = kind === 'issue' ? 2 : 1;
      check(tx.payload === '' && tx.inputs[0].index === 0 && prior.length >= 2 && prior.length <= 9 &&
        tx.inputs.slice(1).every(i => /^41[0-9a-f]{128}01$/.test(i.signatureScript)) &&
        tx.outputs.length === size+1 && indices.length === size && indices.every((n,i) => n === i) &&
        tx.outputs.at(-1).scriptPublicKey === native(ownerHex) && tx.outputs[0].value === prior[0].value,
        'issuer-shape');
      signature(args[0]);
      if (kind === 'chown') {
        const nextOwner = hex(args[1]);
        check(nextOwner !== ownerHex, 'unchanged-controller');
        emit(0,{...source,ownerHex:nextOwner});
      } else {
        const amount = quantity(args[1]), remaining = BigInt(source.remainingRaw)-amount;
        check(remaining >= 0n && hex(args[3]) === '00' && args[7].equals(programs.holder.prefix) &&
          args[8].equals(programs.holder.suffix), 'mint-witness');
        emit(0,{...source,remainingRaw:String(remaining)});
        emit(1,holder([fixed(String(amount)),...args.slice(2,7)]));
      }
    } else {
      const burning = kind === 'burn';
      check(calls.every(({state}) => state.extensionCommitmentHex === extensionCommitmentHex &&
        state.ownerHex === ownerHex && state.ownerScheme === source.ownerScheme), 'mixed-holders');
      if (burning) {
        check(source.ownerScheme === 0 && calls.length <= 5 && indices.length <= 1 &&
          (!indices.length || indices[0] === 0) && tx.outputs.length === indices.length+1 &&
          tx.outputs.at(-1).scriptPublicKey === native(ownerHex) && tx.payload === '', 'burn-shape');
        signature(args[7]);
      } else {
        check(indices.length >= 1 && indices.length <= 8 && args[6][0] === 0, 'transfer-shape');
        if (source.ownerScheme === 0) signature(args[6].subarray(1));
        else check(calls.length===1 && authority===1,'script-authority');
      }
      for (let i=calls.length; i<prior.length; i++) {
        if (i !== authority) check(/^41[0-9a-f]{128}01$/.test(tx.inputs[i].signatureScript), 'unknown-input');
      }
      check(widths.every((width,j) => args[j].length === width*indices.length), 'output-columns');
      const total = calls.reduce((n,{state}) => n + BigInt(state.amountRaw),0n);
      const destroyed = burning ? quantity(args[6]) : 0n;
      let allocated = 0n;
      indices.forEach((index,i) => {
        const state = holder(widths.map((w,j) => args[j].subarray(i*w,(i+1)*w)));
        if (burning) check(state.ownerHex === ownerHex && state.ownerScheme === 0, 'burn-remainder');
        emit(index,state);
        allocated += BigInt(state.amountRaw);
      });
      check(total <= max && total === allocated + destroyed, 'conservation');
      if (burning) Object.assign(rows,{burnRaw:String(destroyed),burnCid:cid});
    }
    return Object.assign(rows,{recovered,issues:[]});
  }

  // The personal pass writer appends a single holder input to Deploy or
  // Issue. Check absolute bindings before projecting either group for the
  // ordinary decoder. A pass-shaped burn never grants access here.
  function pairedBurn(tx,prior) {
    const last = prior.length-1, pass = prior[last], family = tx.outputs[0].covenant.covenantId;
    const change = tx.outputs.at(-1), possible = tx.outputs.at(-2);
    const partial = possible.covenant?.covenantId===pass.cid;
    const main = tx.outputs.slice(0,partial ? -2 : -1);
    check(last<=9 && hash(family) && main.length>=1 && main.length<=2 &&
      main.every(o=>o.covenant?.covenantId===family && o.covenant.authorizingInput===0 &&
        /^0000aa20[0-9a-f]{64}87$/.test(o.scriptPublicKey) && positive(o.value)) &&
      change.covenant==null && (!partial || possible.covenant.authorizingInput===last &&
        possible.value===pass.value), 'paired-bindings');
    const rows = [];
    const recovered = [];
    if (prior[0]) {
      const action = inspect({...tx,inputs:tx.inputs.slice(0,last),outputs:[...main,change]},
        prior.slice(0,last));
      check(action.length===2 && action[0].kind==='issue' && action[0].cid===family,'paired-issue');
      rows.push(...action);
      recovered.push(...action.recovered);
    } else {
      check(last<=8 && prior.slice(0,last).every(p=>p==null) &&
        tx.inputs.slice(0,last).every(i=>/^41[0-9a-f]{128}01$/.test(i.signatureScript)) &&
        !tx.spent?.slice(0,last).some(o=>o?.covenantId),'paired-funding');
      const {transactionId,index} = tx.inputs[0];
      const expected = k.covenantId({transactionId,index},main.map((o,index)=>({
        index,output:{value:BigInt(o.value),scriptPublicKey:o.scriptPublicKey},
      })));
      try { check(expected.toString()===family,'paired-genesis'); } finally { expected.free(); }
      // Naked deployment commitments alone cannot establish a minter or cap.
    }
    const outputs = partial ? [{...possible,covenant:{covenantId:pass.cid,authorizingInput:0}},change] : [change];
    const result = inspect({...tx,inputs:[tx.inputs[last]],spent:[tx.spent?.[last]],outputs},[pass]);
    check(result.burnCid===pass.cid && result.burnRaw==='1','paired-burn');
    if (partial) rows.push({...result[0],index:main.length});
    recovered.push(...result.recovered.map(r=>({...r,inputIndex:last})));
    return Object.assign(rows,{burnCid:pass.cid,burnRaw:result.burnRaw,recovered,issues:[]});
  }

  function decode(tx,prior) {
    const empty = issues => Object.assign([],{issues,recovered:[]});
    // A bare genesis script hash provides no decodable owner, amount or cap.
    if (!Array.isArray(prior) || !prior.some(Boolean)) return empty([]);
    try {
      const first = tx.outputs?.[0]?.covenant?.covenantId, last = prior.at(-1)?.cid;
      if (prior.length>1 && hash(last) && hash(first) && first!==last && tx.payload==='') {
        check(tx.inputs.length===prior.length &&
          new Set(tx.inputs.map(i=>i.transactionId+':'+i.index)).size===prior.length,'paired-inputs');
        return pairedBurn(tx,prior);
      }
      return inspect(tx,prior);
    }
    catch (error) { return empty([error.message]); }
  }
  decode.verifyOutput = record => {
    try { return hash(record.cid) && lock(program(record)) === record.scriptPublicKey; }
    catch { return false; }
  };
  return decode;
}
