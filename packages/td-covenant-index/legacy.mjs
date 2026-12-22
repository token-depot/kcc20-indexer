// Read-only projection for the July Mainnet distribution program. The 46-byte
// state alone identifies nothing. Verify both code commitments, both input
// scripts, exact outpoints and every bound resulting script. Witness execution
// and membership must already be established by the acquisition layer.
import {createHash} from 'node:crypto';
import {readKccPushes} from '../programs/kcc20-program-reader.mjs';
import {k,check,hash,genesis} from './sdk.mjs';

export const july=Object.freeze({
  issuer:'8b48ef1fe02da86597f92412ec89df258997929b1d8d5262a44fa6f90550fa3e',
  creator:'cd6513c9decefdf0194ac6bb9517a46f664093f643759c992f3238744519452f',
  cid:'8ad3cb71542025170664ad463e60dc4b368bbbdfbe21b4839ef72108afef6478',
  launch:'5c38737ac168b545c0f7c09829bc763424eab05f7321273ccbf536f7c1ea7734',
  issuerCode:'b66db22f43174e5f892c3d2feb08aa75407de3b942e4ec093eae5db04055f5d3',
  tokenCode:'7d6911cbad3783cfe279436d9c012031e722ec76de05fd92cbd9609157495a2a',
});
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const check46=ok=>check(ok,'unverified legacy program');
const ZERO='00'.repeat(32);
const fixed=n=>{const b=Buffer.alloc(8);b.writeBigUInt64LE(n);return b};
const amount=b=>{check46(b.length===8&&b.readBigInt64LE()>=0n);return b.readBigUInt64LE()};
function number(b){
  check46(b.length<=8&&(!b.length||(!(b.at(-1)&128)&&(b.at(-1)!==0||b.length>1&&(b.at(-2)&128)))));
  const raw=Buffer.alloc(8);b.copy(raw);return amount(raw);
}
function lock(script) {
  const s=k.payToScriptHashScript(script);
  try{check46(s.version===0);return '0000'+s.script}finally{s.free()}
}
function program(args,suffix){
  return Buffer.concat([Buffer.of(107),...args.flatMap(b=>[Buffer.of(b.length),b]),suffix]);
}
function cell(tx,index,cid,auth,script) {
  const o=tx.outputs[index];
  check46(o?.covenant?.covenantId===cid&&o.covenant.authorizingInput===auth&&
    /^[1-9][0-9]{0,19}$/.test(o.value)&&BigInt(o.value)<1n<<64n&&o.scriptPublicKey===lock(script));
  return {index,cid,transactionId:tx.id,scriptPublicKey:o.scriptPublicKey,value:o.value};
}
function reveal(tx,prior,i,cid,issuer){
  const p=prior[i],input=tx.inputs[i],spent=tx.spent?.[i];
  check46(p?.cid===cid&&input.transactionId===p.transactionId&&input.index===p.index&&
    typeof input.signatureScript==='string'&&input.signatureScript.length<=32768&&
    /^(?:[0-9a-f]{2})+$/.test(input.signatureScript)&&
    (!spent||spent.scriptPublicKey===p.scriptPublicKey&&spent.value===p.value&&
      (spent.covenantId===cid||spent.covenantId==null&&tx.archiveEvidence==='kaspa-rest')));
  const a=readKccPushes(Buffer.from(input.signatureScript,'hex'),'arguments',20).map(v=>Buffer.from(v)),r=a.pop();
  const offset=issuer?54:47;
  check46(r?.length===(issuer?10311:1568)&&r[0]===107&&
    sha(r.subarray(offset))===(issuer?july.issuerCode:july.tokenCode)&&lock(r)===p.scriptPublicKey);
  const f=readKccPushes(r.subarray(1,offset),'state',4);
  check46(f.length===4&&f[0].length===32&&f[1].length===(issuer?8:1)&&f[2].length===8&&f[3].length===1);
  return {a,r,f};
}
function holder(tx,i,owner,scheme,n,suffix,kind,linked){
  const script=program([owner,Buffer.of(scheme),fixed(n),Buffer.of(0)],suffix);
  return {...cell(tx,i,july.cid,0,script),role:'holder',profile:'kcc20-46',kind,
    amountRaw:n.toString(),ownerHex:owner.toString('hex'),ownerScheme:scheme,
    ...(linked?{issuerCid:july.issuer}:{} )};
}
function controller(tx,prior,origin){
  const i=origin?0:1;
  const {a,r,f}=reveal(tx,prior,i,july.issuer,true);
  check46(a.length===(origin?6:14)&&a[0].toString('hex')===july.cid&&a[3].equals(Buffer.of(1))&&
    a[4].length===65&&a[4][64]===1&&a.at(-1).equals(origin?Buffer.alloc(0):Buffer.of(1)));
  const before=amount(f[1]),serial=amount(f[2]),issued=number(a[1]),next=number(a[2]);
  check46(f[0].toString('hex')===(origin?ZERO:july.cid)&&f[3][0]===(origin?0:1));
  if(origin)check46(before===0n&&serial===0n&&issued===0n&&next===0n);
  else check46(next===serial+1n&&issued>before);
  const script=program([a[0],fixed(issued),fixed(next),a[3]],r.subarray(54));
  cell(tx,i+1,july.issuer,i,script);
  return {args:a,delta:issued-before,suffix:r.subarray(340,340+1521)};
}
// The creator distributes an already-created reserve. Never treat each
// distribution as a new issue, or a final unrecognized spend as a burn.
export function decodeLegacy(tx,prior){
  if(tx?.version!==1||!hash(tx.id)||!Array.isArray(prior)||prior.length!==tx.inputs?.length)return [];
  try{
    if(tx.id===july.launch){
      check46(tx.inputs[0].transactionId===july.creator&&tx.inputs[0].index===0&&prior[0]?.genesis&&
        genesis(tx,july.cid)&&!genesis(tx,july.issuer)&&tx.outputs.length===2);
      const {suffix}=controller(tx,prior,true);
      check46(sha(suffix)===july.tokenCode);
      return [holder(tx,0,Buffer.from(july.issuer,'hex'),2,2100000000000000n,suffix,'genesis',true)];
    }
    if(prior[0]?.cid!==july.cid)return [];
    const {a,r,f}=reveal(tx,prior,0,july.cid,false);
    const start=amount(f[2]);
    check46(f[3][0]===0&&a.length===7&&a[6].length===0&&a[0].length===64&&a[1].length===2&&
      a[2].length===16&&a[3].equals(Buffer.alloc(2))&&a[4].length===0&&a[5].equals(Buffer.of(1))&&
      prior.slice(2).every(x=>x==null)&&tx.outputs.filter(o=>o.covenant).length===3);
    check46(f[0].toString('hex')===july.issuer&&f[1][0]===2&&
      a[0].subarray(0,32).equals(f[0])&&a[1].equals(Buffer.of(2,0)));
    const {args,delta,suffix}=controller(tx,prior,false);
    check46(r.subarray(47).equals(suffix)&&delta<start);
    const rows=[];
    for(let j=0;j<2;j++){
      const owner=a[0].subarray(32*j,32*(j+1)),n=amount(a[2].subarray(j*8,j*8+8)),at=5+j*4;
      check46(n===(j===0?start-delta:delta)&&args[at].equals(owner)&&args[at+1].equals(Buffer.of(a[1][j]))&&
        number(args[at+2])===n&&args[at+3].length===0);
      rows.push(holder(tx,j,owner,a[1][j],n,suffix,'distribution',true));
    }
    return rows;
  }catch{return []}
}

// Retirement of an outpoint can be proven separately from the amount
// destroyed. A family may have other live cells or an unrecognized successor.
export function retiredLegacyCell(tx,prior,index){
  const input=tx.inputs?.[index],p=prior?.[index];
  if(!hash(tx.id)||tx.version!==1||!input||!p||![july.cid,july.issuer].includes(p.cid)||
    !Array.isArray(tx.outputs)||tx.outputs.some(o=>o.covenant?.covenantId===p.cid))return null;
  try{reveal(tx,prior,index,p.cid,p.cid===july.issuer)}
  catch{return null}
  return {cid:p.cid,spent:p.transactionId+':'+p.index,by:tx.id,burned:null};
}
