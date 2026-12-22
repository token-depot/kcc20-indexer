// Launch recognition only. No trading, custody or signing authority.
import {createHash} from 'node:crypto';
import {k,hash} from '../td-covenant-index/sdk.mjs';
const zero='00'.repeat(32);
const sha=b=>createHash('sha256').update(b).digest('hex');
// Pin the whole bootstrap contract, including amounts and price preset.
// Only the five copies of the same 32-byte deployer key are variable.
const builds=new Set([
  '9a241bcb0feb520bfb237b0e29175e0967ffb7318ae82ac1c2657fd8c57be965',
  '7f49309e6c6d37cf2e8b4b0777c5dcda2dd6e3b7b479445354f7e528307d433e'
]);
function lock(bytes){
  const spk=k.payToScriptHashScript(bytes);
  try{return spk.version===0?'0000'+spk.script:null}finally{spk.free()}
}

export function kasseal(tx,cid,cells,reference,load){
  if(tx.version!==1||cells.length!==2||cells[0].index!==0||cells[1].index!==1)return;
  const [sale,reserve,next]=tx.outputs,curve=next?.covenant?.covenantId;
  if(!hash(curve)||curve===cid||next.covenant.authorizingInput!==1||
     tx.outputs.filter(o=>o.covenant?.covenantId===curve).length!==1||
     [sale,reserve].some(o=>o.covenant.authorizingInput!==0))return;
  const input=tx.inputs[1];
  if(!input||input.transactionId!==tx.inputs[0].transactionId||input.index!==1||
      tx.inputs[0].index!==0||input.signatureScript?.length!==23956)return;
  const raw=Buffer.from(input.signatureScript,'hex');
  if(raw.length!==11978||raw.subarray(0,5).toString('hex')!=='016b4d2d0f'||
    raw.subarray(3890,3898).toString('hex')!=='04a651f2784d901f'||
    sha(raw.subarray(5,3890))!=='6f1c5ef6a6df53b2d1ad3defa4622e1e6e00ad0fa6f1b2df161276392dbe407e')return;
  const program=raw.subarray(3898),template=Buffer.from(program);
  for(const offset of [257,1565,5374,7419,7654]){
    if(!program.subarray(offset,offset+32).equals(program.subarray(257,289)))return;
    template.fill(0,offset,offset+32);
  }
  if(!builds.has(sha(template)))return;
  const prev=tx.spent?.[1]??load(input.transactionId)?.outputs?.[1];
  if((prev?.covenantId??prev?.covenant?.covenantId)!==curve||lock(program)!==prev.scriptPublicKey)return;
  const active=Buffer.from(program);
  Buffer.from(cid,'hex').copy(active,2);
  active[53]=1;
  if(lock(active)!==next.scriptPublicKey)return;
  const states=['800000000','400000000'].map(amountRaw=>({
    role:'holder',ownerScheme:4,ownerHex:curve,amountRaw,extensionCommitmentHex:zero
  }));
  if(!cells.every((c,i)=>reference.verifyOutput({...states[i],cid,scriptPublicKey:c.scriptPublicKey})))return;
  cells.forEach((cell,i)=>{cell.state=states[i]});
  return {type:'kasseal',curve,reserve:cells[1].outpoint};
}
