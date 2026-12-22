// Pinned public WASM. This service never loads a wallet, signer or app profile.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {comparisonSdk} from './v11-sdk.mjs';
export const k=await comparisonSdk();
function file(path,digest) {
  const bytes=readFileSync(new URL(path,import.meta.url));
  if(createHash('sha256').update(bytes).digest('hex')!==digest) throw Error('public resource digest');
  return bytes;
}
export const artifact=file('../../static/covenants/oma-kcc20-v1/artifact.json','cfc59381ae12eb1b87b0309cc3fa6946be5c312ddd2b80555559a8dd4b7d5db9');
export const hash=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
export const check=(value,reason)=>{if(!value) throw Error(reason)};
export const point=({transactionId,index})=>transactionId+':'+index;
export function genesis(tx,cid) {
  const group=[];
  let input=-1;
  for(const [index,o] of tx.outputs.entries()){
    if(o.covenant?.covenantId!==cid)continue;
    if(input<0) input=o.covenant.authorizingInput;
    if(input!==o.covenant.authorizingInput)return false;
    group.push({index,output:{value:BigInt(o.value),scriptPublicKey:o.scriptPublicKey,covenant:o.covenant}});
  }
  const authorizer=tx.inputs[input];
  if(!authorizer || !group.length || tx.spent?.[input]?.covenantId===cid)return false;
  const result=k.covenantId({transactionId:authorizer.transactionId,index:authorizer.index},group);
  try{return result.toString()===cid}finally{result.free()}
}
