// Accepted Mainnet evidence only. Marketing labels and external directory
// classifications are never consulted. Unrecognized cells stay in the ledger.
import {readFileSync} from 'node:fs';
import {check,hash,genesis,k} from './sdk.mjs';
import {decodeLegacy,july} from './legacy.mjs';
import {createReferenceDecoder} from './reference.mjs';

const artifact=readFileSync(new URL('../../static/covenants/kcc20-public-mint/artifact.json',import.meta.url));
const reference=createReferenceDecoder(k,artifact);
export const october=Object.freeze({
  cid:'e9baad99bd4e2f8a8ff725fe6f530b848939f581fc554a4e2db7260df992224f',
  txid:'7d424a92d5157e2bd96986ce36cf9df43ddb499c16226ceb3cc574265e434f43',
  parent:'3524950cfdd72869dcdb79ee7c85023535d4a5591e5c61ed9ebc1e65b1e1be3b',
  first:'0000aa20006d74c2e47f609c6e90f6746c47b3dd075d50a572187d642e479652fdca036f87',
  second:'0000aa208766ae7e3f1ac8ce03d8705f0ab4c674c1040f757618d397348de163e989bbff87'
});

// Only output 0 has a verified state preimage. Output 1 is intentionally
// opaque. This authenticates the holder script, never issuer privileges.
function octoberLaunch(tx){
  const {cid,txid,parent,first,second}=october;
  if(tx.id!==txid)return [];
  check(tx.inputs.length===1&&tx.inputs[0].transactionId===parent&&tx.outputs.length===3&&
    tx.outputs[0]?.scriptPublicKey===first&&tx.outputs[1]?.scriptPublicKey===second&&
    tx.outputs.slice(0,2).every(o=>o.value==='50000000'&&o.covenant?.covenantId===cid&&
      o.covenant.authorizingInput===0)&&genesis(tx,cid),'October genesis');
  const row={cid,transactionId:tx.id,index:0,kind:'genesis',role:'holder',profile:'kcc0020-112',
    ownerHex:'da18bba58ccd32679be985aa9b58cc1789af66552819e64eec7869a6e77e8491',
    ownerScheme:0,extensionCommitmentHex:'00'.repeat(32),amountRaw:'2100000000000000',
    value:tx.outputs[0].value,scriptPublicKey:first};
  check(reference.verifyOutput(row),'October state preimage');
  return [row];
}
export function decodeProfile(tx,prior){
  if(tx?.version!==1||!hash(tx.id)||!Array.isArray(prior)||prior.length!==tx.inputs?.length||
    !Array.isArray(tx.outputs))return [];
  try{
    if(tx.id===july.launch||prior[0]?.cid===july.cid)return decodeLegacy(tx,prior);
    if(tx.id===october.txid)return octoberLaunch(tx);
    // Ordinary transfer decoding already runs in the service. This explicit
    // check also supports independent historical replay and reconciliation.
    if(prior.some(p=>p?.cid===october.cid))return reference(tx,prior);
  }catch{/* Keep unrecognized commitments private. */}
  return [];
}
