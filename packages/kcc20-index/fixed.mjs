// A transfer-only lineage is fixed only when every launch output is
// accounted for. An opaque sibling may be a minter. Never guess from a ticker.
import {readFileSync} from 'node:fs';
import {k,genesis,hash} from '../td-covenant-index/sdk.mjs';
import {createReferenceDecoder} from '../td-covenant-index/reference.mjs';
import {kasseal} from './kasseal.mjs';
import {witness} from './witness.mjs';

const reference=createReferenceDecoder(k,readFileSync(new URL('../../static/covenants/kcc20-public-mint/artifact.json',import.meta.url)));
export function setupFixed(db){
  db.exec('CREATE TABLE IF NOT EXISTS ix_fixed_v1(cid TEXT PRIMARY KEY,txid TEXT NOT NULL,dependencies TEXT NOT NULL,body TEXT)');
}
function retained({db,q},id){
  const ref=q('SELECT t.id,t.p,t.ordinal,g.digest FROM tx t JOIN pages g ON g.n=t.p JOIN ix_witness w ON w.p=t.p AND w.ord=t.ordinal WHERE t.id=?').get(id);
  return ref?witness(db,ref):null;
}
function resolve(ctx,cid,tx,points){
  if(!tx||tx.version!==1||!genesis(tx,cid))return null;
  const cells=[];
  for(const [index,output] of tx.outputs.entries()){
    if(output.covenant?.covenantId!==cid)continue;
    const outpoint=tx.id+':'+index;
    const row=points.find(p=>p.outpoint===outpoint);
    if(!row||row.script!==output.scriptPublicKey||row.value!==output.value)return null;
    let state=row.state?JSON.parse(row.state):null;
    if(!state&&row.spender){
      const spend=retained(ctx,row.spender);
      const input=spend?.inputs.find(i=>i.transactionId===tx.id&&i.index===index);
      if(input)state=reference.revealedHolder(input,row.script);
    }
    cells.push({outpoint,index,scriptPublicKey:row.script,state});
  }
  if(!cells.length||cells.length!==points.length)return null;
  const policy=kasseal(tx,cid,cells,reference,id=>retained(ctx,id))??{type:'reference-fixed'};
  let total=0n;
  for(const {state,scriptPublicKey} of cells){
    if(!state||state.extensionCommitmentHex!=='00'.repeat(32)||!reference.verifyOutput({...state,cid,scriptPublicKey}))return null;
    total+=BigInt(state.amountRaw);
  }
  if(total===0n)return null;
  return {...policy,total:String(total),cells};
}

// The candidate already passed the ledger's canonical genesis check.
export function launchCandidate(tx,cid,load){
  if(tx.inputs[1]?.signatureScript?.length!==23956||tx.outputs[0]?.covenant?.covenantId!==cid)return false;
  const cells=tx.outputs.flatMap((o,index)=>o.covenant?.covenantId===cid?
    [{index,outpoint:tx.id+':'+index,scriptPublicKey:o.scriptPublicKey}]:[]);
  return !!kasseal(tx,cid,cells,reference,load);
}

// Cache positive and negative decisions. Spend changes (including undo)
// invalidate exactly the affected launch, never a range of old pages.
export function fixedSupply(ctx,cid,birth){
  const {q}=ctx;
  if(!birth||!hash(cid))return null;
  const prior=q('SELECT * FROM ix_fixed_v1 WHERE cid=?').get(cid);
  const points=q('SELECT c.outpoint,c.script,c.value,c.state,s.spender FROM coin c INDEXED BY created LEFT JOIN consumed s ON s.outpoint=c.outpoint WHERE c.cid=? AND c.creator=? AND c.born=1 ORDER BY c.outpoint').all(cid,birth.txid);
  const dependencies=JSON.stringify(points);
  if(prior?.txid===birth.txid&&prior.dependencies===dependencies)return JSON.parse(prior.body);
  let result=null;
  if(points.length&&points.length<=64){
    const tx=retained(ctx,birth.txid);
    if(tx)result=resolve(ctx,cid,tx,points);
  }
  q('INSERT OR REPLACE INTO ix_fixed_v1 VALUES(?,?,?,?)').run(cid,birth.txid,dependencies,JSON.stringify(result));
  return result;
}

// Independent current-output coverage must prove the original, exhaustive
// transfer-only set as well as every present holder. No issuer shortcut.
export function boundFixed(db,cid){
  const saved=db.prepare('SELECT f.body,f.txid FROM ix_fixed_v1 f JOIN ix_event e ON e.cid=f.cid AND e.txid=f.txid AND e.genesis=1 WHERE f.cid=?').get(cid);
  if(!saved?.body)return null;
  const launch=JSON.parse(saved.body);
  const rows=db.prepare('SELECT outpoint,script FROM coin INDEXED BY created WHERE creator=? AND cid=? AND born=1').all(saved.txid,cid);
  if(!launch?.cells?.length||launch.cells.length!==rows.length)return null;
  let total=0n;
  for(const row of rows){
    const cell=launch.cells.find(c=>c.outpoint===row.outpoint);
    if(!cell||cell.scriptPublicKey!==row.script||!reference.verifyOutput({...cell.state,cid,scriptPublicKey:row.script}))return null;
    total+=BigInt(cell.state.amountRaw);
  }
  return String(total)===launch.total?launch:null;
}
