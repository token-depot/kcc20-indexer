// Private, reversible extension to the original wallet-only projection.
// Retain the old tables for existing readers and release rollback.
import {invariant} from './install.mjs';
export function setupOwners(db){
  db.exec(`
    CREATE TABLE IF NOT EXISTS ix_owner_v2(cid TEXT NOT NULL,owner TEXT NOT NULL,n INTEGER NOT NULL,
      amount TEXT NOT NULL,PRIMARY KEY(cid,owner)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ix_holders_v2(cid TEXT PRIMARY KEY,body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS ix_resolved_v2(outpoint TEXT PRIMARY KEY,cid TEXT NOT NULL,state TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_resolved_family ON ix_resolved_v2(cid);
  `);
}
// Count distinct positive owner identities, never cells or people.
export function breakdown(t){
  const walletHolders=t.wallet.count,scriptHolders=t.script.count,contractHolders=t.contract.count;
  return {
    walletHolders,scriptHolders,contractHolders,
    holderCount:walletHolders+scriptHolders+contractHolders,
    walletBalance:t.wallet.value,scriptBalance:t.script.value,contractBalance:t.contract.value,
    unclassifiedBalance:t.unclassified.value,unidentifiedOutputs:t.unclassified.count,
    unknownOutputs:t.unknown
  };
}
const empty=()=>({wallet:{count:0,value:'0'},script:{count:0,value:'0'},
  contract:{count:0,value:'0'},unclassified:{count:0,value:'0'},unknown:0});
const classes=new Map([[0,'wallet'],[3,'script'],[4,'contract']]);
function adjust(q,cid,t,s,sign){
  if(s?.role==='minter'||s?.role==='sphereController')return;
  if(s?.role!=='holder'){t.unknown+=sign;invariant(t.unknown>=0,'negative unknown count');return}
  const amount=BigInt(s.amountRaw);
  if(!amount)return;
  invariant(amount>0n,'negative holder amount');
  const type=typeof s.ownerHex==='string'&&/^[0-9a-f]{64}$/.test(s.ownerHex)&&classes.get(s.ownerScheme);
  const bucket=t[type||'unclassified'],delta=amount*BigInt(sign);
  bucket.value=String(BigInt(bucket.value)+delta);
  invariant(BigInt(bucket.value)>=0n,'negative ownership subtotal');
  if(!type){bucket.count+=sign;invariant(bucket.count>=0,'negative unidentified count');return}
  const owner=s.ownerScheme+':'+s.ownerHex;
  const old=q('SELECT n,amount FROM ix_owner_v2 WHERE cid=? AND owner=?').get(cid,owner);
  const n=(old?.n??0)+sign,balance=BigInt(old?.amount??0)+delta;
  invariant(n>=0&&balance>=0n&&((n===0)===(balance===0n)),'invalid owner change');
  if(!old)bucket.count++;
  if(n===0){
    q('DELETE FROM ix_owner_v2 WHERE cid=? AND owner=?').run(cid,owner);
    bucket.count--;
  }else q('INSERT OR REPLACE INTO ix_owner_v2 VALUES(?,?,?,?)').run(cid,owner,n,String(balance));
  invariant(bucket.count>=0,'negative owner count');
}
function save(q,cid,t){
  q('INSERT OR REPLACE INTO ix_holders_v2 VALUES(?,?)').run(cid,JSON.stringify(t));
}
export function changeOwner({q},coin,sign){
  const {cid,outpoint}=coin;
  const row=q('SELECT body FROM ix_holders_v2 WHERE cid=?').get(cid);
  if(!row)return; // First eligible revision seeds from current unspent cells.
  const totals=JSON.parse(row.body);
  let state=coin.state;
  if(sign<0&&!state){
    state=q('SELECT state FROM ix_resolved_v2 WHERE outpoint=?').get(outpoint)?.state;
    if(state)q('DELETE FROM ix_resolved_v2 WHERE outpoint=?').run(outpoint);
  }
  adjust(q,cid,totals,state?JSON.parse(state):null,sign);
  save(q,cid,totals);
}
export function holders({q},cid,fixed){
  const old=q('SELECT body FROM ix_holders_v2 WHERE cid=?').get(cid);
  const totals=old?JSON.parse(old.body):empty();
  if(!old){
    for(const c of q('SELECT state FROM ix_live INDEXED BY ix_live_family WHERE cid=?').iterate(cid))
      adjust(q,cid,totals,c.state?JSON.parse(c.state):null,1);
  }
  // Keep proved launch balances separate from wallet hints and source evidence.
  const overlay=new Map();
  for(const cell of fixed?.cells??[]){
    const live=q('SELECT state,script,value FROM ix_live WHERE outpoint=? AND cid=?').get(cell.outpoint,cid);
    if(live&&!live.state&&live.script===cell.scriptPublicKey)overlay.set(cell.outpoint,JSON.stringify({...cell.state,cid,kind:'deploy',
        transactionId:cell.outpoint.split(':')[0],index:cell.index,scriptPublicKey:live.script,value:live.value}));
  }
  let changed=!old;
  for(const row of q('SELECT outpoint,state FROM ix_resolved_v2 WHERE cid=?').all(cid)){
    if(overlay.get(row.outpoint)===row.state){overlay.delete(row.outpoint);continue}
    adjust(q,cid,totals,JSON.parse(row.state),-1);
    adjust(q,cid,totals,null,1);
    q('DELETE FROM ix_resolved_v2 WHERE outpoint=?').run(row.outpoint);
    changed=true;
  }
  for(const [outpoint,state] of overlay){
    adjust(q,cid,totals,null,-1);
    adjust(q,cid,totals,JSON.parse(state),1);
    q('INSERT INTO ix_resolved_v2 VALUES(?,?,?)').run(outpoint,cid,state);
    changed=true;
  }
  if(changed)save(q,cid,totals);
  return totals;
}
