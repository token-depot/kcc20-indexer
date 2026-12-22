import {createHash} from 'node:crypto';
import {label,known,sphereProfile} from '../td-covenant-index/accounting.mjs';
import {setupOwners,changeOwner,holders,breakdown} from './owners.mjs';
import {fixedSupply,setupFixed} from './fixed.mjs';
import {metrics,setupMetrics,saveMetrics} from './metrics.mjs';
import {supply} from './supply.mjs';
import {invariant} from './install.mjs';

const digest=rows=>createHash('sha256').update(JSON.stringify(rows.map(c=>[c.outpoint,c.script,c.value]).sort())).digest('hex');
const units=x=>{invariant(/^\d+$/.test(String(x)),'non-integral token units');return BigInt(x)};
export function setupRollups(db){
  setupOwners(db);
  setupFixed(db);
  setupMetrics(db);
  db.exec(`
    CREATE TABLE IF NOT EXISTS ix_balance(cid TEXT,owner TEXT,n INTEGER NOT NULL,amount TEXT NOT NULL,
      PRIMARY KEY(cid,owner)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ix_amount(cid TEXT PRIMARY KEY,amount TEXT NOT NULL,
      holders INTEGER NOT NULL,unidentified INTEGER NOT NULL,unknown INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS ix_control(outpoint TEXT PRIMARY KEY,cid TEXT NOT NULL,body TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_control_cid ON ix_control(cid);
    CREATE TABLE IF NOT EXISTS ix_stable(cid TEXT PRIMARY KEY,seq INTEGER NOT NULL,body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS ix_initialized(flag INTEGER PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS ix_projection_version(name TEXT PRIMARY KEY,seq INTEGER NOT NULL,daa INTEGER NOT NULL,hash TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS ix_family_before_supply(cid TEXT PRIMARY KEY,seq INTEGER NOT NULL,body TEXT NOT NULL);
  `);
}
// A spend removes the old contribution. Two outputs to one owner count once.
export function contribute(ctx,coin,sign){
  if(!coin)return;
  changeOwner(ctx,coin,sign);
  const {cid,outpoint}=coin,{q}=ctx;
  const s=coin.state?JSON.parse(coin.state):null;
  if(s && ['minter','sphereController'].includes(s.role)){
    if(sign===1)q('INSERT INTO ix_control VALUES(?,?,?)').run(outpoint,cid,coin.state);
    else q('DELETE FROM ix_control WHERE outpoint=?').run(outpoint);
    return;
  }
  let {amount='0',holders=0,unidentified=0,unknown=0}=q('SELECT * FROM ix_amount WHERE cid=?').get(cid)??{};
  if(s?.role!=='holder')unknown+=sign;
  else{
    if(s.ownerScheme===0&&!coin.sealed)unknown+=sign;
    const delta=units(s.amountRaw)*BigInt(sign);
    amount=String(units(amount)+delta);
    if(delta!==0n){
      if(![0,3].includes(s.ownerScheme)||!s.ownerHex)unidentified+=sign;
      else{
        const owner=s.ownerScheme+':'+s.ownerHex;
        const old=q('SELECT n,amount FROM ix_balance WHERE cid=? AND owner=?').get(cid,owner);
        const n=(old?.n??0)+sign, balance=units(old?.amount??0)+delta;
        invariant(n>=0&&balance>=0n&&((n===0)===(balance===0n)),'owner balance');
        if(!old)holders++;
        if(n===0){q('DELETE FROM ix_balance WHERE cid=? AND owner=?').run(cid,owner);holders--}
        else q('INSERT OR REPLACE INTO ix_balance VALUES(?,?,?,?)').run(cid,owner,n,String(balance));
      }
    }
  }
  invariant(units(amount)>=0n&&Math.min(holders,unidentified,unknown)>=0,'negative rollup');
  q('INSERT OR REPLACE INTO ix_amount VALUES(?,?,?,?,?)').run(cid,amount,holders,unidentified,unknown);
}

function compute(ctx,cid,get,now){
  const {network,q}=ctx;
  if(!q('SELECT 1 FROM ix_event WHERE cid=? AND (recognized=1 OR declared IS NOT NULL) LIMIT 1').get(cid))return;
  const birth=q('SELECT * FROM ix_event WHERE cid=? AND genesis=1 ORDER BY daa,txid LIMIT 1').get(cid);
  const main=network==='mainnet',proof=main&&get('checked:'+cid);
  const joined=get('history')?.joined&&!get('gaps')?.length;
  const prefix=joined?'history':'live',first=get(prefix+'First');
  const fresh=proof?.complete && proof.genesis===birth?.txid && proof.overlap &&
    proof.time<=now && now-proof.time<900000 && proof.fingerprint===digest(q('SELECT outpoint,script,value FROM ix_live WHERE cid=?').all(cid));
  const covered=!!(birth&&(fresh||first&&(birth.daa>first||birth.daa===first&&birth.block===get(prefix+'FirstBlock'))));
  const orphan=!!q('SELECT 1 FROM ix_orphan WHERE cid=? LIMIT 1').get(cid);
  const unresolved=orphan||!!q('SELECT 1 FROM ix_event WHERE cid=? AND genesis=0 AND recognized=0 LIMIT 1').get(cid);
  const totals=q('SELECT * FROM ix_totals WHERE cid=?').get(cid);
  const a=q('SELECT * FROM ix_amount WHERE cid=?').get(cid);
  const controls=q('SELECT body FROM ix_control WHERE cid=? LIMIT 2').all(cid);
  const ctrl=controls.length===1?JSON.parse(controls[0].body):null;
  const sphere=main&&cid===sphereProfile.cid;
  let cap=null,issued=null,burn=null,live=covered&&!orphan&&!a?.unknown&&controls.length<=1;
  if(sphere){
    cap=2100000000000n;
    const n=units(totals?.issued_epoch??0);
    live=live&&!unresolved&&ctrl?.role==='sphereController'&&n+units(ctrl.remainingRaw)===cap;
    if(live){issued=n;burn=0n}
  }else{
    if(ctrl?.role==='minter'){cap=units(ctrl.maxSupplyRaw);issued=cap-units(ctrl.remainingRaw)}
    if((ctrl||main&&known.has(cid))&&covered&&!unresolved)burn=units(totals?.burn??0);
  }
  const fixed=!sphere&&birth&&!ctrl?fixedSupply(ctx,cid,birth):null;
  const t=holders(ctx,cid,fixed);
  const proofCount=fixed?q('SELECT COUNT(*) AS n FROM ix_resolved_v2 WHERE cid=?').get(cid).n:0;
  const result=supply(ctx,cid,fixed,t,{covered,orphan,unresolved,controls,cap,issued,burn,live,
    missing:(a?.unknown??0)>t.unknown+proofCount});
  const {maximumIssuable,totalIssued,totalBurned,outstanding}=result.amounts;
  const owners=breakdown(t);
  const detail=metrics(result,owners,fixed,{covered,orphan,unresolved});
  const holderCount=result.live?detail.holderCount:null;
  const body={cid,...label(network,cid,birth?.declared?JSON.parse(birth.declared):null),
    maximumIssuable,totalIssued,totalBurned,outstanding,holderCount,
    status:result.conflict?'conflict':[maximumIssuable,totalIssued,totalBurned,outstanding,holderCount].includes(null)?'partial':'complete'};
  return {body,detail,expires:fresh?proof.time+900000:null};
}
export function updateFamilies(ctx,get,seq,record){
  const {q}=ctx,now=Date.now();
  q('INSERT OR IGNORE INTO ix_dirty SELECT cid FROM ix_family WHERE valid_until<=?').run(now);
  for(const {cid} of q('SELECT cid FROM ix_dirty').all()){
    const old=q('SELECT body FROM ix_family WHERE cid=?').get(cid);
    const result=compute(ctx,cid,get,now);
    const body=result?.body;
    if(body||old)saveMetrics(q,cid,result?.detail);
    if(body)q('INSERT OR REPLACE INTO ix_family VALUES(?,?,?,?,?,?)').run(cid,seq,JSON.stringify(body),body.symbol??null,body.name??null,result.expires);
    else q('DELETE FROM ix_family WHERE cid=?').run(cid);
    if(old?.body!==JSON.stringify(body))record('family',cid,old&&JSON.parse(old.body),body);
    q('DELETE FROM ix_stable WHERE cid=?').run(cid);
    q('DELETE FROM ix_vault WHERE cid=?').run(cid);
  }
  q('DELETE FROM ix_dirty').run();
}
export function initializeRollups(ctx){
  ctx.atomic(()=>{
    const {db,q}=ctx;
    setupRollups(db);
    if(q('SELECT flag FROM ix_initialized').get()){
      migrateSupply(ctx);
      return;
    }
    const meta=JSON.parse(q('SELECT coverage FROM ix_identity').get().coverage);
    for(const row of q('SELECT cid,outpoint,state,sealed FROM ix_live').iterate())contribute(ctx,row,1);
    updateFamilies(ctx,k=>meta[k],ctx.head().seq,()=>{});
    q('INSERT INTO ix_initialized VALUES(1)').run();
    markSupply(ctx);
  });
}
function markSupply({q,head}){
  const {seq,daa,hash}=head();
  q("INSERT INTO ix_projection_version VALUES('supply-v1',?,?,?)").run(seq,daa,hash);
}
// Migrate only the established family directory at its existing checkpoint.
// Each lookup is bounded to one CID, its live UTXOs and original commitments.
// Never call updateFamilies here. This repair must not invalidate vault rows.
function migrateSupply(ctx){
  const {q,head}=ctx;
  if(q("SELECT 1 FROM ix_projection_version WHERE name='supply-v1'").get())return;
  const {seq}=head(),meta=new Map();
  const get=key=>{
    if(!meta.has(key))meta.set(key,JSON.parse(q('SELECT value FROM meta WHERE key=?').get(key)?.value??'null'));
    return meta.get(key);
  };
  const families=q('SELECT cid,seq,body FROM ix_family ORDER BY cid').all();
  for(const old of families){
    const result=compute(ctx,old.cid,get,Date.now());
    if(!result)continue;
    const body=JSON.stringify(result.body);
    saveMetrics(q,old.cid,result.detail);
    if(old.body===body)continue;
    q('INSERT OR IGNORE INTO ix_family_before_supply VALUES(?,?,?)').run(old.cid,old.seq,old.body);
    q('UPDATE ix_family SET body=?,seq=?,valid_until=? WHERE cid=?').run(body,seq,result.expires,old.cid);
    q("INSERT INTO ix_change(seq,kind,k,before_value,after_value) VALUES(?,'family',?,?,?)")
      .run(seq,old.cid,old.body,body);
  }
  markSupply(ctx);
}
// Called only with an independently verified v11 projection and its paired catalog row.
export function saveVaults(ctx,family,summary,tip){
  const {q}=ctx,head=ctx.head(),cid=family.familyId;
  invariant(head.hash===tip&&cid===summary.cid&&family.familyVersion===11,'stale vault epoch');
  ctx.atomic(()=>{
    q('DELETE FROM ix_vault WHERE cid=?').run(cid);
    for(const v of family.coins.vaults){
      const p=v.transactionId+':'+v.index;
      q('INSERT INTO ix_vault VALUES(?,?,?,?)').run(p,cid,head.seq,JSON.stringify(v,(_,x)=>typeof x==='bigint'?String(x):x));
    }
    q('INSERT OR REPLACE INTO ix_stable VALUES(?,?,?)').run(cid,head.seq,JSON.stringify(summary));
  });
}
