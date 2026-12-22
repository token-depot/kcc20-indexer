import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createHash,createPublicKey,sign} from 'node:crypto';
import {session,invariant} from './install.mjs';
import {updateFamilies} from './summaries.mjs';
import {verifyLink} from '../td-covenant-index/manifest.mjs';
import {kusdtProfile} from '../td-covenant-index/accounting.mjs';

export function installFeed({db}){
  db.exec(`
    CREATE TABLE IF NOT EXISTS ix_public(cid TEXT PRIMARY KEY,symbol TEXT,name TEXT,body TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_public_label ON ix_public(symbol COLLATE NOCASE,cid);
    CREATE INDEX IF NOT EXISTS ix_public_name ON ix_public(name COLLATE NOCASE,cid);
    CREATE TABLE IF NOT EXISTS ix_receipt(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,signature TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS ix_profile(id TEXT PRIMARY KEY,rev INTEGER NOT NULL,body TEXT NOT NULL);
  `);
}
export function deltaScope(ledger,tip){
  const {q,head}=ledger.index.ctx;
  // No verified predecessor (or a displaced one) requires a current-set
  // lookup by CID. Never try to replay the network from an orphaned tip.
  const live=ledger.get('live');
  invariant(live.tip===head().hash&&live.daa===head().daa&&ledger.get('history')?.joined&&
    !ledger.get('gaps')?.length&&!ledger.get('reorg:live')&&!ledger.get('reorg:history'),'unsettled reader source');
  if(tip===null)return undefined;
  invariant(typeof tip==='string'&&/^[a-f0-9]{64}$/.test(tip),'invalid reader checkpoint');
  const anchor=q('SELECT canonical FROM ix_block WHERE hash=?').get(tip);
  if(!anchor?.canonical)return undefined;
  const changed=new Set();
  let last=q('SELECT seq FROM ix_point WHERE hash=? ORDER BY seq DESC LIMIT 1').get(tip);
  if(!last&&tip){
    // A retained independent reader may be a few accepted blocks behind the
    // migration head. Limit this one-time join to that exact saved suffix.
    const block=q('SELECT daa FROM ix_block WHERE hash=? AND canonical=1 AND seq=1').get(tip);
    invariant(block,'unbound reader checkpoint');
    for(const {cid} of q('SELECT DISTINCT cid FROM ix_event WHERE daa>=?').iterate(block.daa))changed.add(cid);
    last={seq:1};
  }
  invariant(last&&last.seq<=head().seq,'missing verified predecessor for current outputs');
  if(q("SELECT 1 FROM ix_point WHERE seq>? AND removed!='[]' LIMIT 1").get(last.seq))return undefined;
  for(const row of q('SELECT kind,k,before_value,after_value FROM ix_change WHERE seq>? ORDER BY seq,id').iterate(last.seq)){
    if(row.kind==='reorg')return undefined;
    if(row.kind==='family')changed.add(row.k);
    for(const value of [row.before_value,row.after_value])if(value){
      const v=JSON.parse(value);if(v?.cid)changed.add(v.cid);
    }
  }
  return changed;
}

// The compatibility snapshot reads only materialized families and live
// envelopes. Distribution never decodes old blocks or walks spent outputs.
export function snapshot(db,network,get,readOnly){
  const ctx=session(db,network),{q,head}=ctx;
  const point=head(),live=get('live'),history=get('history');
  invariant(point.hash===live.tip&&point.daa===live.daa&&history.joined&&!get('gaps')?.length,'catalog checkpoint');
  const now=Date.now();
  if(!readOnly)ctx.atomic(()=>{
    updateFamilies(ctx,get,point.seq,(kind,key,before,after)=>
      q('INSERT INTO ix_change(seq,kind,k,before_value,after_value) VALUES(?,?,?,?,?)')
        .run(point.seq,kind,key,before?JSON.stringify(before):null,after?JSON.stringify(after):null));
  });
  const families=q('SELECT body FROM ix_family ORDER BY cid').all().map(x=>JSON.parse(x.body));
  const hints=q('SELECT sealed FROM ix_live WHERE sealed IS NOT NULL ORDER BY sealed').all().map(x=>x.sealed);
  const proof=network==='mainnet'&&get('supplementProof');
  if(proof&&proof.time<=now&&now-proof.time<900000&&q('SELECT 1 FROM ix_family WHERE cid=?').get(kusdtProfile.cid)){
    const active=new Set(proof.live);
    for(const row of get('supplement')??[]){
      if(row.sealed&&active.has(row.outpoint)&&!q('SELECT 1 FROM consumed WHERE outpoint=?').get(row.outpoint)
        &&!q('SELECT sealed FROM ix_live WHERE outpoint=?').get(row.outpoint)?.sealed)hints.push(row.sealed);
    }
    hints.sort();
  }
  return {catalog:{network,coverage:{asOf:live.time,liveTip:live.tip,from:history.anchor,
    historicalTip:history.tip,historyJoined:true,gaps:0},families},hints,stamp:{time:now,tip:live.tip,daa:live.daa}};
}

// Keep historical family projection work off unrelated block ticks. A
// disconnected block invalidates the projection even if no issuer changed.
export function unchanged(ledger,id){
  const {q}=ledger.index.ctx;
  const old=q('SELECT * FROM ix_profile WHERE id=?').get(id);
  if(!old)return;
  const rows=JSON.parse(old.body),ids=new Set(rows.map(x=>x.cid));
  for(const event of q('SELECT kind,k,before_value,after_value FROM ix_change WHERE seq>?').iterate(old.rev)){
    if(event.kind==='reorg')return;
    for(const value of [event.before_value,event.after_value]){
      const row=value&&JSON.parse(value);
      if(!row)continue;
      if(ids.has(row.cid))return;
      if(event.kind==='event'&&q('SELECT 1 FROM ix_deployment WHERE cid=? AND v11=? LIMIT 1')
          .get(row.cid,Number(id==='v11')))return;
    }
  }
  return rows;
}
export function saveProfile(ledger,id,rows){
  const {q,head,atomic}=ledger.index.ctx;
  atomic(()=>q('INSERT OR REPLACE INTO ix_profile VALUES(?,?,?)').run(id,head().seq,JSON.stringify(rows)));
}
export function mergeCached(ledger,id,report){
  const cached=unchanged(ledger,id);
  if(!cached)return false;
  const rows=new Map(report.catalog.families.map(f=>[f.cid,f]));
  for(const f of cached)rows.set(f.cid,f);
  report.catalog.families=[...rows.values()].sort((a,b)=>a.cid<b.cid?-1:a.cid>b.cid?1:0);
  saveProfile(ledger,id,cached);
  return true;
}

// A separate signature preserves the original catalog and delta wire format.
// Publish metrics only for the same family accounting as the signed catalog.
// A specialist projection always wins over generic token accounting.
function publishMetrics(q,network,sequence,digest,key,families,reset){
  const pending=new Set(q('SELECT cid FROM ix_metrics_v1 WHERE dirty=1').all().map(v=>v.cid));
  if(reset){
    q('DELETE FROM ix_public_metrics_v1').run();
    for(const r of q('SELECT cid FROM ix_metrics_v1').iterate())pending.add(r.cid);
  }
  for(const r of families.upsert)pending.add(r.cid);
  for(const cid of families.remove)pending.add(cid);
  for(const cid of pending){
    const row=q('SELECT m.body AS metrics,f.body AS local,p.body AS published FROM ix_metrics_v1 m JOIN ix_family f ON m.cid=f.cid JOIN ix_public p ON m.cid=p.cid WHERE m.cid=?').get(cid);
    let matches=false;
    if(row?.metrics){
      const a=JSON.parse(row.local),b=JSON.parse(row.published);
      matches=['status','maximumIssuable','totalIssued','totalBurned','outstanding','holderCount','decimals']
        .every(k=>a[k]===b[k]);
    }
    if(matches)q('INSERT OR REPLACE INTO ix_public_metrics_v1 VALUES(?,?)').run(cid,row.metrics);
    else q('DELETE FROM ix_public_metrics_v1 WHERE cid=?').run(cid);
  }
  q('UPDATE ix_metrics_v1 SET dirty=0 WHERE dirty=1').run();
  const old=q('SELECT body FROM ix_metrics_head_v1 WHERE id=1').get();
  let sha256;
  if(!old||reset||pending.size){
    const rows=q('SELECT cid,body FROM ix_public_metrics_v1 ORDER BY cid').all();
    sha256=createHash('sha256').update(JSON.stringify(rows)).digest('hex');
  }else sha256=JSON.parse(old.body).sha256;
  const body=JSON.stringify({network,sequence,digest,sha256});
  const signature=sign(null,Buffer.from('td-kcc20/metrics/v1\0'+body),key).toString('base64');
  q('INSERT OR REPLACE INTO ix_metrics_head_v1 VALUES(1,?,?)').run(body,signature);
}

// Commit the exact delta authenticated by the existing publisher. An
// interrupted handoff can use the next signed snapshot as a new baseline.
export async function commitFeed(ledger,root,sent,report,key){
  const {network}=ledger,{q,head,atomic}=ledger.index.ctx;
  const dir=join(root,network,String(sent.sequence));
  const manifest=JSON.parse(await readFile(join(dir,'manifest.json'),'utf8'));
  const doc=manifest.body,patch=await readFile(join(dir,'changes.json'));
  const digest=verifyLink(manifest,network,createPublicKey(key)).digest;
  const point=head();
  invariant(digest===sent.digest&&doc.sequence===sent.sequence&&doc.stamp.tip===point.hash&&doc.stamp.daa===point.daa&&
    createHash('sha256').update(patch).digest('hex')===doc.files['changes.json'].sha256,'signed generation mismatch');
  const last=q('SELECT seq,digest FROM ix_delivery ORDER BY seq DESC LIMIT 1').get();
  if(last?.seq===sent.sequence){invariant(last.digest===digest,'conflicting generation');return}
  invariant(!last||last.seq<sent.sequence,'publication rewind');
  const reset=!last||last.seq+1!==sent.sequence;
  invariant(reset||last.digest===doc.previous,'broken feed link');
  const changes=JSON.parse(patch);
  let families=changes.families;
  if(reset){
    const catalog=await readFile(join(dir,'catalog.json'));
    invariant(createHash('sha256').update(catalog).digest('hex')===doc.files['catalog.json'].sha256,'baseline digest');
    families={remove:[],upsert:JSON.parse(catalog).families};
  }
  const body=JSON.stringify({network,sequence:sent.sequence,previous:doc.previous,digest,stamp:doc.stamp,
    coverage:changes.coverage,reset,families});
  const signature=sign(null,Buffer.from('td-kcc20/public-delta/v2\0'+body),key).toString('base64');
  atomic(()=>{
    invariant(head().seq===point.seq,'publication raced ledger');
    if(reset)q('DELETE FROM ix_public').run();
    for(const cid of families.remove)q('DELETE FROM ix_public WHERE cid=?').run(cid);
    for(const row of families.upsert)q('INSERT OR REPLACE INTO ix_public VALUES(?,?,?,?)')
      .run(row.cid,row.symbol??null,row.name??null,JSON.stringify(row));
    publishMetrics(q,network,sent.sequence,digest,key,families,reset);
    q('INSERT INTO ix_delivery VALUES(?,?,?,?,?,?,?,?)')
      .run(sent.sequence,point.seq,point.hash,point.daa,digest,doc.previous,JSON.stringify(manifest),patch.toString());
    q('INSERT INTO ix_receipt VALUES(?,?,?)').run(sent.sequence,body,signature);
    ledger.put('published',sent);
  });
}
