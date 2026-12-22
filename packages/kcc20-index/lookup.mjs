// Read-only on loopback. Public responses never contain keys, scripts,
// recipient hints, wallet identities, vault bodies, or unpublished revisions.
import {DatabaseSync} from 'node:sqlite';
import {createServer} from 'node:http';
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
import {invariant,session} from './install.mjs';
const hash=/^[a-f0-9]{64}$/;
const point=/^[a-f0-9]{64}:[0-9]{1,10}$/;
const natural=x=>/^(0|[1-9]\d{0,15})$/.test(x)&&Number.isSafeInteger(Number(x));
export function openLookup(file,network){
  const db=new DatabaseSync(file,{readOnly:true});
  db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=1000; PRAGMA cache_size=-8192');
  const {q,head}=session(db,network),id=q('SELECT * FROM ix_identity').get();
  invariant(id?.network===network&&id.version===2,'network mismatch');
  // Restricted to the local index process. Nothing below is a spending proof.
  const v2=!!q("SELECT 1 FROM sqlite_master WHERE name='ix_owner_v2'").get();
  const local={
    checkpoint:head,
    family:cid=>q('SELECT body FROM ix_stable WHERE cid=? UNION ALL SELECT body FROM ix_family WHERE cid=? LIMIT 1').get(cid,cid),
    utxo:p=>point.test(p)&&q('SELECT * FROM ix_live WHERE outpoint=?').get(p),
    vault:p=>point.test(p)&&q('SELECT * FROM ix_vault WHERE outpoint=?').get(p),
    owner:(cid,owner)=>v2&&q('SELECT 1 FROM ix_holders_v2 WHERE cid=?').get(cid)
      ?q('SELECT n,amount FROM ix_owner_v2 WHERE cid=? AND owner=?').get(cid,owner)
      :q('SELECT n,amount FROM ix_balance WHERE cid=? AND owner=?').get(cid,owner),
    outputs:(cid,after='')=>q('SELECT outpoint,score,value FROM ix_live WHERE cid=? AND outpoint>? ORDER BY outpoint LIMIT 100').all(cid,after),
    frozen:(cid,daa)=>q('SELECT hash,daa,outpoint FROM ix_frozen WHERE cid=? AND daa=? ORDER BY outpoint LIMIT 100').all(cid,daa)
  };
  function read(resource,key,after,at){
    const last=q('SELECT seq,revision,tip,daa,digest,manifest FROM ix_delivery ORDER BY seq DESC LIMIT 1').get();
    if(!last)throw Error('No signed publication');
    const manifest=JSON.parse(last.manifest), stamp=manifest.body.stamp;
    const header={network,sequence:last.seq,digest:last.digest,stamp};
    if(resource==='head')return {manifest};
    if(resource==='feed'&&natural(key)){
      const row=q('SELECT body,signature FROM ix_receipt WHERE seq=?').get(Number(key));
      return row??null;
    }
    if(Math.abs(stamp.time-Date.now())>300000||at&&Number(at)!==last.seq)throw Error('Refresh checkpoint');
    // The writer may have accepted more blocks since the public checkpoint.
    // Serve the signed prefix only, and withhold it across a pending rewind.
    if(q("SELECT 1 FROM ix_change WHERE seq>? AND kind='reorg' LIMIT 1").get(last.revision))
      throw Error('Waiting for replacement branch');
    if(q("SELECT 1 FROM meta WHERE key='recheckPublication' AND value='true'").get())
      throw Error('Checkpoint under review');
    const metrics=v2&&(resource==='family'||resource==='metrics')&&q('SELECT body,signature FROM ix_metrics_head_v1 WHERE id=1').get();
    const bound=metrics&&JSON.parse(metrics.body);
    const available=bound&&bound.network===network&&bound.sequence===last.seq&&bound.digest===last.digest;
    if(resource==='metrics'&&!key){
      if(!available)return null;
      return {...metrics,rows:q('SELECT cid,body FROM ix_public_metrics_v1 ORDER BY cid').all()};
    }
    if(resource==='family'&&hash.test(key)){
      const row=q('SELECT body FROM ix_public WHERE cid=?').get(key);
      const detail=available&&q('SELECT body FROM ix_public_metrics_v1 WHERE cid=?').get(key);
      return row?{...header,family:JSON.parse(row.body),metrics:detail?JSON.parse(detail.body):null}:null;
    }
    if(resource==='families'){
      invariant(!after||hash.test(after),'cursor');
      const rows=q('SELECT body FROM ix_public WHERE cid>? ORDER BY cid LIMIT 100').all(after);
      return {...header,rows:rows.map(r=>JSON.parse(r.body))};
    }
    if(resource==='symbol'&&/^[\p{L}\p{N} ._+\-]{1,64}$/u.test(key)){
      const rows=q('SELECT body FROM ix_public WHERE symbol=? COLLATE NOCASE AND cid>? ORDER BY cid LIMIT 100').all(key,after);
      return {...header,rows:rows.map(r=>JSON.parse(r.body))};
    }
    if(resource==='transaction'&&hash.test(key)){
      invariant(!after||hash.test(after),'transaction cursor');
      const events=q(`SELECT cid,txid,daa,block,ord,genesis FROM ix_event e WHERE txid=? AND daa<=? AND cid>?
        AND NOT EXISTS(SELECT 1 FROM ix_block b WHERE b.hash=e.block AND b.seq>?) ORDER BY cid LIMIT 100`).all(key,last.daa,after,last.revision);
      return {...header,events,next:events.length===100?events.at(-1).cid:null};
    }
    if(resource==='events'&&hash.test(key)){
      const cursor=after?after.split(':'):[String(Number.MAX_SAFE_INTEGER),'0'.repeat(64),'0','0'.repeat(64)];
      invariant(cursor.length===4&&natural(cursor[0])&&hash.test(cursor[1])&&natural(cursor[2])&&hash.test(cursor[3]),'event cursor');
      const events=q(`SELECT cid,txid,daa,block,ord,genesis FROM ix_event e WHERE cid=? AND daa<=?
        AND NOT EXISTS(SELECT 1 FROM ix_block b WHERE b.hash=e.block AND b.seq>?)
        AND (daa<? OR (block,ord,txid)>(?,?,?)) ORDER BY daa DESC,block,ord,txid LIMIT 100`)
        .all(key,Math.min(last.daa,Number(cursor[0])),last.revision,Number(cursor[0]),cursor[1],Number(cursor[2]),cursor[3]);
      const end=events.at(-1);
      return {...header,events,next:events.length===100?[end.daa,end.block,end.ord,end.txid].join(':'):null};
    }
    if(resource==='daa'&&natural(key)){
      invariant(!after||hash.test(after),'block cursor');
      const score=Number(key);
      // Older exports can have indexed acceptances without the corresponding
      // header. Return their hashes without asserting a parent or finality.
      const blocks=q(`SELECT hash,daa,prior,ms,canonical FROM ix_block WHERE daa=? AND hash>? AND seq<=?
        UNION SELECT block,daa,NULL,NULL,NULL FROM ix_event e WHERE daa=? AND daa<=? AND block>?
        AND NOT EXISTS(SELECT 1 FROM ix_block b WHERE b.hash=e.block) ORDER BY 1 LIMIT 100`)
        .all(score,after,last.revision,score,last.daa,after);
      return {...header,blocks,next:blocks.length===100?blocks.at(-1).hash:null};
    }
    return null;
  }
  return {local,close:()=>db.close(),publicRead(...args){
    db.exec('BEGIN DEFERRED');
    try{return read(...args)}finally{db.exec('ROLLBACK')}
  }};
}
export function serve(directory,port){
  const stores=new Map();
  return createServer((req,res)=>{
    const reply=(status,data)=>{
      res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});
      res.end(JSON.stringify(data));
    };
    if(req.method!=='GET'||req.url.length>700)return reply(400,{});
    try{
      const url=new URL(req.url,'http://localhost'),m=/^\/covenant-index\/v2\/(mainnet|testnet-10)\/([a-z]+)(?:\/([^/]+))?$/.exec(url.pathname);
      if(!m)return reply(404,{});
      const [,net,resource,key='']=m;
      if(!stores.has(net))stores.set(net,openLookup(join(directory,net,net+'.db'),net));
      const data=stores.get(net).publicRead(resource,decodeURIComponent(key),url.searchParams.get('after')??'',url.searchParams.get('at'));
      reply(data?200:404,data??{});
    }catch{reply(503,{available:false})}
  }).listen(port,'127.0.0.1');
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url)
  serve(process.argv[2],Number(process.argv[3]??8796));
