import {readFileSync} from 'node:fs';
import {captureTransaction} from './segments.mjs';
import {initializeDeployments} from './deployments.mjs';
const sql=name=>readFileSync(new URL('./'+name+'.sql',import.meta.url),'utf8');
export function invariant(ok,reason){if(!ok)throw Error('KCC20 index: '+reason)}
export function session(db,network){
  invariant(['mainnet','testnet-10'].includes(network),'unknown network');
  const statements=new Map();
  function q(text){
    if(!statements.has(text))statements.set(text,db.prepare(text));
    return statements.get(text);
  }
  const head=()=>q('SELECT * FROM ix_point ORDER BY seq DESC LIMIT 1').get();
  function atomic(work){
    invariant(!db.isTransaction,'nested write');
    return captureTransaction(db,work);
  }
  return {network,db,q,head,atomic};
}
export function sourceInfo(db){
  const meta=Object.fromEntries(db.prepare("SELECT key,value FROM meta WHERE key IN ('network','live','history','historyFirst','historyFirstBlock','liveFirst','liveFirstBlock','published','gaps','reorg:live','reorg:history')").all().map(x=>[x.key,JSON.parse(x.value)]));
  invariant(meta.history?.joined && !meta.gaps?.length && meta.live?.tip && !meta['reorg:live'] && !meta['reorg:history'],'requires contiguous retained ledger');
  return meta;
}
// Use only on a private copy of a closed ledger, before attaching the writer.
// No RPC dependency. A failed migration leaves the legacy schema unchanged.
export function install(db,network){
  const ctx=session(db,network), {atomic,q}=ctx;
  atomic(()=>{
    const meta=sourceInfo(db);
    invariant(meta.network===network && Number.isSafeInteger(meta.live.daa) &&
      /^[\da-f]{64}$/.test(meta.live.tip),'source checkpoint');
    invariant(!q("SELECT 1 FROM sqlite_schema WHERE name='ix_identity'").get(),'already initialized');
    const lines=sql('schema').split('\n');
    db.exec(lines.filter(s=>!s.startsWith('CREATE INDEX ')).join('\n'));
    db.exec(sql('import').replaceAll('legacy.','main.'));
    db.exec(lines.filter(s=>s.startsWith('CREATE INDEX ')).join('\n'));
    initializeDeployments(ctx);
    q("INSERT INTO ix_identity VALUES(1,?,2,'ledger',?,?)").run(network,meta.historyFirst??null,JSON.stringify(meta));
    q("INSERT INTO ix_point VALUES(1,?,?,NULL,?,?,'seed',?,?,0,1,'[]')").run(
      meta.live.daa,meta.live.tip,meta.live.time,Date.now(),meta.published?.sequence??null,meta.published?.digest??null);
    const totals=new Map();
    function add(cid,i,n){
      const a=totals.get(cid)??[0n,0n];
      a[i]+=BigInt(n);totals.set(cid,a);
    }
    for(const row of q('SELECT cid,burn FROM ix_event WHERE burn IS NOT NULL').iterate())add(row.cid,0,row.burn);
    for(const row of q("SELECT cid,state FROM coin WHERE cid='e92485f0d8cb4c0c6ab25f6c634bd440eaa18d1e927b4706cde80040204c4119' AND state IS NOT NULL").iterate()){
      const v=JSON.parse(row.state);
      if(v.role==='sphereController')add(row.cid,1,v.issuedRaw);
    }
    for(const [cid,[burn,issued]] of totals)q('INSERT INTO ix_totals VALUES(?,?,?)').run(cid,String(burn),String(issued));
  });
  return ctx;
}
