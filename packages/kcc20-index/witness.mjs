// Private, single-writer transaction evidence. Headers stay in pages, including
// the digest of the packet in the cold archive. Only live tx locators authorize reads.
import {createHash} from 'node:crypto';
import {deflateRawSync,inflateRawSync} from 'node:zlib';
const must=(v,why)=>{if(!v)throw Error('KCC20 witness: '+why)};
const sha=v=>createHash('sha256').update(v).digest('hex');
const valid=h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h);
const cache=new WeakMap();
function sql(db){
  if(!cache.has(db))cache.set(db,new Map());
  const m=cache.get(db);
  return s=>{if(!m.has(s))m.set(s,db.prepare(s));return m.get(s)};
}
export function schema(db){
  db.exec('CREATE TABLE IF NOT EXISTS ix_witness(p INTEGER NOT NULL,ord INTEGER NOT NULL,body BLOB NOT NULL,sum BLOB NOT NULL,PRIMARY KEY(p,ord)) WITHOUT ROWID;'+
    'CREATE TABLE IF NOT EXISTS ix_packet(p INTEGER PRIMARY KEY,summary TEXT NOT NULL,sum BLOB NOT NULL);'+
    'CREATE TABLE IF NOT EXISTS ix_history(p INTEGER PRIMARY KEY,anchor TEXT NOT NULL,last TEXT NOT NULL,span INTEGER NOT NULL,checked INTEGER NOT NULL);'+
    'CREATE TABLE IF NOT EXISTS ix_cold(id INTEGER PRIMARY KEY,network TEXT NOT NULL,last INTEGER NOT NULL,digest TEXT NOT NULL,archive TEXT NOT NULL,history TEXT NOT NULL)');
}
const tag=(p,i,d,bytes)=>createHash('sha256').update(JSON.stringify([p,i,d])).update(bytes).digest();
export function recordPacket(db,p,d,evidence,removed){
  must(db.isTransaction&&valid(d)&&Number.isSafeInteger(p)&&p>0&&Array.isArray(evidence)&&Array.isArray(removed),'packet');
  const q=sql(db);
  const r=q('INSERT INTO ix_witness VALUES(?,?,?,?)');
  const ids=[];
  for(const [i,tx] of evidence.entries()){
    must(valid(tx.id),'transaction identity');
    const bytes=deflateRawSync(JSON.stringify(tx),{level:4});
    r.run(p,i,bytes,tag(p,i,d,bytes));
    ids.push(tx.id);
  }
  const summary=JSON.stringify({ids,removed:removed.length});
  q('INSERT INTO ix_packet VALUES(?,?,?)').run(p,summary,tag(p,-1,d,summary));
}
export function packet(db,p,d){
  const v=sql(db)('SELECT summary,sum FROM ix_packet WHERE p=?').get(p);
  must(v&&tag(p,-1,d,v.summary).equals(v.sum),'packet digest');
  return JSON.parse(v.summary);
}
export function witness(db,ref,limit=64*1024*1024){
  const {p,ordinal,id,digest}=ref;
  const r=sql(db)('SELECT w.body,w.sum FROM tx t JOIN pages g ON g.n=t.p JOIN ix_witness w ON w.p=t.p AND w.ord=t.ordinal WHERE t.id=? AND t.p=? AND t.ordinal=? AND g.digest=? AND length(w.body)<=?').get(id,p,ordinal,digest,limit);
  must(r&&tag(p,ordinal,digest,r.body).equals(r.sum),'unbound transaction');
  const tx=JSON.parse(inflateRawSync(r.body,{maxOutputLength:limit}));
  must(tx?.id===id&&valid(id),'wrong transaction');
  return tx;
}
// Called only in a private migration copy or for newly committed deltas.
export function filePacket(db,row){
  must(row.payload&&valid(row.digest)&&sha(row.payload)===row.digest,'source digest');
  const {evidence,removed}=JSON.parse(inflateRawSync(row.payload,{maxOutputLength:256*1024*1024}));
  for(const t of sql(db)('SELECT id,ordinal FROM tx WHERE p=? ORDER BY ordinal').iterate(row.n))
    must(evidence[t.ordinal]?.id===t.id,'source ordinal');
  recordPacket(db,row.n,row.digest,evidence,removed);
  return evidence.length;
}
export function historyBound(db,history){
  const r=sql(db)('SELECT history FROM ix_cold WHERE id=1').get();
  const h=r&&JSON.parse(r.history);
  must(h&&h.anchor===history.anchor&&h.tip===history.tip&&h.blocks===history.blocks&&h.count>0&&h.count<=65536,'history bounds');
  return {get:p=>sql(db)('SELECT h.* FROM ix_history h JOIN pages g ON g.n=h.p AND g.anchor=h.anchor AND g.last=h.last AND g.span=h.span AND g.checked=h.checked WHERE g.lane=? AND h.p=?').get('history',p),
          has:p=>!!sql(db)('SELECT 1 FROM ix_history WHERE p=?').get(p)};
}
export function checkCold(db,p){
  const v=sql(db)('SELECT * FROM ix_cold WHERE id=1').get();
  must(v&&valid(v.archive)&&p.n<=v.last&&p.digest&&valid(p.digest)&&v.network===JSON.parse(sql(db)("SELECT value FROM meta WHERE key='network'").get().value),'archive reference');
  const group=packet(db,p.n,p.digest);
  for(const t of sql(db)('SELECT id,ordinal FROM tx WHERE p=?').iterate(p.n)){
    must(group.ids[t.ordinal]===t.id,'archived ordinal');
    witness(db,{...t,p:p.n,digest:p.digest},256*1024*1024);
  }
}
