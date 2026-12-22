import {createHash} from 'node:crypto';
export const digest=data=>createHash('sha256').update(data).digest('hex');
export const seal=(prev,id,net,hash,daa,data)=>digest(JSON.stringify([prev,id,net,hash,daa,digest(data)]));
export function prepare(db){
  if(typeof db.createSession!=='function'||typeof db.applyChangeset!=='function')throw Error('SQLite session support required');
  db.exec(`CREATE TABLE IF NOT EXISTS ix_segment(
    id INTEGER PRIMARY KEY,network TEXT NOT NULL,tip TEXT NOT NULL,daa INTEGER NOT NULL,
    previous TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL)`);
}
export function captureTransaction(db,work){
  if(db.isTransaction)return work();
  db.exec('BEGIN IMMEDIATE');
  let change;
  try{
    const ready=db.prepare("SELECT 1 FROM sqlite_schema WHERE name='ix_segment'").get();
    if(ready)change=db.createSession();
    const started=performance.now();
    const value=work();
    const applied=performance.now();
    let size=0;
    if(value?.then)throw Error('Async ledger mutation');
    if(change){
      const bytes=change.changeset();size=bytes.length;
      change.close();change=null;
      if(bytes.length){
        const last=db.prepare('SELECT id,digest FROM ix_segment ORDER BY id DESC LIMIT 1').get();
        const {network}=db.prepare('SELECT network FROM ix_identity').get();
        const {hash,daa}=db.prepare('SELECT hash,daa FROM ix_point ORDER BY seq DESC LIMIT 1').get();
        const previous=last?.digest??'0'.repeat(64),id=(last?.id??0)+1;
        db.prepare('INSERT INTO ix_segment VALUES(?,?,?,?,?,?,?)').run(id,network,hash,daa,previous,
          seal(previous,id,network,hash,daa,bytes),bytes);
      }
    }
    const captured=performance.now();
    db.exec('COMMIT');
    if(value?.selection)try{
      console.log(JSON.stringify({time:new Date().toISOString(),event:'family-selection',daa:value.daa,
        ...value.selection,saved:value.saved}));
    }catch{}
    const end=performance.now();
    if(end-started>=1500)try{
      console.log(JSON.stringify({time:new Date().toISOString(),event:'commit-cost',daa:value?.daa,
        count:value?.saved,deltaBytes:size,applyMs:Math.round(applied-started),
        deltaMs:Math.round(captured-applied),commitMs:Math.round(end-captured)}));
    }catch{}

    return value;
  }catch(error){
    change?.close();if(db.isTransaction)db.exec('ROLLBACK');throw error;
  }
}
