import {session,invariant} from './install.mjs';
import {contribute,updateFamilies,initializeRollups} from './summaries.mjs';
import {checkpoint} from './checkpoint.mjs';

// Track actual SQL mutations, including cascades and late labels. Temporary
// trigger writes roll back with the accepted page. No RPCs or second writer.
function capture(db){
  db.exec(`
    CREATE TEMP TABLE ix_touch(k TEXT PRIMARY KEY);
    CREATE TEMP TABLE ix_fact(cid TEXT,txid TEXT,PRIMARY KEY(cid,txid));
    CREATE TEMP TABLE ix_epoch(cid TEXT,sign INTEGER,state TEXT);
    CREATE TEMP TABLE ix_blocks(hash TEXT PRIMARY KEY);
  `);
  for(const [table,body] of Object.entries({
    coin:`INSERT INTO ix_touch VALUES(R.outpoint) ON CONFLICT DO NOTHING;
          INSERT INTO ix_epoch SELECT R.cid,S,R.state WHERE R.cid='e92485f0d8cb4c0c6ab25f6c634bd440eaa18d1e927b4706cde80040204c4119' AND R.state IS NOT NULL;`,
    consumed:'INSERT INTO ix_touch VALUES(R.outpoint) ON CONFLICT DO NOTHING;',
    facts:`INSERT INTO ix_fact VALUES(R.cid,R.txid) ON CONFLICT DO NOTHING;
           INSERT INTO ix_touch SELECT c.outpoint FROM consumed s CROSS JOIN coin c ON c.outpoint=s.outpoint
             WHERE s.spender=R.txid AND c.cid=R.cid ON CONFLICT DO NOTHING;`,
    trail:"INSERT INTO ix_blocks SELECT R.h WHERE R.lane='live' ON CONFLICT DO NOTHING;"
  })){
    for(const [operation,images] of [['INSERT',['NEW']],['DELETE',['OLD']],['UPDATE',['OLD','NEW']]]){
      const sql=images.map(image=>body.replaceAll('R.',image+'.').replace(/\bS\b/g,image==='OLD'?'-1':'1')).join('\n');
      db.exec('CREATE TEMP TRIGGER ix_'+table+'_'+operation+' AFTER '+operation+' ON main.'+table+' BEGIN '+sql+' END');
    }
  }
}

export function attach(db,network){
  const ctx=session(db,network),{q,head}=ctx;
  const id=q('SELECT * FROM ix_identity WHERE singleton=1').get();
  invariant(id?.network===network&&id.version===2&&id.source==='ledger','use a migrated private ledger');
  const live=JSON.parse(q("SELECT value FROM meta WHERE key='live'").get().value);
  invariant(head()?.hash===live.tip&&head()?.daa===live.daa,'index cursor mismatch');
  initializeRollups(ctx);
  capture(db);
  const dirty=cid=>q('INSERT OR IGNORE INTO ix_dirty VALUES(?)').run(cid);
  function totals(cid,burn,epoch){
    if(!burn&&!epoch)return;
    const old=q('SELECT * FROM ix_totals WHERE cid=?').get(cid);
    const b=BigInt(old?.burn??0)+burn,i=BigInt(old?.issued_epoch??0)+epoch;
    invariant(b>=0n&&i>=0n,'aggregate underflow');
    q('INSERT OR REPLACE INTO ix_totals VALUES(?,?,?)').run(cid,String(b),String(i));
    dirty(cid);
  }
  function replace(table,where,args,kind,key,next,record){
    const old=q('SELECT * FROM '+table+' WHERE '+where).get(...args);
    if(JSON.stringify(old)===JSON.stringify(next))return;
    if(kind==='output'){contribute(ctx,old,-1);contribute(ctx,next,1)}
    record(kind,key,old,next);
    if(old){dirty(old.cid);q('DELETE FROM '+table+' WHERE '+where).run(...args)}
    if(next){
      dirty(next.cid);
      q('INSERT INTO '+table+' VALUES('+Object.keys(next).map(()=>'?').join(',')+')').run(...Object.values(next));
    }
  }
  function accept({lane,from,progress,removed,get}){
    invariant(db.isTransaction,'page commit required');
    const {seq,record}=checkpoint(ctx,{lane,from,progress,removed,get});
    for(const {cid,txid} of q('SELECT * FROM ix_fact').iterate()){
      const args=[cid,txid];
      const prior=q('SELECT burn FROM ix_event WHERE cid=? AND txid=?').get(...args);
      const event=q(`SELECT f.cid,f.txid,t.score daa,t.b block,t.ordinal ord,f.genesis,f.recognized,f.declared,f.burn
        FROM facts f JOIN tx t ON t.id=f.txid WHERE f.cid=? AND f.txid=?`).get(...args);
      totals(cid,BigInt(event?.burn??0)-BigInt(prior?.burn??0),0n);
      replace('ix_event','cid=? AND txid=?',args,'event',cid+':'+txid,event,record);
      dirty(cid);
    }
    for(const {cid,sign,state} of q('SELECT * FROM ix_epoch').iterate()){
      const c=JSON.parse(state);
      if(c.role==='sphereController')totals(cid,0n,BigInt(sign)*BigInt(c.issuedRaw));
    }
    for(const {k} of q('SELECT k FROM ix_touch').iterate()){
      // One committed view per changed outpoint, including removed coins.
      // Look up creator details only for unspent coins. Keep both removals
      // when a branch is reversed, and preserve the exact journal row shapes.
      const row=q(`SELECT c.outpoint,c.cid,c.creator,t.score,c.script,c.value,c.born,c.state,c.sealed,
        s.rowid AS spent,t.rowid AS created,f.rowid AS recorded
        FROM coin c LEFT JOIN consumed s ON s.outpoint=c.outpoint
        LEFT JOIN tx t ON s.rowid IS NULL AND t.id=c.creator
        LEFT JOIN facts f ON s.rowid IS NOT NULL AND f.cid=c.cid AND f.txid=s.spender
        WHERE c.outpoint=?`).get(k);
      let point,orphan;
      if(row){
        const {spent,created,recorded,...coin}=row;
        if(spent===null && created!==null)point=coin;
        if(spent!==null && recorded===null)orphan={cid:row.cid,outpoint:row.outpoint};
      }
      replace('ix_live','outpoint=?',[k],'output',k,point,record);
      replace('ix_orphan','outpoint=?',[k],'orphan',k,orphan,record);
    }
    db.exec('DELETE FROM ix_fact;DELETE FROM ix_touch;DELETE FROM ix_epoch;DELETE FROM ix_blocks;');
    updateFamilies(ctx,get,seq,record);
  }
  return {accept,ctx};
}
