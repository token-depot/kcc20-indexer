import {invariant} from './install.mjs';

const hash=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const encode=v=>v==null?null:JSON.stringify(v);
export function checkpoint(ctx,{lane,from,progress,removed,get}){
  const {q}=ctx,head=ctx.head();
  // One revision per accepted page. DAA is ordered but neither unique nor final.
  invariant(lane==='live'&&head.hash===from&&hash(progress.tip)&&
    get('live').tip===progress.tip && get('live').daa===progress.daa &&
    Number.isSafeInteger(progress.daa)&&progress.daa>0,'wrong predecessor');
  invariant(get('history')?.joined&&!get('gaps')?.length,'unjoined history');
  const seq=head.seq+1;
  let ancestor=head.hash;
  for(const id of removed){
    const parent=q('SELECT prior,canonical FROM ix_block WHERE hash=?').get(id);
    invariant(id===ancestor&&parent?.canonical===1&&hash(parent.prior),'restore from verified fork checkpoint');
    q('UPDATE ix_block SET canonical=0 WHERE hash=?').run(id);
    ancestor=parent.prior;
  }
  // Retain old block identities even when the bounded legacy trail rolls over.
  q(`INSERT INTO ix_block(hash,daa,prior,ms,canonical,seq)
    SELECT t.h,t.daa,t.prev,t.t,1,? FROM ix_blocks k CROSS JOIN trail t ON t.h=k.hash WHERE t.lane='live'
    ON CONFLICT(hash) DO UPDATE SET canonical=1,seq=excluded.seq
    WHERE prior=excluded.prior AND daa=excluded.daa AND ms=excluded.ms`).run(seq);
  const last=q('SELECT * FROM ix_block WHERE hash=?').get(progress.tip);
  invariant(last?.canonical===1&&last.daa===progress.daa&&last.ms===progress.time,'unbound DAA');
  invariant(removed.length>0||progress.daa>=head.daa&&progress.tip!==head.hash,'stale or duplicate page');
  q(`INSERT INTO ix_point VALUES(?,?,?,?,?,?,'live',NULL,NULL,0,1,?)`).run(
    seq,progress.daa,progress.tip,head.seq,progress.time,Date.now(),JSON.stringify(removed));
  const add=q('INSERT INTO ix_change(seq,kind,k,before_value,after_value) VALUES(?,?,?,?,?)');
  function record(kind,key,before,after){add.run(seq,kind,key,encode(before),encode(after))}
  if(removed.length){
    // The ledger already removed the orphan transactions in this transaction.
    // Invalidate dependent proofs before publishing any successor.
    q('INSERT OR IGNORE INTO ix_dirty SELECT cid FROM ix_stable').run();
    q('INSERT OR IGNORE INTO ix_dirty SELECT cid FROM ix_family WHERE valid_until IS NOT NULL').run();
    record('reorg',ancestor,removed,progress.tip);
  }
  return {seq,record};
}
