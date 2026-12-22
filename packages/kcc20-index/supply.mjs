// All arithmetic is in raw integer units. The published outstanding
// balance includes reserves, so accounting stays compatible with v2.
export function supply(ctx,cid,fixed,t,{covered,orphan,unresolved,controls,cap,issued,burn,live,missing}){
  const observed=[t.wallet,t.script,t.contract,t.unclassified]
    .reduce((sum,b)=>sum+BigInt(b.value),0n);
  let reserved=null,conflict=false;
  if(fixed){
    cap=issued=BigInt(fixed.total);
    // A complete reference launch has transfer-only cells. Independently
    // validate conservation before publishing a zero burn figure.
    live=covered&&!orphan&&!t.unknown&&!missing&&!unresolved&&controls.length===0;
    if(live&&observed===issued)burn=0n;
    else burn=null;
    conflict=controls.length>0||observed>issued||(live&&observed!==issued);
    if(fixed.type==='kasseal'){
      const lock=fixed.cells.find(c=>c.outpoint===fixed.reserve);
      const unspent=ctx.q('SELECT script FROM ix_live WHERE cid=? AND outpoint=?').get(cid,fixed.reserve);
      const spent=ctx.q('SELECT spender FROM consumed WHERE outpoint=?').get(fixed.reserve);
      if(unspent?.script===lock.scriptPublicKey&&!spent){
        reserved=BigInt(lock.state.amountRaw);
        conflict ||= reserved>BigInt(t.contract.value);
      }else if(!unspent&&spent&&live&&ctx.q('SELECT 1 FROM ix_event WHERE cid=? AND txid=? AND recognized=1').get(cid,spent.spender)){
        // The original reserve has left its lock. It must never be added
        // again alongside its successors.
        reserved=0n;
      }
    }
  }
  const current=live?observed:null;
  conflict ||= issued!==null&&(issued<0n||burn!==null&&(burn>issued||live&&issued-burn!==current))
    ||cap!==null&&(current!==null&&current>cap||issued!==null&&issued>cap);
  // Do not infer a zero reserve for arbitrary contracts or private locks.
  if(!fixed?.reserve&&live&&!t.contract.count&&!t.script.count&&!t.unclassified.count)reserved=0n;
  const circulating=current===null||reserved===null?null:current-reserved;
  conflict ||= circulating!==null&&circulating<0n;
  const val=n=>conflict||n===null?null:String(n);
  return {live,conflict,observed:val(observed),amounts:{
    maximumIssuable:val(cap),totalIssued:val(issued),totalBurned:val(burn),
    outstanding:val(current),reservedSupply:val(reserved),circulatingSupply:val(circulating)
  }};
}
