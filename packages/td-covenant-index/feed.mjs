import {setTimeout as delay} from 'node:timers/promises';
import {check} from './sdk.mjs';

export async function initialAnchor(rpc,head){
    // A brand-new empty ledger must not choose the unconfirmed sink as
    // its permanent historical join. Never re-anchor an existing ledger.
    const top=await rpc.header(head.sink);
    let h=top;
    for(let i=0;i<12&&top.blue-h.blue<12;i++){
      const p=await rpc.header(h.parent);
      check(p.selected&&p.hash===h.parent&&p.blue<h.blue&&p.daa<=h.daa,'initial parent mismatch');
      h=p;
    }
    check(h.selected&&top.blue-h.blue>=12&&!(await rpc.probe(h.hash)).removed.length,'initial confirmation');
    return h;
  }

export function filteredReader(ledger,log){
  const clock=Date.now;
  async function fromNode(slot,rpc,current,mode){
    const from=current.tip;
    if(ledger.get('recheckPublication')||mode?.stage==='deep')return;
    const path=await rpc.probe(from,12);
    if(path.removed.length){ledger.put('recheckPublication',true);return}
    if(!path.added.length)return mode?undefined:current;
    const before=mode?await rpc.header((await rpc.info()).sink):null;
    const parent=mode?await rpc.header(from):null;
    // Keep this cursor on the alternative method through any backoff.
    // A successful candidate read also avoids probing a broken method
    // on every subsequent block. Retry by ID after fifteen minutes.
    const range=ledger.network==='testnet-10'&&(slot.rangeAt===from||slot.rangeUntil>clock());
    const policy=ledger.nodePolicy();
    const page=await rpc.filtered(from,path.added.slice(0,192),policy,range?'range':true);
    const tail=page.blocks.at(-1);
    // A peer can change its sink between getBlockDagInfo and getBlock
    // while the complete proposed prefix is still selected. Do not touch
    // the durable cursor or query transactions again during this retry.
    let end,head,top,after;
    for(let pass=0;;pass++){
      end=await rpc.header(tail.hash);
      head=await rpc.info();
      top=await rpc.header(head.sink);
      after=await rpc.probe(from);
      check(!after.removed.length&&page.blocks.every((b,i)=>after.added[i]===b.hash)&&
        end.selected&&end.daa===tail.daa&&end.time===tail.time&&
        end.parent===(page.blocks.at(-2)?.hash??from),'node path changed');
      if(top.selected&&top.blue-end.blue>=12){
        if(pass)log('tip-refreshed',{daa:tail.daa,depth:top.blue-end.blue});
        break;
      }
      if(pass===0){
        log('tip-pending',{daa:tail.daa,selected:top.selected,depth:top.blue-end.blue});
        await delay(250);
        continue;
      }
      if(!mode&&clock()-current.time<17000){
        slot.pendingTip=true;
        return current;
      }
      throw Object.assign(Error('unsettled peer tip'),{code:'TD_DRIFT'});
    }
    let transition;
    if(mode){
      const age=Date.now()-tail.time;
      const near=head.daa>=tail.daa&&head.daa-tail.daa<=230&&age>=-15000&&age<60000;
      const successor=after.added[page.blocks.length];
      const next=near&&successor?await rpc.header(successor):null;
      if(next)check(next.selected&&next.parent===tail.hash,'node boundary changed');
      const settled=near&&before.selected&&(next?before.blue-next.blue<=12:before.blue-end.blue<=12);
      transition={parent,replay:settled?null:{...mode,cursor:tail.hash,reason:'catch up',window:96,floor:0}};
    }
    const applied=ledger.apply('live',from,page,transition);
    slot.headDaa=head.daa;
    if(range&&page.feed.sent&&!(slot.rangeUntil>clock()))slot.rangeUntil=clock()+900000;
    slot.moreFiltered=!mode&&applied.tip===tail.hash&&
      page.blocks.length<path.added.length&&after.added[page.blocks.length]===path.added[page.blocks.length];
    if(slot.moreFiltered)slot.continued=(slot.continued??0)+1;
    const totals=slot.feedTotals??={blocks:0,seen:0,sent:0,hits:0,bytes:0};
    for(const key of Object.keys(totals))totals[key]+=page.feed[key];
    if(!slot.feedReport||clock()>=slot.feedReport){
      log('node-selection',{...totals,daa:applied.daa,lag:head.daa-applied.daa,continued:slot.continued??0});
      slot.continued=0;
      slot.feedTotals=null;slot.feedReport=clock()+60000;
    }
    return applied;
  }
  return fromNode;
}
