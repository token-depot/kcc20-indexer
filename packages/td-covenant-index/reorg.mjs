// Bounded replay. All reads are relative to the last durable cursor. Never
// publish a snapshot during discovery, or infer missing blocks from a score.
import {createHash} from 'node:crypto';
const id=h=>typeof h==='string'&&/^[0-9a-f]{64}$/.test(h);
const nat=n=>Number.isSafeInteger(n)&&n>=0;
const same=(xs,ys)=>xs.length===ys.length&&xs.every((x,i)=>x===ys[i]);
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function require(ok,reason='branch changed',code='TD_DRIFT'){
  if(!ok)throw Object.assign(Error(reason),{code});
}
export const stateKey=lane=>'reorg:'+lane;
export function validateRecovery(state,network,lane,current){
  if(state==null)return null;
  require(current&&['mainnet','testnet-10'].includes(network)&&['history','live'].includes(lane)&&
    Object.keys(state).length===8&&state.version===1&&state.network===network&&state.lane===lane&&
    state.cursor===current.tip&&id(state.cursor)&&['deep','recover'].includes(state.stage)&&
    typeof state.reason==='string'&&/^[a-z -]{1,60}$/.test(state.reason)&&
    nat(state.window)&&state.window>=1&&state.window<=4096&&nat(state.floor)&&state.floor<state.window,
    'invalid recovery metadata','TD_METADATA');
  return state;
}
export function mark(ledger,lane,reason='recheck',stage='recover',window=4,floor=0){
  const current=ledger.get(lane),key=stateKey(lane);
  const state=validateRecovery({version:1,network:ledger.network,lane,cursor:current.tip,stage,reason,window,floor},
    ledger.network,lane,current);
  ledger.put(key,state);
  return state;
}
export function recovery(ledger,lane){
  return validateRecovery(ledger.get(stateKey(lane)),ledger.network,lane,ledger.get(lane));
}
export function classify(e){
  if(e.code==='TD_REPLAY_READ')return e.phase;
  if(e.code==='TD_PEER_EMPTY')return 'peer empty';
  if(e.code==='TD_DEEP')return 'deep fork';
  if(e.code==='TD_DRIFT')return 'branch changed';
  if(e.code==='TD_DENSE')return 'dense page';
  if(e.code==='TD_SINGLE')return 'single block exceeds limit';
  if(e.code==='TD_EMPTY')return 'empty window';
  if(e.code==='TD_METADATA')return 'invalid recovery metadata';
  if(e.message==='no compatible checkpoint')return 'no compatible checkpoint';
  if(e.message==='replacement source unavailable')return 'replacement source unavailable';
  const message=String(e.message??e);
  if(/retention root|cannot find header|unknown block|reorg beyond|Missing selected header/i.test(message))return 'history unavailable';
  if(/timeout|timed out|connect|closed|unsynced|network|websocket|transport/i.test(message))return 'rpc';
  if(/SQLITE|database|Insufficient space|ENOSPC/i.test(message))return 'storage';
  return 'invalid evidence';
}
function subset(path,added,removed){
  require(same(path.removed,removed)&&added.length<=path.added.length&&
    added.every((x,i)=>x===path.added[i]));
}
// The first observation can be shorter on a growing chain. Compare all
// overlapping IDs and removals. Require the entire final prefix below.
function overlap(path,added,removed){
  require(same(path.removed,removed)&&added.every((x,i)=>i>=path.added.length||path.added[i]===x));
}
function matches(local,h){
  require(h.hash===local.h&&h.daa===local.daa&&h.time===local.t&&h.parent===local.prev&&
    nat(h.blue)&&h.blue>0,'parent metadata mismatch');
}
async function confirm(rpc,h,floor){
  const head=await rpc.info(),top=await rpc.header(head.sink);
  require(h.selected&&nat(h.blue)&&nat(top.blue)&&top.hash===head.sink&&
    top.blue-h.blue>=floor&&h.daa<=head.daa,'unconfirmed replacement');
  return {head,top};
}
// This check is also used before advancing an isolated restore point.
export async function selectedTip(ledger,lane,rpc){
  const tip=ledger.get(lane).tip;
  const row=ledger.fork(lane,[]),h=await rpc.header(tip);
  matches(row,h);
  const {head,top}=await confirm(rpc,h,lane==='live'?12:0);
  require(!(await rpc.probe(tip)).removed.length);
  return {tip:h,head,top};
}
async function discover(ledger,lane,rpc){
  const current=ledger.get(lane),from=current.tip,depth=lane==='live'?12:0;
  const path=await rpc.probe(from);
  if(path.removed.length && !ledger.get('recheckPublication'))ledger.put('recheckPublication',true);
  const starting=current.blocks===0&&current.anchor===from&&!path.removed.length;
  const fork=starting?null:ledger.fork(lane,path.removed);
  const initial=lane==='live'&&!path.removed.length&&rpc.controls
    ?await rpc.controls(from,[fork?.h??from,...path.added.slice(0,1)]):null;
  const parent=initial?.headers[0]??await rpc.header(fork?.h??from);
  if(fork)matches(fork,parent);
  else require(parent.hash===from&&nat(parent.blue)&&parent.blue>0&&parent.daa>0&&parent.time>0);
  require(parent.selected,'fork outside selected chain','TD_DEEP');
  if(path.removed.length){
    const old=await rpc.header(path.removed.at(-1));
    matches(ledger.row(lane,path.removed.at(-1)),old);
    require(!old.selected&&old.parent===parent.hash&&old.blue>parent.blue);
  }
  let child;
  if(path.added.length){
    child=initial?.headers[1]??await rpc.header(path.added[0]);
    require(child.hash===path.added[0]&&child.selected&&child.parent===parent.hash&&
      child.daa>=parent.daa&&child.blue>parent.blue);
  }
  const head=initial?.head??await rpc.info(),top=initial?.top??await rpc.header(head.sink);
  require(top.hash===head.sink&&top.blue>=parent.blue);
  return {from,path,parent,child,depth,head,top};
}
const cap=(height,base,width,floor)=>BigInt(Math.max(floor,height-base-width));
// Bound the next read at the exact durable cursor. The worker owns the
// disconnect, source rotation and backoff. Never reuse a failed RPC session.
async function readPrefix(rpc,from,limit,phase,full=false,deadline){
  try{return await rpc.prefix(from,limit,full,deadline)}
  catch(error){
    if(classify(error)!=='rpc')throw error;
    throw Object.assign(Error('recovery transport failure',{cause:error}),
      {code:'TD_REPLAY_READ',phase:phase+' rpc'});
  }
}
// The SDK's transaction ID alone does not bind witness or spent-output
// bytes. Cross-check retained bodies on the replacement branch before commit.
// Retain only counts by block identity during a long forward catch-up.
// Never cache a body or use a count as proof. Both independent Full responses,
// post-reads, persisted evidence and header checks remain mandatory.
const countWindows=new WeakMap();
let transportMisses=0;
async function forwardCounts(rpc,from,path,parent,top,depth,limit,budget){
  let cache=countWindows.get(rpc);
  if(!cache?.has(path.added[0])){
    const group=await readPrefix(rpc,from,cap(top.blue,parent.blue,768,depth),'primary count');
    overlap(path,group.added,group.removed);
    if(!group.added.length)return group;
    cache=new Map(group.added.map((h,i)=>[h,group.sizes[i]]));
    countWindows.set(rpc,cache);
  }
  const added=[],sizes=[];
  let total=0;
  for(const h of path.added){
    if(!cache.has(h)||added.length>=limit)break;
    const n=cache.get(h);
    if(added.length&&total+n>budget)break;
    total+=n;
    sizes.push(n);added.push(h);
  }
  require(added.length,'no accepted prefix','TD_EMPTY');
  const last=await rpc.header(added.at(-1));
  require(last.selected&&last.hash===added.at(-1)&&last.blue>parent.blue);
  // The source requires strictly greater depth. Bound the target by both
  // the selected score and the number of complete accepted groups available.
  return {added,removed:[],sizes,width:Math.min(limit,last.blue-parent.blue+1)};
}

// The primary reads the entire prefix. When two distinct witnesses are
// available they divide this same request at a known selected parent.
// No speculative read past the page, no second writer and no stored queue.
const latencyPerRow=new WeakMap();
async function dividedRead(rpc,first,second,parent,child,from,depth,width,summary){
  const total=summary.sizes.reduce((a,b)=>a+b,0);
  if(summary.added.length<4||total<3500)return;
  let cut=0,n=0;
  const a=latencyPerRow.get(first),b=latencyPerRow.get(second);
  const share=a&&b?Math.min(0.75,Math.max(0.25,b/(a+b))):0.5;
  // Cut only at a whole accepting block. Prefer the closest feasible
  // split instead of discarding a witness when a large block crosses 6000.
  let running=0,best=Infinity;
  for(let j=0;j+1<summary.sizes.length;j++){
    running+=summary.sizes[j];
    if(running>6000)break;
    if(total-running>6000||running===0||running===total)continue;
    const distance=Math.abs(running-total*share);
    if(distance<best){best=distance;n=running;cut=j+1}
  }
  if(!cut)return;
  const split=await rpc.header(summary.added[cut-1]);
  const next=await rpc.header(summary.added[cut]);
  const span=split.blue-parent.blue;
  require(split.selected&&next.selected&&next.parent===split.hash&&span>0&&next.blue>split.blue);
  if(width<=span+1)return;
  require(new Set([rpc.endpointUrl,first.endpointUrl,second.endpointUrl]).size===3,'source overlap');
  const start=performance.now(),ms=[];
  const timed=(i,p)=>p.finally(()=>{ms[i]=Math.round(performance.now()-start)});
  const jobs=await Promise.allSettled([
    timed(0,(async()=>{
      const high=await rpc.header((await rpc.info()).sink);
      return readPrefix(rpc,from,cap(high.blue,parent.blue,width,depth),'primary full',true,16000);
    })()),
    timed(1,peerRead(async()=>first,from,depth,parent,child,span+1,11500)),
    timed(2,peerRead(async()=>second,split.hash,depth,split,next,width-span,11500,'second full'))
  ]);
  for(const job of jobs.slice(0,2))if(job.status==='rejected')throw job.reason;
  // A timeout on the suffix permits only the separately proven prefix.
  // Disagreement, invalid data or a reorg invalidates the entire batch.
  const missed=jobs[2].status==='rejected';
  if(missed&&jobs[2].reason?.code!=='TD_REPLAY_READ')throw jobs[2].reason;
  transportMisses=0;
  let slow=missed?'second':null,promote=false;
  if(!missed){
    // Use per-row cost so a busy accepting block doesn't penalize its source.
    for(const [source,elapsed,size] of [[first,ms[1],n],[second,ms[2],total-n]]){
      const sample=elapsed/Math.max(1,size),prior=latencyPerRow.get(source);
      latencyPerRow.set(source,prior?0.5*(prior+sample):sample);
    }
    const ratio=latencyPerRow.get(first)/latencyPerRow.get(second);
    promote=ratio>1.4;
    if(ms[0]>11000&&ms[0]>2*Math.max(ms[1],ms[2]))slow='primary';
    else if(Math.max(ms[1],ms[2])>7200&&(ratio>1.65||ratio<1/1.65))
      slow=ratio>1?'peer':'second';
  }
  return {page:jobs[0].value,peer:jobs[1].value,divided:{cut,split,suffix:jobs[2].value},ms,slow,promote,missed};
}
async function dividedProof(pair,from,page,depth,parent){
  const {cut,split,suffix}=pair.divided;
  const verifyFirst=()=>witness(null,from,page,depth,parent,null,null,pair.peer,cut);
  if(!suffix||page.blocks.length<=cut)return verifyFirst();
  const edge=page.blocks[cut-1];
  require(edge.hash===split.hash&&edge.time===split.time&&edge.daa===split.daa);
  const rest={removed:[],blocks:page.blocks.slice(cut)};
  const proofs=await Promise.allSettled([verifyFirst(),witness(null,split.hash,rest,depth,split,null,null,suffix)]);
  for(const job of proofs)if(job.status==='rejected')throw job.reason;
  const [first,second]=proofs.map(job=>job.value);
  if(first.count<cut)return first;
  require(first.blue===split.blue,'witness boundary mismatch');
  return {count:cut+second.count,blue:second.blue};
}
const lagging=new WeakMap();
async function pairRead(rpc,other,parent,child,from,depth,width){
  const start=performance.now(),ms=[];
  const timed=(index,job)=>job.finally(()=>{ms[index]=Math.round(performance.now()-start)});
  const deadline=transportMisses>=2?45000:14000;
  const jobs=await Promise.allSettled([
    timed(0,(async()=>{
      const high=await rpc.header((await rpc.info()).sink);
      return readPrefix(rpc,from,cap(high.blue,parent.blue,width,depth),'primary full',true,deadline);
    })()),
    timed(1,peerRead(other,from,depth,parent,child,width,deadline))
  ]);
  for(const result of jobs)if(result.status==='rejected')throw result.reason;
  transportMisses=0;
  const hi=Math.max(...ms),lo=Math.min(...ms);
  const connections=[rpc,jobs[1].value.rpc],last=ms[0]>ms[1]?0:1;
  // Judge like-sized responses. Back off a persistently slower connection
  // even when each individual reply finished before its deadline.
  const prior=lagging.get(connections[last])??0;
  const n=hi>3600&&hi>lo*1.40?prior+1:0;
  lagging.set(connections[last],n);lagging.set(connections[1-last],0);
  const slow=n>=2||hi>lo*2&&hi>5500?(last===0?'primary':'peer'):null;
  return {page:jobs[0].value,peer:jobs[1].value,ms,slow};
}


async function peerRead(other,from,depth,parent,child,width,deadline,phase='peer full'){
  const rpc=await other();
  const initial=rpc.controls?await rpc.controls(from,[parent.hash]):null;
  const corroborated=initial?.headers[0]??await rpc.header(parent.hash);
  require(corroborated.selected&&corroborated.hash===parent.hash&&corroborated.parent===parent.parent&&
    corroborated.blue===parent.blue&&corroborated.time===parent.time&&corroborated.daa===parent.daa,
    'peer parent mismatch');
  const top=initial?.top??await rpc.header((await rpc.info()).sink);
  require(top.blue-child.blue>=depth,'peer behind');
  // Both nodes target the same parent-relative score. Never inflate the
  // second request by the time elapsed during the first Full response.
  const second=await readPrefix(rpc,from,cap(top.blue,parent.blue,width,depth),phase,true,deadline);
  return {rpc,second};
}
// For a simple extension both Full replies are already in hand. Compare
// every overlapping row before querying the two current chain views.
// Neither source may attest its own page. No advance on disagreement.
async function pairedEnd(rpc,from,parent,page,peer,depth){
  const {rpc:other,second}=peer;
  require(rpc!==other&&rpc.endpointUrl&&other.endpointUrl&&rpc.endpointUrl!==other.endpointUrl,'source overlap');
  require(!page.removed.length&&!second.removed.length,'unexpected rewind');
  const count=Math.min(page.blocks.length,second.blocks.length);
  require(count>0,'empty corroboration','TD_PEER_EMPTY');
  for(let i=0;i<count;i++)
    require(digest(page.blocks[i])===digest(second.blocks[i]),'replacement evidence mismatch');
  const tail=page.blocks[count-1],previous=page.blocks[count-2]?.hash??parent.hash;
  const checked=await Promise.allSettled([rpc,other].map(c=>c.controls(from,[tail.hash],true)));
  for(const result of checked)if(result.status==='rejected')throw result.reason;
  const ids=page.blocks.map(b=>b.hash);
  for(const {value:{top,head,headers:[last],path}} of checked){
    require(last.selected&&last.hash===tail.hash&&last.parent===previous&&last.daa===tail.daa&&last.time===tail.time,
      'peer tail mismatch');
    require(nat(last.blue)&&nat(top.blue)&&top.hash===head.sink&&top.blue-last.blue>=depth&&last.daa<=head.daa,
      'unconfirmed replacement');
    subset(path,ids.slice(0,count),[]);
    overlap(path,ids,[]);
  }
  const {headers:[last],head,path}=checked[0].value;
  require(last.blue===checked[1].value.headers[0].blue,'peer score mismatch');
  return {count,blue:last.blue,last,head,post:path};
}
async function witness(other,from,page,depth,parent,child,width,receivedPeer,limit=Infinity){
  const {rpc,second}=receivedPeer??await peerRead(other,from,depth,parent,child,width);
  require(same(second.removed,page.removed),'peer removals differ');
  const count=Math.min(second.blocks.length,page.blocks.length,limit);
  require(count>0,'empty corroboration','TD_PEER_EMPTY');
  // A differing byte anywhere in the overlap invalidates the entire page.
  for(let i=0;i<Math.min(second.blocks.length,page.blocks.length);i++)
    require(digest(page.blocks[i])===digest(second.blocks[i]),'replacement evidence mismatch');
  const tail=page.blocks[count-1],last=await rpc.header(tail.hash);
  require(last.hash===tail.hash&&last.time===tail.time&&last.daa===tail.daa&&
    last.parent===(page.blocks[count-2]?.hash??parent.hash),'peer tail mismatch');
  await confirm(rpc,last,depth);
  const post=await rpc.probe(from);
  subset(post,page.blocks.slice(0,count).map(b=>b.hash),page.removed);
  overlap(post,page.blocks.map(b=>b.hash),page.removed);
  return {count,blue:last.blue};
}
function smallEnough(estimate,minimum){
  const n=estimate.sizes.reduce((a,b)=>a+b,0);
  if(estimate.sizes.length===1&&n>65536)
    require(false,'single block exceeds limit','TD_SINGLE');
  return estimate.added.length<=1250&&n<=(minimum||estimate.added.length===1?65536:18000);
}
function near(live,head){
  const age=Date.now()-live.time;
  return head.daa>=live.daa&&head.daa-live.daa<=230&&age>=-15000&&age<60000;
}
// One committed page at most per pass. A second fork after a restart goes
// through the very same path and can never reuse a prior peer's responses.
export async function recoverPage({ledger,lane,rpc,other,additional,paired=false}){
  const state=recovery(ledger,lane);
  require(state?.stage==='recover','missing replay state');
  const begun=performance.now();
  const {from,path,parent,child,depth,head,top}=await discover(ledger,lane,rpc);
  if(!child||top.blue-child.blue<depth){
    const current=ledger.get(lane);
    if(!path.removed.length&&lane==='live'&&near(current,head)&&
      (child||top.blue-parent.blue<=depth)){
      ledger.put(stateKey(lane),null);
      return {settled:true,result:current};
    }
    require(false,'no confirmed prefix','TD_EMPTY');
  }
  let window=path.removed.length?Math.min(4,state.window):state.window,low=path.removed.length?0:state.floor;
  // The selected path can have a large blue-score step. Its first eligible
  // child's score determines the smallest useful probe.
  const first=child.blue-parent.blue;
  // A small count can contain large signatures. Bound requests by the last
  // successful size and never immediately repeat a rejected larger request.
  const bounded=lane==='live';
  let ceiling=bounded?Math.max(256,first):4096;
  if(bounded&&!low)window=Math.min(window,ceiling);
  const width=()=>Math.max(first,window);
  for(let tries=0;tries<9;tries++){
    const depthRequest=cap(top.blue,parent.blue,width(),depth);
    try{
      const start=performance.now();const forward=bounded&&!path.removed.length&&top.blue-parent.blue>512&&!ledger.get('recheckPublication');
      const firstPeer=forward&&additional&&!transportMisses&&tries===0?await other():null;
      const secondPeer=firstPeer?await additional(firstPeer):null;
      // Use the existing 18k absolute bound. Keep extra space for accepted
      // groups that can arrive during the depth-limited request. Never
      // grow after a transport error or during rewind/restore.
      const direct=forward&&paired&&!transportMisses&&!tries;
      const rss=process.memoryUsage().rss/1048576;
      const budget=transportMisses?3200:direct?(rss<560?15600:rss<710?11520:6000):secondPeer?9600:6000;
      const summary=forward
        ?await forwardCounts(rpc,from,path,parent,top,depth,tries===0&&!transportMisses?Math.min(256,Math.max(direct?240:secondPeer?160:112,window)):width(),budget)
        :await readPrefix(rpc,from,depthRequest,'primary count');
      if(summary.width)window=Math.max(first,summary.width);
      const counted=performance.now();overlap(path,summary.added,summary.removed);
      if(!summary.added.length){
        if(window>=4096)break;
        low=window;
        window=Math.min(4096,Math.max(2*window,Math.min(4096,first+1)));
        continue;
      }
      if(!smallEnough(summary,window<=first))throw Object.assign(Error('dense page'),{code:'TD_DENSE'});
      // Recompute from a fresh high score so a slow probe cannot accidentally
      // append another large span while the node is processing the request.
      const divided=secondPeer?await dividedRead(rpc,firstPeer,secondPeer,parent,child,from,depth,width(),summary):null;
      const pair=divided??(forward?await pairRead(rpc,other,parent,child,from,depth,width()):null);
      const sink=pair?top:await rpc.header((await rpc.info()).sink);
      let page=pair?.page??await readPrefix(rpc,from,cap(sink.blue,parent.blue,width(),depth),'primary full',true);
      const received=performance.now();const observed=page.blocks.map(b=>b.hash);
      let ids=observed;
      overlap(path,ids,page.removed);
      overlap(summary,ids,page.removed);
      require(ids.length>0&&ids[0]===child.hash&&page.blocks[0].daa===child.daa&&
        page.blocks[0].time===child.time);
      const startup=state.reason==='startup'&&!page.removed.length&&!ledger.get('recheckPublication')&&
        head.daa-parent.daa<=500&&Date.now()-parent.time<=90000;
      const proof=divided?await dividedProof(pair,from,page,depth,parent):
        pair&&rpc.controls&&pair.peer.rpc.controls?await pairedEnd(rpc,from,parent,page,pair.peer,depth):
        // Require agreement even on a live prefix that appears empty.
        pair||lane==='live'||page.removed.length||page.blocks.some(b=>b.transactions.length)
        ?await witness(other,from,page,depth,parent,child,width(),pair?.peer):null;
      const attested=performance.now();const truncated=proof&&proof.count<ids.length;
      if(truncated){
        page={removed:page.removed,blocks:page.blocks.slice(0,proof.count)};
        ids=ids.slice(0,proof.count);
      }
      const tail=page.blocks.at(-1),last=proof?.last??await rpc.header(tail.hash);
      require(last.hash===tail.hash&&last.daa===tail.daa&&last.time===tail.time&&
        last.parent===(ids.at(-2)??parent.hash)&&(!proof||proof.blue===last.blue));
      const now=proof?.head??(await confirm(rpc,last,depth)).head;
      const post=proof?.post??await rpc.probe(from);
      subset(post,ids,page.removed);
      if(truncated)overlap(post,observed,page.removed);
      const nextId=post.added[ids.length];
      const boundary=nextId&&near(tail,now)?await rpc.header(nextId):null;
      if(boundary)require(boundary.selected&&boundary.parent===last.hash);
      // Judge completeness at the observation used to request Full. A
      // successor can mature while we cross-check a page on a second peer.
      // The tail still needs the live depth and a complete new path above.
      const current=!truncated&&near(tail,now)&&(boundary?sink.blue-boundary.blue<depth:sink.blue-last.blue<=depth);
      const count=summary.sizes.reduce((a,b)=>a+b,0);
      const next=count<4100?Math.min(1024,Math.max(16,window*2)):
        count>13500&&ids.length>1?Math.max(1,Math.floor(window*.65)):window;
      // A light successful page used to double the window right back
      // into the transport failure. Bound the next request until the
      // current recovery settles. Keep tight density limits and permit
      // small retries to grow back to the normal startup window.
      const retry=state.reason==='retry prefix';
      // A transient transport retry should not cap every subsequent
      // page at 96 once the load is low again. Grow against count, not latency.
      const target=count>0&&count<9000&&window>=16
        ?Math.min(2*window,Math.floor(12000*window/count)):next;
      if(bounded&&window<256&&count>1024&&received-counted>5500)ceiling=Math.min(ceiling,window);
      const resume=lane==='history'||current?null:
        {...state,cursor:tail.hash,reason:startup?'startup':retry?'retry prefix':'catch up',
         window:Math.min(ceiling,bounded?target:retry?Math.min(next,Math.max(96,state.window)):next),floor:0};
      const ready=performance.now();
      const result=ledger.apply(lane,from,page,{parent,replay:resume});
      if(bounded&&resume){
        const t=[begun,start,counted,received,attested,ready,performance.now()];
        console.log(JSON.stringify({time:new Date().toISOString(),event:'increment',network:ledger.network,daa:result.daa,sourceMs:pair?.ms,rotate:pair?.slow,
          window,count,blocks:ids.length,paired:direct,rssMiB:Math.ceil(process.memoryUsage().rss/1048576),
          readers:direct?[rpc,pair.peer.rpc].map(c=>digest(c.endpointUrl).slice(0,10)):undefined,
          ms:t.slice(1).map((n,i)=>Math.round(n-t[i]))}));
      }
      return {result,settled:!resume,rewound:path.removed.length,slow:pair?.slow,observation:now,divided:!!divided,promote:pair?.promote,missed:pair?.missed};
    }catch(e){
      if(e.code==='TD_REPLAY_READ'||e.code==='TD_PEER_EMPTY'){
        if(bounded)transportMisses++;
        mark(ledger,lane,'retry prefix','recover',Math.max(1,Math.floor(window/2)));
        throw e;
      }
      if(e.code!=='TD_DENSE')throw e;
      if(window<=1)require(false,'no smaller bounded prefix','TD_SINGLE');
      if(window<=low+1)low=0;
      window=Math.max(1,Math.floor((low+window)/2));
      if(bounded)ceiling=Math.min(ceiling,window);
    }
  }
  mark(ledger,lane,'probe again','recover',window,low);
  require(false,'bounded probe exhausted','TD_EMPTY');
}
