// Public, read-only VSPC acquisition. A page is relative to the caller's
// cursor. The ledger must apply removals before additions, then commit the
// page and progress together. An empty page alone never establishes coverage.
const id = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const coinbase = '01' + '00'.repeat(19);

function check(ok, message = 'Malformed accepted-chain page') {
  if (!ok) throw Error(message);
}

function uint(n, max) {
  check(Number.isInteger(n) && n >= 0 && n <= max);
  return n;
}

function u64(n) {
  check(typeof n === 'bigint' && n >= 0n && n <= 0xffffffffffffffffn);
  return n.toString();
}

function safe(n) {
  u64(n);
  return uint(Number(n), Number.MAX_SAFE_INTEGER);
}

// Bound retained data independently of the node's VSPC work limit. The SDK
// decodes one complete reply before exposing it, so never prefetch pages.
export function overflow(kind) {
  const error = Error('Malformed accepted-chain page: '+kind);
  error.code = kind==='removal bound' ? 'TD_DEEP' : 'TD_DENSE';
  throw error;
}
export function hashes(from,reply) {
  const {addedChainBlockHashes:added,removedChainBlockHashes:removed}=reply;
  check(id(from)&&Array.isArray(added)&&Array.isArray(removed));
  if(removed.length>16384)overflow('removal bound');
  if(added.length>16384)overflow('addition bound');
  const seen=new Set(removed);
  check(seen.size===removed.length&&removed.every(id)&&(!removed.length||removed[0]===from),'Invalid chain rewind');
  seen.add(from);
  for(const h of added){check(id(h)&&!seen.has(h));seen.add(h)}
  return {added,removed};
}
export function normalize(k, from, reply) {
  hashes(from,reply);
  const {addedChainBlockHashes: added, removedChainBlockHashes: removed,
    chainBlockAcceptedTransactions: batches} = reply;
  check(Array.isArray(added) && Array.isArray(removed) && Array.isArray(batches) &&
    added.length === batches.length && added.length <= 16384 && removed.length <= 16384);
  const seen = new Set(removed);
  check(seen.size === removed.length && removed.every(id) && (!removed.length || removed[0] === from),
    'Invalid chain rewind');
  seen.add(from);
  const transactionIds = new Set();
  let transactionsLeft = 65536, itemsLeft = 262144, hexLeft = 128 * 1024 * 1024;
  function hex(value, min = 0) {
    check(typeof value === 'string' && value.length >= min && value.length % 2 === 0);
    if((hexLeft-=value.length)<0)overflow('hex bound');
    check(!/[^a-f0-9]/.test(value));
    return value;
  }
  const blocks = [];
  for (const [i, batch] of batches.entries()) {
    const h = batch.chainBlockHeader, hash = added[i], rows = batch.acceptedTransactions;
    check(id(hash) && h?.hash === hash && !seen.has(hash) && Array.isArray(rows));
    if((transactionsLeft-=rows.length)<0)overflow('entry bound');
    seen.add(hash);
    const block = {hash, daa: safe(h.daaScore), time: safe(h.timestamp), transactions: []};
    for (const [position,tx] of rows.entries()) {
      check(Array.isArray(tx.inputs) && Array.isArray(tx.outputs));
      if((itemsLeft-=tx.inputs.length+tx.outputs.length)<0)overflow('item bound');
      if (tx.subnetworkId === coinbase) {
        check(!tx.inputs.length && tx.outputs.every(o => o.covenant == null));
        continue;
      }
      check(tx.inputs.length && id(tx.verboseData?.transactionId) && typeof tx.subnetworkId === 'string' &&
        /^[0-9a-f]{40}$/.test(tx.subnetworkId) && (tx.version === 0 || tx.version === 1));
      check(!transactionIds.has(tx.verboseData.transactionId), 'Repeated accepted transaction');
      transactionIds.add(tx.verboseData.transactionId);
      // Never discard a spend just because it has no covenant successor.
      // Keep v1 funding (including KCC-23 preparations) and ambiguous inputs.
      const spent = Array.from(tx.inputs, input => {
        const entry = input.verboseData?.utxoEntry;
        if (!entry || !Object.hasOwn(entry, 'covenantId')) return null;
        check(entry.covenantId == null || id(entry.covenantId));
        return {value: u64(entry.amount), scriptPublicKey: hex(entry.scriptPublicKey, 4),
          covenantId: entry.covenantId ?? null};
      });
      if (tx.version === 0 && !tx.outputs.some(o => o.covenant != null) &&
          spent.every(o => o && o.covenantId === null)) continue;
      const row = {
        id: tx.verboseData.transactionId, version: tx.version, subnetworkId: tx.subnetworkId,
        lockTime: u64(tx.lockTime), gas: u64(tx.gas), storageMass: u64(tx.storageMass),
        payload: hex(tx.payload), spent, accepted:{block:hash,position},
        inputs: Array.from(tx.inputs, input => {
          const point = input.previousOutpoint;
          check(id(point?.transactionId));
          return {transactionId: point.transactionId, index: uint(point.index, 0xffffffff),
            sequence: u64(input.sequence), signatureScript: hex(input.signatureScript),
            sigOpCount: uint(input.sigOpCount, 255), computeBudget: uint(input.computeBudget, 65535)};
        }),
        outputs: Array.from(tx.outputs, ({value, scriptPublicKey, covenant}) => {
          let binding = null;
          if (covenant != null) {
            check(id(covenant.covenantId));
            binding = {covenantId: covenant.covenantId,
              authorizingInput: uint(covenant.authorizingInput, Math.min(65535, tx.inputs.length - 1))};
          }
          return {value: u64(value), scriptPublicKey: hex(scriptPublicKey, 4), covenant: binding};
        }),
      };
      // Hash the same transaction data we return. The ID does not authenticate
      // witness bytes, RPC-reported spent entries, or selected-chain membership.
      const body = new k.Transaction({
        version: row.version, subnetworkId: row.subnetworkId, payload: row.payload,
        lockTime: tx.lockTime, gas: tx.gas, storageMass: tx.storageMass,
        inputs: row.inputs.map(({transactionId, index, sequence, ...input}) =>
          ({...input, previousOutpoint: {transactionId, index}, sequence: BigInt(sequence)})),
        outputs: row.outputs.map(({value, scriptPublicKey, covenant}) =>
          ({value: BigInt(value), scriptPublicKey, ...(covenant ? {covenant} : {})})),
      });
      try {
        const actual = body.finalize();
        try { check(actual.toString() === row.id, 'Accepted transaction ID mismatch'); }
        finally { actual.free(); }
      } finally { body.free(); }
      block.transactions.push(row);
    }
    blocks.push(block);
  }
  return {blocks, removed: [...removed]};
}

async function bounded(task, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Error('Kaspa RPC timeout')), ms);
  });
  try { return await Promise.race([task, timeout]); }
  finally { clearTimeout(timer); }
}

async function disconnect(rpc) {
  if (!rpc) return;
  try { await bounded(rpc.disconnect(), 2500); } catch { /* Already offline. */ }
  finally { rpc.free(); }
}

const seenStatus=new WeakMap();
async function status(rpc,network,header=false) {
  if(header&&performance.now()-(seenStatus.get(rpc)??-Infinity)<3000)return;
  const server = await bounded(rpc.getServerInfo(), 8000);
  check(server.networkId === network && server.isSynced === true, 'Wrong network or unsynced Kaspa node');
  seenStatus.set(rpc,performance.now());
}

async function open(k, network, url) {
  const endpoint = new URL(url);
  check(['ws:', 'wss:'].includes(endpoint.protocol) && !endpoint.username && !endpoint.password &&
    !endpoint.hash, 'Invalid Kaspa wRPC endpoint');
  const rpc = new k.RpcClient({url, networkId: network});
  try {
    await bounded(rpc.connect({strategy: 'fallback', timeoutDuration: 7000, blockAsyncConnect: true}), 9000);
    await status(rpc, network);
    return rpc;
  } catch (e) {
    await disconnect(rpc);
    throw e;
  }
}

// On a dense archival page, ask the node for a shorter prefix from the
// same cursor. Confirmation distance is measured in blue score units.
// Do not advance the cursor on a transport error or missing block.
async function blue(rpc,hash) {
  const response=await bounded(rpc.getBlock({hash,includeTransactions:false}),8000);
  const h=response.block?.header;
  try{
    check(h?.hash===hash && typeof h.blueScore==='bigint' && h.blueScore>=0n,'Invalid blue score');
    return h.blueScore;
  }finally{h?.free?.()}
}
async function read(k, rpc, network, hash, confirmations, window, deadline=45000) {
  await status(rpc, network);
  if(window){
    const dag=await bounded(rpc.getBlockDagInfo(),8000);
    check(dag.network===network&&id(dag.sink),'Invalid archive status');
    const [high,low]=await Promise.all([blue(rpc,dag.sink),blue(rpc,hash)]);
    const cap=high-low-BigInt(window);
    if(cap>confirmations)confirmations=cap;
  }
  let expired = false;
  const task = rpc.getVirtualChainFromBlockV2({
    startHash: hash, dataVerbosityLevel: 'Full', minConfirmationCount: confirmations,
  }).then(reply => {
    try { if (!expired) return normalize(k, hash, reply); }
    finally {
      const batches = reply?.chainBlockAcceptedTransactions;
      if (Array.isArray(batches)) for (const b of batches) b?.chainBlockHeader?.free?.();
    }
  });
  try { return await bounded(task, deadline); }
  finally { expired = true; }
}

// V1 gives the selected path without decoding a full page of bodies.
// The V2 count probe deliberately returns no transaction data to callers.
async function inspect(rpc,hash){
  check(id(hash));
  const {block}=await bounded(rpc.getBlock({hash,includeTransactions:false}),8000);
  const h=block?.header,v=block?.verboseData;
  try{
    check(h?.hash===hash&&id(v?.selectedParentHash)&&typeof v.isChainBlock==='boolean','Missing selected header');
    return {hash,parent:v.selectedParentHash,selected:v.isChainBlock,
      daa:safe(h.daaScore),time:safe(h.timestamp),blue:safe(h.blueScore)};
  }finally{h?.free?.()}
}
// Only the width of the next accepted prefix is needed here. Never
// materialize thousands of placeholder V2 transaction objects to count them.
async function acceptanceCounts(rpc,hash,depth) {
  const reply=await bounded(rpc.getVirtualChainFromBlock({
    startHash:hash,includeAcceptedTransactionIds:true,minConfirmationCount:depth
  }),45000);
  const {added,removed}=hashes(hash,reply);
  const groups=reply.acceptedTransactionIds;
  check(Array.isArray(groups)&&groups.length===added.length,'acceptance group count');
  const sizes=groups.map((g,n)=>{
    check(g.acceptingBlockHash===added[n]&&Array.isArray(g.acceptedTransactionIds)&&
      g.acceptedTransactionIds.every(id),'acceptance group identity');
    return g.acceptedTransactionIds.length;
  });
  return {added,removed,sizes};
}
export async function connect(k,network,url,confirmations=12n) {
  check(['mainnet','testnet-10'].includes(network)&&url&&confirmations===12n,'Explicit network, source and depth required');
  const primary=await open(k,network,url),endpointUrl=url;
  let active,closing,pruningPoint;
  async function info() {
    check(!closing, 'Chain source closed');
    const [, dag] = await Promise.all([status(primary, network), bounded(primary.getBlockDagInfo(), 8000)]);
    check(dag.network === network && id(dag.sink) && id(dag.pruningPointHash), 'Invalid Kaspa chain status');
    pruningPoint = dag.pruningPointHash;
    return {sink: dag.sink, pruningPoint, daa: safe(dag.virtualDaaScore)};
  }
  function fetchPage(hash,window){return read(k,primary,network,hash,confirmations,window)}
  async function page(hash,window=0) {
    check(!closing && !active && id(hash), 'Closed, busy or invalid chain cursor');
    check(Number.isInteger(window)&&window>=0&&window<=4096,'Invalid archive window');
    active = fetchPage(hash,window);
    try { return await active; }
    finally { active = undefined; }
  }
  function close(){
    return closing??=(async()=>{await active?.catch(()=>{});await disconnect(primary)})();
  }
  async function query(hash,task){
    check(!closing&&!active&&id(hash),'Closed, busy or invalid chain cursor');
    active=(async()=>{await status(primary,network,true);return task()})();
    try{return await active}finally{active=undefined}
  }
  const probe=(hash,minConfirmationCount=0)=>query(hash,async()=>hashes(hash,await bounded(
    primary.getVirtualChainFromBlock({startHash:hash,includeAcceptedTransactionIds:false,minConfirmationCount}),16000)));
  const header=hash=>query(hash,()=>inspect(primary,hash));
  const prefix=(hash,depth,full=false,deadline)=>query(hash,()=>{
    check(typeof depth==='bigint'&&depth>=confirmations&&depth<=0xffffffffffffffffn,'Invalid confirmation depth');
    return full?read(k,primary,network,hash,depth,0,deadline):acceptanceCounts(primary,hash,depth);
  });

  const filtered=(from,path,policy,witness)=>query(from,()=>nodePage(k,primary,network,from,path,policy,witness));
  // Only metadata for this cursor. Drain all work before releasing the
  // connection. A client still has at most one body page active.
  function controls(from,needed,includePath=false){
    return query(from,async()=>{
      check(needed.length<=2&&needed.every(id),'header bundle');
      const jobs=await Promise.allSettled([
        (async()=>{
          const head=await info();
          return {head,top:await inspect(primary,head.sink)};
        })(),
        includePath?bounded(primary.getVirtualChainFromBlock({
          startHash:from,includeAcceptedTransactionIds:false,minConfirmationCount:0
        }),16000).then(v=>hashes(from,v)):null,
        ...needed.map(h=>inspect(primary,h))
      ]);
      for(const result of jobs)if(result.status==='rejected')throw result.reason;
      const [tip,path,...headers]=jobs.map(r=>r.value);
      return {...tip,path,headers};
    });
  }
  return Object.freeze({info,page,close,probe,header,prefix,controls,filtered,endpointUrl});
}

import {createConnection as dialFeed} from 'node:net';
import {lstatSync as feedStat} from 'node:fs';

// A reply is relative to the durable cursor. No subscription state survives
// a disconnect. Every request carries the current set of recognized families.
async function receiveFeed(request){
  const path=process.env.KCC20_SOCKET;
  const unavailable=()=>Object.assign(Error('local reader unavailable'),{code:'TD_FEED_WAIT'});
  const s=feedStat(path,{throwIfNoEntry:false});
  if(!s)throw unavailable();
  check(s.isSocket()&&s.uid===process.getuid()&&(s.mode&0o777)===0o600,'private feed ownership');
  const payload=Buffer.from(JSON.stringify(request));
  check(payload.length<=1048576,'feed policy too large');
  const header=Buffer.alloc(4);header.writeUInt32BE(payload.length);
  const socket=dialFeed({path});
  let count=0,frame,size;
  const timeout=setTimeout(()=>socket.destroy(unavailable()),20000);
  try{
    socket.write(header);socket.write(payload);
    const prefix=Buffer.alloc(4);
    for await(const piece of socket){
      let at=0;
      if(count<4){
        at=piece.copy(prefix,count,0,Math.min(piece.length,4-count));
        count+=at;
        if(count<4)continue;
        size=prefix.readUInt32BE();
        if(!size)throw unavailable();
        check(size<=22*1024*1024,'node reply too large');
        frame=Buffer.alloc(size);
      }
      check(count-4+piece.length-at<=size,'node reply overflow');
      count+=piece.copy(frame,count-4,at);
      if(count===4+size)return {data:JSON.parse(frame.toString('utf8')),bytes:size+4};
    }
    throw unavailable();
  }catch(e){
    if(['ECONNREFUSED','ENOENT','EPIPE','ECONNRESET'].includes(e.code))throw unavailable();
    throw e;
  }finally{clearTimeout(timeout);socket.destroy()}
}
function decodeNative(row){
  check(Array.isArray(row)&&row.length===11);
  const [,transactionId,version,subnetworkId,lock,fee,mass,payload,inputs,outputs,spent]=row;
  check(inputs.length===spent.length);
  return {verboseData:{transactionId},version,subnetworkId,lockTime:BigInt(lock),gas:BigInt(fee),storageMass:BigInt(mass),payload,
    inputs:inputs.map(([prev,index,seq,signatureScript,sigOpCount,computeBudget],i)=>{
      const [amount,scriptPublicKey,covenantId]=spent[i];
      return {previousOutpoint:{transactionId:prev,index},sequence:BigInt(seq),signatureScript,sigOpCount,computeBudget,
        verboseData:{utxoEntry:{amount:BigInt(amount),scriptPublicKey,covenantId}}};
    }),
    outputs:outputs.map(([value,scriptPublicKey,b])=>({value:BigInt(value),scriptPublicKey,
      covenant:b===null?null:{covenantId:b[0],authorizingInput:b[1]}}))};
}
async function nodePage(k,rpc,network,from,path,policy,witness){
  const {data,bytes}=await receiveFeed({v:1,network,from,path,...policy});
  check(data.v===1&&data.network===network&&data.from===from&&Array.isArray(data.blocks)&&
    data.blocks.length>0&&data.blocks.length<=path.length,'feed envelope');
  // Bound the fallback before asking the peer for any transaction bodies.
  // Never split an accepting block, and never commit a truncated block.
  check(witness===true||(witness==='range'&&network==='testnet-10'),'invalid corroboration mode');
  if(witness==='range'){
    let count=0;
    for(const [i,b] of data.blocks.entries()){
      count+=uint(b[3],0xffffffff);
      if(count>3200){
        if(!i)throw Object.assign(Error('large peer window'),{code:'TD_WITNESS_UNAVAILABLE',category:'wide'});
        data.hits=Math.max(0,uint(data.hits,data.blocks.length)-(data.blocks.length-i));
        data.blocks.length=i;
        break;
      }
    }
  }
  const added=path.slice(0,data.blocks.length),positions=new Map();
  let seen=0,sent=0;
  const batches=data.blocks.map(([hash,daa,time,width,rows],i)=>{
    check(hash===added[i]&&Array.isArray(rows)&&rows.length<=uint(width,0xffffffff),'feed prefix');
    seen+=width;sent+=rows.length;
    let previous=-1;
    const acceptedTransactions=rows.map(row=>{
      const position=uint(row[0],width-1);
      check(position>previous&&!positions.has(row[1]),'feed order');
      positions.set(row[1],position);previous=position;
      return decodeNative(row);
    });
    return {chainBlockHeader:{hash,daaScore:BigInt(daa),timestamp:BigInt(time)},acceptedTransactions};
  });
  function convert(chainBlockAcceptedTransactions){
    return normalize(k,from,{addedChainBlockHashes:added,removedChainBlockHashes:[],chainBlockAcceptedTransactions});
  }
  const page=convert(batches);
  if(sent){
    // The local node and the independent peer must agree on the entire
    // selected candidate including its witness and the spent entry.
    const proof=witness==='range'
      ?await candidateEvidence(rpc,from,batches,positions,data.blocks):[];
    if(witness!=='range')for(const {chainBlockHeader,acceptedTransactions} of batches){
      const txs=[];
      for(let i=0;i<acceptedTransactions.length;i+=8192){
        const transactionIds=acceptedTransactions.slice(i,i+8192).map(tx=>tx.verboseData.transactionId);
        let answer;
        try{
          answer=await bounded(rpc.getTransactionsByAcceptingBlock({
            acceptingBlock:{hash:chainBlockHeader.hash},transactionIds}),10000);
        }catch(failure){
          // Only errors from the call itself are eligible. Keep response checks outside.
          const msg=String(failure?.message??failure);
          if(/timeout|timed out|connect|closed|websocket|transport|method not found|not (?:supported|implemented)|unavailable/i.test(msg))
            throw Object.assign(Error('peer transport unavailable'),{code:'TD_WITNESS_UNAVAILABLE',
              category:/method not found|not (?:supported|implemented)/i.test(msg)?'method':
                /timeout|timed out/i.test(msg)?'timeout':/closed|connect|websocket/i.test(msg)?'connection':'transport'});
          throw Object.assign(Error('peer witness read refused'),{feedStage:'peer lookup'});
        }
        check(answer.transactions?.length===transactionIds.length,'incomplete peer evidence');
        for(const [j,tx] of answer.transactions.entries()){
          check(tx.verboseData?.transactionId===transactionIds[j],'peer evidence order');
          txs.push(tx);
        }
      }
      proof.push({chainBlockHeader,acceptedTransactions:txs});
    }
    check(JSON.stringify(convert(proof))===JSON.stringify(page),'peer evidence disagreement');
  }
  for(const b of page.blocks)for(const t of b.transactions)t.accepted.position=positions.get(t.id);
  page.feed={hits:uint(data.hits,added.length),blocks:added.length,seen,sent,bytes};
  return page;
}

// Older peers can serve a confirmed V2 window even when a by-ID call
// disconnects the socket. Ask for the span between candidate blocks only.
// The node still selects the candidates. The peer supplies the full evidence
// at the same acceptance positions. Neither source may move the cursor alone.
async function candidateEvidence(rpc,from,batches,positions,blocks){
  const first=batches.findIndex(b=>b.acceptedTransactions.length);
  const last=batches.findLastIndex(b=>b.acceptedTransactions.length);
  check(first>=0&&last>=first,'empty witness request');
  const start=first?batches[first-1].chainBlockHeader.hash:from;
  const finish=batches[last].chainBlockHeader.hash;
  const end=await inspect(rpc,finish);
  check(end.selected&&end.hash===finish,'unselected candidate block');
  const dag=await bounded(rpc.getBlockDagInfo(),8000);
  check(dag.network==='testnet-10'&&id(dag.sink),'wrong candidate network');
  const tip=await inspect(rpc,dag.sink);
  const depth=tip.blue-end.blue;
  if(!tip.selected||depth<=12)throw Object.assign(Error('candidate depth changed'),{code:'TD_DRIFT'});
  const release=groups=>{
    if(Array.isArray(groups))for(const group of groups)group?.chainBlockHeader?.free?.();
  };
  let reply,expired=false;
  try{
    const task=rpc.getVirtualChainFromBlockV2({startHash:start,
      minConfirmationCount:BigInt(depth-1),dataVerbosityLevel:'Full'}).then(result=>{
        if(expired)release(result?.chainBlockAcceptedTransactions);
        return result;
      });
    reply=await bounded(task,18000);
  }catch(error){
    expired=true;
    if(/timeout|timed out|connect|closed|websocket|transport|unavailable/i.test(String(error?.message??error)))
      throw Object.assign(Error('peer range unavailable'),{code:'TD_WITNESS_UNAVAILABLE',category:'range'});
    throw error;
  }
  const groups=reply.chainBlockAcceptedTransactions;
  try{
    const {added,removed}=hashes(start,reply);
    check(!removed.length&&Array.isArray(groups)&&groups.length===added.length,'witness branch changed');
    const proof=[];
    for(const [i,b] of batches.entries()){
      const chainBlockHeader=b.chainBlockHeader;
      const txs=[];
      if(i>=first&&i<=last){
        const index=i-first;
        if(index>=added.length)
          throw Object.assign(Error('short peer window'),{code:'TD_WITNESS_UNAVAILABLE',category:'short'});
        const g=groups[index];
        const h=g?.chainBlockHeader;
        check(added[index]===chainBlockHeader.hash&&h?.hash===chainBlockHeader.hash&&
          h.daaScore===chainBlockHeader.daaScore&&h.timestamp===chainBlockHeader.timestamp&&
          Array.isArray(g.acceptedTransactions)&&g.acceptedTransactions.length===blocks[i][3],
          'peer candidate path mismatch');
        for(const tx of b.acceptedTransactions){
          const id=tx.verboseData.transactionId;
          const row=g.acceptedTransactions[positions.get(id)];
          check(row?.verboseData?.transactionId===id,'peer acceptance mismatch');
          txs.push(row);
        }
      }
      proof.push({chainBlockHeader,acceptedTransactions:txs});
    }
    return proof;
  }finally{release(groups)}
}
