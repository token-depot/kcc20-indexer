// One service writer per dedicated web directory. Never put the Ed25519 key,
// proof store or trusted checkpoint there. latest.json is an atomic copy of
// <network>/<sequence>/manifest.json. Clients derive paths from verified data.
import {createHash,createPublicKey,ECDH,randomUUID} from 'node:crypto';
import {constants} from 'node:fs';
import {chmod,lstat,mkdir,mkdtemp,open,readdir,rename,rmdir,unlink} from 'node:fs/promises';
import {isAbsolute,join,resolve} from 'node:path';
import {digest,sign,verify} from './manifest.mjs';

const names = ['catalog.json','hints.json','changes.json'];
const documents = [...names,'manifest.json'];
const manifestLimit = 8192, budget = 256*1024*1024, generationLimit = (budget-manifestLimit)/2;
const minimumAge = 3*60*60*1000;
const flags = constants.O_NOFOLLOW | constants.O_NONBLOCK;
const writers = new Set();
const json = value => Buffer.from(JSON.stringify(value));
const hash = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const unsigned = n => Number.isSafeInteger(n) && n >= 0;
const sha = value => createHash('sha256').update(value).digest('hex');
const byId = (a,b) => a.cid < b.cid ? -1 : a.cid > b.cid ? 1 : 0;
function check(ok,reason) {
  if (!ok) throw Error('Index publication '+reason);
}
function exact(obj,required,optional=[]) {
  check(obj && typeof obj==='object' && [Object.prototype,null].includes(Object.getPrototypeOf(obj)) &&
    required.every(key=>Object.hasOwn(obj,key)) && Reflect.ownKeys(obj).every(key=>{
      const d = Object.getOwnPropertyDescriptor(obj,key);
      return (required.includes(key) || optional.includes(key)) && d?.enumerable && Object.hasOwn(d,'value');
    }),'schema');
}
function array(input,copy,max) {
  check(Array.isArray(input) && Object.getPrototypeOf(input)===Array.prototype &&
    input.length<=max && Reflect.ownKeys(input).length===input.length+1,'array');
  return Array.from({length:input.length},(_,i)=>{
    const d = Object.getOwnPropertyDescriptor(input,i);
    check(d?.enumerable && Object.hasOwn(d,'value'),'element');
    return copy(d.value);
  });
}
const amounts = ['maximumIssuable','totalIssued','totalBurned','outstanding'];
function family(row) {
  exact(row,['cid','source',...amounts,'holderCount','status'],['symbol','name','decimals']);
  const {cid,source,holderCount,status} = row;
  check(hash(cid) && ['declaration','enrollment','unlabelled','conflict'].includes(source) &&
    ['complete','partial','conflict'].includes(status) && (holderCount===null || unsigned(holderCount)),'family');
  const result = {cid,source};
  for (const key of ['symbol','name']) if (Object.hasOwn(row,key)) {
    const v = row[key];
    check(v===null || typeof v==='string' && /^[\p{L}\p{N} ._+\-]{1,64}$/u.test(v) &&
      !/^[a-f0-9]{64}$/i.test(v),'label');
    result[key] = v;
  }
  if (Object.hasOwn(row,'decimals')) {
    check(row.decimals===null || unsigned(row.decimals) && row.decimals<=18,'decimals');
    result.decimals = row.decimals;
  }
  for (const key of amounts) {
    const v = row[key];
    check(v===null || typeof v==='string' && /^(0|[1-9][0-9]{0,38})$/.test(v),'quantity');
    result[key] = v;
  }
  if (status==='complete') {
    check(holderCount!==null && amounts.every(k=>row[k]!==null) &&
      BigInt(row.totalIssued)-BigInt(row.totalBurned)===BigInt(row.outstanding) &&
      BigInt(row.outstanding)<=BigInt(row.maximumIssuable),'inconsistent totals');
  }
  return {...result,holderCount,status};
}
function sealed(value) {
  check(typeof value==='string' && value.length===340,'hint');
  const bytes = Buffer.from(value,'base64');
  check(bytes.length===253 && bytes.toString('base64')===value && [2,3].includes(bytes[0]),'hint');
  ECDH.convertKey(bytes.subarray(0,33),'secp256k1');
  return value;
}
function snapshot(network,report) {
  exact(report,['catalog','hints','stamp']);
  const {catalog,stamp} = report;
  exact(catalog,['network','coverage','families']);
  exact(stamp,['time','tip','daa']);
  check(catalog.network===network && unsigned(stamp.time) && stamp.time>0 && hash(stamp.tip) &&
    unsigned(stamp.daa),'scope');
  exact(catalog.coverage,['asOf','liveTip','from','historicalTip','historyJoined','gaps']);
  const {asOf,liveTip,from,historicalTip,historyJoined,gaps} = catalog.coverage;
  check(unsigned(asOf) && asOf>0 && liveTip===stamp.tip && hash(from) &&
    (historicalTip===null || hash(historicalTip)) && typeof historyJoined==='boolean' &&
    (!historyJoined || historicalTip!==null) && unsigned(gaps),'coverage');
  const coverage = {asOf,liveTip,from,historicalTip,historyJoined,gaps};
  const families = array(catalog.families,family,Math.floor(generationLimit/150)).sort(byId);
  const hints = array(report.hints,sealed,Math.floor(generationLimit/340)).sort();
  check(!families.some((r,i)=>i && r.cid===families[i-1].cid) &&
    !hints.some((s,i)=>i && s===hints[i-1]),'duplicate');
  return {catalog:{network,coverage,families},hints,stamp:{time:stamp.time,tip:stamp.tip,daa:stamp.daa}};
}

// Full snapshots permit cold starts. In a delta, remove by CID or SHA-256
// of the old random envelope's base64 text, then apply upserts/additions.
function delta(before,after,sequence,previous) {
  const {network,coverage,families} = after.catalog;
  const old = new Map(before?.catalog.families.map(row=>[row.cid,JSON.stringify(row)]));
  const ids = new Set(families.map(row=>row.cid));
  const prior = new Set(before?.hints), current = new Set(after.hints);
  return {version:1,network,sequence,previous,coverage,families:{
    remove:[...old.keys()].filter(cid=>!ids.has(cid)),
    upsert:families.filter(row=>old.get(row.cid)!==JSON.stringify(row)),
  },hints:{
    remove:[...prior].filter(item=>!current.has(item)).map(sha).sort(),
    add:after.hints.filter(item=>!prior.has(item)),
  }};
}

async function directory(path) {
  const made = await mkdir(path,{recursive:true,mode:0o755});
  check((await lstat(path)).isDirectory(),'directory');
  if (made) await chmod(path,0o755);
}
async function sync(path) {
  const file = await open(path,constants.O_DIRECTORY|flags);
  try { await file.sync(); } finally { await file.close(); }
}
async function read(path,limit) {
  const file = await open(path,constants.O_RDONLY|flags);
  try {
    const st = await file.stat();
    check(st.isFile() && st.nlink===1 && st.size>0 && st.size<=limit,'immutable file');
    const bytes = await file.readFile();
    check(bytes.length===st.size,'changed file');
    return bytes;
  } finally { await file.close(); }
}
async function write(path,bytes) {
  const file = await open(path,'wx',0o600);
  try {
    await file.writeFile(bytes);
    await file.chmod(0o644);
    await file.sync();
  } finally { await file.close(); }
}
async function promote(dir,bytes) {
  const temp = join(dir,'.latest-'+randomUUID());
  await write(temp,bytes);
  await rename(temp,join(dir,'latest.json'));
  await sync(dir);
}
async function describe(dir,n) {
  const path = join(dir,String(n));
  check((await lstat(path)).isDirectory(),'generation directory');
  const bytes = await read(join(path,'manifest.json'),manifestLimit);
  const manifest = JSON.parse(bytes);
  const id = digest(manifest);
  check(manifest.body.sequence===n && bytes.equals(json(manifest)),'generation');
  const size = names.reduce((sum,name)=>sum+manifest.body.files[name].bytes,bytes.length);
  check(size<=generationLimit,'size');
  return {path,manifest,bytes,size,id};
}
async function authenticate(entry,network,key,prior=null) {
  const {path,manifest} = entry;
  const entries = await readdir(path);
  check(entries.length===documents.length && documents.every(name=>entries.includes(name)),'unexpected files');
  const files = Object.fromEntries(await Promise.all(names.map(async name=>
    [name,await read(join(path,name),manifest.body.files[name].bytes)])));
  const checkpoint = verify(manifest,network,files,key,prior,Number.MAX_SAFE_INTEGER);
  return {files,checkpoint};
}
async function load(entry,network,key,prior=null) {
  const {files,checkpoint} = await authenticate(entry,network,key,prior);
  const catalog = JSON.parse(files['catalog.json']), hints = JSON.parse(files['hints.json']);
  return {...entry,checkpoint,...snapshot(network,{catalog,hints,stamp:entry.manifest.body.stamp})};
}

// A complete generation may have been renamed just before process loss.
// Never replace it, skip a link or infer a clean slate from a missing pointer.
async function head(dir,network,key,checkpoint,inspect=false) {
  const entries = await readdir(dir);
  const highest = entries.reduce((n,name)=>/^[1-9][0-9]*$/.test(name)?Math.max(n,Number(name)):n,0);
  const latest = entries.includes('latest.json') ? await read(join(dir,'latest.json'),manifestLimit) : null;
  const n = latest ? JSON.parse(latest)?.body?.sequence : checkpoint?.sequence??0;
  check(unsigned(n) && (!latest || n>0) && highest>=n && highest<=n+1,'generation gap');
  let current = n ? await load(await describe(dir,n),network,key) : null;
  if (latest) check(current.bytes.equals(latest),'pointer mismatch');
  if (highest===n+1) current = await load(await describe(dir,highest),network,key,current?.checkpoint);
  if (checkpoint!==null) {
    exact(checkpoint,['sequence','digest']);
    const body = current?.manifest.body;
    check(positiveCheckpoint(checkpoint) && body &&
      (body.sequence===checkpoint.sequence && current.id===checkpoint.digest ||
       body.sequence===checkpoint.sequence+1 && body.previous===checkpoint.digest),'trusted checkpoint');
  }
  if (!inspect && current && (!latest || !current.bytes.equals(latest))) await promote(dir,current.bytes);
  return current;
}
function positiveCheckpoint(p) {
  return unsigned(p.sequence) && p.sequence>0 && hash(p.digest);
}

// Walk only the signed predecessor chain. Verify bytes before unlinking any
// retired generation. Never recursively delete foreign, linked or unsigned data.
async function retirementPlan(dir,network,key,latest) {
  const {sequence,previous,stamp} = latest.manifest.body;
  let expected = previous, total = latest.size+latest.bytes.length;
  const retired = [];
  for (let n=sequence-1;n>0;n--) {
    let entry;
    try { entry = await describe(dir,n); }
    catch (e) { if (e.code==='ENOENT') break; throw e; }
    check(entry.id===expected,'history chain');
    const body = entry.manifest.body;
    expected = body.previous;
    total += entry.size;
    if (n<sequence-1 && (stamp.time-body.stamp.time>minimumAge || total>budget)) retired.push(entry);
  }
  for (const entry of retired.reverse()) await authenticate(entry,network,key);
  return retired;
}
async function retire(dir,retired) {
  for (const entry of retired) {
    // An interrupted unlink must never leave a partial numbered generation.
    const path = join(dir,'.retired-'+randomUUID());
    await rename(entry.path,path);
    for (const name of documents) await unlink(join(path,name));
    await rmdir(path);
  }
  if (retired.length) await sync(dir);
}

// The server's retention budget is not the client download allowance. Count
// decoded JSON, including the changes file and the signed envelope, even when
// an adjacent reader would fetch only a delta. Ed25519 signatures have fixed
// encoded length, so this check needs neither a key nor a filesystem write.
export const readerLimit = 16 * 1024 * 1024;
export function checkWireSize(head,files) {
  check(Buffer.isBuffer(head) && head.length>0 && head.length<=manifestLimit,'manifest length');
  let size=head.length;
  for (const name of names) {
    const b=files[name];
    check(Buffer.isBuffer(b) && b.length>0,'wire file');
    size+=b.length;
    check(size<=readerLimit,'reader size');
  }
  return size;
}
function prepare(network,after,prior) {
  const checkpoint=prior?.checkpoint??null;
  check(!prior || positiveCheckpoint(checkpoint)&&prior.catalog.network===network,'predecessor');
  const sequence=(checkpoint?.sequence??0)+1,previous=checkpoint?.digest??null;
  check(Number.isSafeInteger(sequence),'sequence');
  if(prior) check(after.stamp.time>=(prior.stamp?.time??prior.catalog.coverage.asOf),'clock moved backward');
  const files={'catalog.json':json(after.catalog),'hints.json':json(after.hints),
    'changes.json':json(delta(prior,after,sequence,previous))};
  const sizes=Object.fromEntries(names.map(n=>[n,{bytes:files[n].length,sha256:'0'.repeat(64)}]));
  const body={version:1,network,sequence,previous,stamp:after.stamp,files:sizes};
  const bytes=checkWireSize(json({body,signature:'0'.repeat(88)}),files);
  return {sequence,previous,files,bytes};
}
export function preview(network,report,prior=null) {
  check(['mainnet','testnet-10'].includes(network),'preview network');
  const {sequence,previous,bytes}=prepare(network,snapshot(network,report),prior);
  return {sequence,previous,bytes};
}

// Deep restore may have a different active ledger, but never a different
// signing lineage. An interrupted publication requires reconciliation first.
export async function preflightPublication(root,network,key,report,checkpoint) {
  check(isAbsolute(root) && resolve(root)!=='/' && ['mainnet','testnet-10'].includes(network),'root');
  const dir=join(root,network);
  check((await lstat(root)).isDirectory() && (await lstat(dir)).isDirectory(),'directory');
  check(!writers.has(dir) && positiveCheckpoint(checkpoint),'checkpoint');
  const before=await read(join(dir,'latest.json'),manifestLimit);
  const prior=await head(dir,network,key.type==='public'?key:createPublicKey(key),checkpoint,true);
  check(prior && prior.id===checkpoint.digest && prior.checkpoint.sequence===checkpoint.sequence &&
    prior.bytes.equals(before) && before.equals(await read(join(dir,'latest.json'),manifestLimit)),'reconcile signed head');
  const result=preview(network,report,prior);
  const now=Date.now();
  check(report.catalog.coverage.historyJoined && !report.catalog.coverage.gaps &&
    [report.catalog.coverage.asOf,report.stamp.time].every(t=>now-t<120000 && t<=now+60000),'restore coverage');
  return result;
}

export async function publish(root,network,privateKey,report,checkpoint=null) {
  check(isAbsolute(root) && resolve(root)!=='/' && ['mainnet','testnet-10'].includes(network),'root');
  const dir = join(root,network);
  check(!writers.has(dir),'busy');
  writers.add(dir);
  try {
    const after = snapshot(network,report);
    const key = createPublicKey(privateKey);
    check(key.asymmetricKeyType==='ed25519','key');
    await directory(root);
    await directory(dir);
    const prior = await head(dir,network,key,checkpoint);
    if (prior) {
      const then = prior.manifest.body.stamp;
      check(after.stamp.time>=then.time,'clock moved backward');
      if (JSON.stringify(after.stamp)===JSON.stringify(then) &&
          JSON.stringify(after.catalog)===JSON.stringify(prior.catalog) &&
          JSON.stringify(after.hints)===JSON.stringify(prior.hints)) {
        await retire(dir,await retirementPlan(dir,network,key,prior));
        return prior.checkpoint;
      }
    }
    const {sequence,previous,files,bytes:predicted}=prepare(network,after,prior);
    const m = sign(network,sequence,previous,files,after.stamp,privateKey);
    const next = verify(m,network,files,key,prior?.checkpoint);
    const bytes = json(m);
    const size=checkWireSize(bytes,files);
    check(size===predicted,'generation size drift');
    const retired = await retirementPlan(dir,network,key,{manifest:m,bytes,size});
    const stage = await mkdtemp(join(dir,'.stage-'));
    for (const [name,data] of Object.entries({...files,'manifest.json':bytes})) await write(join(stage,name),data);
    await chmod(stage,0o755);
    await sync(stage);
    await rename(stage,join(dir,String(sequence)));
    await sync(dir);
    await promote(dir,bytes);
    await retire(dir,retired);
    return next;
  } finally { writers.delete(dir); }
}
