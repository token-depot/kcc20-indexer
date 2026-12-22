#!/usr/bin/env node
// Independent operator entry point. No hosted services or network defaults.
import {createPrivateKey, createPublicKey, generateKeyPairSync} from 'node:crypto';
import {existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync,
        statfsSync, writeFileSync} from 'node:fs';
import {homedir} from 'node:os';
import {isAbsolute, join, resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as delay} from 'node:timers/promises';
import {serve} from './packages/kcc20-index/lookup.mjs';
import {commitFeed} from './packages/kcc20-index/publication.mjs';
import {connect} from './packages/td-covenant-index/chain.mjs';
import {initialAnchor, filteredReader} from './packages/td-covenant-index/feed.mjs';
import {openLedger} from './packages/td-covenant-index/ledger.mjs';
import {publish} from './packages/td-covenant-index/publish.mjs';
import {classify, mark, recovery, recoverPage, selectedTip} from './packages/td-covenant-index/reorg.mjs';
import {k, check, hash} from './packages/td-covenant-index/sdk.mjs';

process.umask(0o077);
const [command, network, extra] = process.argv.slice(2);
const env = process.env;
const home = resolve(env.KCC20_HOME || join(homedir(), '.local/share/kcc20-indexer'));
const usage = 'Usage: node operator.mjs (init|run|status) (mainnet|testnet-10)  or  node operator.mjs serve';
const log = (event, data = {}) => console.log(JSON.stringify({
  time: new Date().toISOString(), network, event, ...data
}));

function privateDir(path) {
  const st = lstatSync(path);
  check(st.isDirectory() && st.uid === process.getuid() && !(st.mode & 0o077),
        'State directory must be private and owned by this account');
}
function file(path) {
  const st = lstatSync(path);
  check(st.isFile() && st.uid === process.getuid() && !(st.mode & 0o077),
        'Expected a private regular file owned by this account');
  return path;
}
function endpoint(name) {
  check(env[name], 'Set ' + name + ' to a synchronized Borsh wRPC source');
  const u = new URL(env[name]);
  const local = ['localhost','127.0.0.1','[::1]'].includes(u.hostname);
  check((u.protocol === 'wss:' || (local && u.protocol === 'ws:')) &&
        !u.username && !u.password && !u.hash && !u.search,
        'Use WSS or loopback WS without embedded credentials or query strings');
  return u.href;
}
function reserve() {
  const fs = statfsSync(home, {bigint:true});
  if (fs.bavail * fs.bsize < 2600n * 1024n * 1024n)
    throw Object.assign(Error('Insufficient space on the state filesystem'), {code:'ENOSPC'});
}

async function init(target, rpc, witness) {
  check(!existsSync(target), 'Existing state preserved. Use run to resume.');
  const first = env.KCC20_ANCHOR;
  check(!first || hash(first), 'KCC20_ANCHOR must be a lowercase block hash');
  const anchor = first ? await rpc.header(first) : await initialAnchor(rpc, await rpc.info());
  for (const source of [rpc, witness]) {
    const h = await source.header(anchor.hash);
    const top = await source.header((await source.info()).sink);
    check(h.selected && h.daa === anchor.daa && h.parent === anchor.parent &&
          h.time === anchor.time && h.blue === anchor.blue && top.selected &&
          top.blue - h.blue >= 12 && !(await source.probe(h.hash)).removed.length,
          'Sources disagree or the anchor is insufficiently confirmed');
  }
  reserve();
  const stage = mkdtempSync(join(home, '.' + network + '-init-'));
  const keys = generateKeyPairSync('ed25519');
  const save = (name, key, type) => writeFileSync(join(stage, name),
    key.export({format:'pem', type}), {flag:'wx', mode:0o600, flush:true});
  save('signing.pem', keys.privateKey, 'pkcs8');
  save('public.pem', keys.publicKey, 'spki');
  const ledger = openLedger(join(stage, network + '.db'), network, {bootstrap:anchor});
  try {
    const point = ledger.index.ctx.head();
    check(point.hash === anchor.hash && point.daa === anchor.daa, 'Initial checkpoint mismatch');
  } finally { ledger.close(); }
  check(!existsSync(target), 'State already exists');
  renameSync(stage, target);
  log('initialized', {exclusiveAnchor:anchor.hash, daa:anchor.daa, publicKey:join(target,'public.pem')});
}

async function follow(target, dbfile, url, peer) {
  check(!env.KCC20_ANCHOR, 'KCC20_ANCHOR applies only to init. Unset it to resume.');
  if (env.KCC20_SOCKET) check(isAbsolute(env.KCC20_SOCKET), 'KCC20_SOCKET must be absolute');
  const key = createPrivateKey(readFileSync(file(join(target,'signing.pem'))));
  check(key.asymmetricKeyType === 'ed25519' && createPublicKey(key).equals(
    createPublicKey(readFileSync(file(join(target,'public.pem'))))), 'Publication key mismatch');
  const root = join(target,'exports');
  const ledger = openLedger(dbfile, network);
  const filtered = env.KCC20_SOCKET && filteredReader(ledger,log);
  const recoveryGapDAA = 120;
  // Retry choices belong to a committed block, never to an RPC session.
  const slot = {};
  function deferWitness(error) {
    const {tip,daa} = ledger.get('live');
    const attempts = slot.failedAt === tip ? slot.attempts + 1 : 1;
    slot.failedAt = tip;
    slot.attempts = attempts;
    const rangeFailed = ['range','short','wide'].includes(error.category);
    const change = attempts >= 2 || error.category === 'method';
    const prefix = rangeFailed || (change && network === 'mainnet');
    if (change && !prefix) slot.rangeAt = tip;
    if (prefix) {
      // Persist the choice with the same cursor. Reconnect and backoff
      // cannot send this block back through the failing lookup method.
      const state = recovery(ledger,'live');
      if (!state || state.stage === 'recover')
        mark(ledger,'live','retry prefix','recover',state?.window ?? 96);
    }
    log('witness-deferred', {daa, attempts, category:error.category,
      action:prefix ? 'verified prefix' : change ? 'candidate window' : 'reconnect', delayMs:750});
  }
  const stop = new AbortController();
  const cancel = () => stop.abort();
  for (const sig of ['SIGINT','SIGTERM']) process.on(sig, cancel);
  let rpc, witness, nextPublish = 0, backoff = 1000;
  async function disconnect() {
    await rpc?.close();
    await witness?.close();
    rpc = witness = undefined;
  }
  try {
    check(ledger.get('operatorAnchor')?.network === network, 'Missing operator checkpoint');
    log('resume', {daa:ledger.get('live').daa, source:filtered ? 'socket' : 'wrpc'});
    while (!stop.signal.aborted) {
      let interval = 2500;
      try {
        reserve();
        rpc ??= await connect(k, network, url);
        witness ??= await connect(k, network, peer);
        const current = ledger.get('live');
        let mode = recovery(ledger,'live');
        if (mode?.stage === 'deep') throw Object.assign(Error('Deep fork'), {code:'TD_DEEP'});
        slot.moreFiltered = false;
        if (filtered && !ledger.get('recheckPublication') &&
            (!mode || ['startup','catch up'].includes(mode.reason))) {
          // Stay on bounded two-source reads from the committed block
          // until recovery settles, even if the next gap is smaller.
          slot.headDaa ??= (await witness.info()).daa;
          const lag = slot.headDaa - current.daa;
          if (lag >= recoveryGapDAA) {
            mode = mark(ledger,'live','retry prefix','recover',mode?.window ?? 96,mode?.floor ?? 0);
            log('catch-up', {daa:current.daa, lag, method:'verified prefix'});
          } else if (!mode && Date.now() - current.time > 90000) {
            mode = mark(ledger,'live','catch up','recover',96);
          }
        }
        let progress;
        if (filtered && (!mode || ['startup','catch up'].includes(mode.reason)))
          progress = await filtered(slot, witness, current, mode);
        const usedPrefix = !progress;
        if (!progress) {
          if (!mode) mark(ledger,'live','catch up','recover',96);
          const page = await recoverPage({
            ledger, lane:'live', rpc, other:async () => witness, paired:network === 'testnet-10'
          });
          progress = page.result;
          slot.headDaa = page.observation?.daa;
        }
        // An empty or pending page may have left the last head unchanged.
        // Refresh the observation on the next turn without moving the cursor.
        if (filtered && progress.tip === current.tip) delete slot.headDaa;
        if (slot.failedAt === current.tip && progress.tip !== current.tip) {
          log('witness-resumed', {daa:progress.daa, attempts:slot.attempts,
            method:usedPrefix ? 'verified prefix' : slot.rangeAt === current.tip ? 'candidate window' : 'filtered'});
          delete slot.rangeAt;
          delete slot.failedAt;
          delete slot.attempts;
        }
        const pending = recovery(ledger,'live');
        const age = Date.now() - progress.time;
        if (pending || slot.moreFiltered) interval = slot.moreFiltered ? 40 : 250;
        else if (progress.blocks > 0 && age >= -15000 && age < 60000 &&
                 (Date.now() >= nextPublish || ledger.get('recheckPublication'))) {
          for (const source of [rpc, witness]) {
            const {head} = await selectedTip(ledger,'live',source);
            check(head.daa >= progress.daa && head.daa - progress.daa <= 230, 'Publication lag');
          }
          const report = ledger.report();
          check(Date.now()-progress.time < 60000, 'Stale publication');
          const sent = await publish(root, network, key, report, ledger.get('published'));
          await commitFeed(ledger, root, sent, report, key);
          if (ledger.get('recheckPublication')) ledger.put('recheckPublication',false);
          log('published', {sequence:sent.sequence, daa:progress.daa, block:progress.tip,
                            families:report.catalog.families.length, ageMs:Date.now()-progress.time});
          nextPublish = Date.now()+60000;
        }
        backoff = 1000;
      } catch (error) {
        const reason = error.code === 'TD_FEED_WAIT' ? 'local feed unavailable' : classify(error);
        if (['TD_DEEP','TD_METADATA','TD_SINGLE'].includes(error.code)) {
          log('halt', {reason, daa:ledger.get('live').daa});
          process.exitCode = 1;
          break;
        }
        if (filtered && error.code === 'TD_WITNESS_UNAVAILABLE') {
          deferWitness(error);
          interval = 750;
        } else {
          interval = backoff;
          backoff = Math.min(60000, backoff*2);
          log('retry', {reason, delayMs:interval, daa:ledger.get('live').daa});
        }
        // Always open fresh sessions to the operator's configured sources.
        delete slot.headDaa;
        await disconnect();
      }
      await delay(interval, undefined, {signal:stop.signal}).catch(e => {
        if (e.name !== 'AbortError') throw e;
      });
    }
  } finally {
    ledger.close();
    await disconnect();
  }
}

async function main() {
  if (command === 'serve' && !network) {
    privateDir(home);
    const port = Number(env.KCC20_PORT || 8796);
    check(Number.isInteger(port) && port >= 1024 && port <= 65535, 'Invalid KCC20_PORT');
    const server = serve(home, port);
    server.on('listening', () => log('lookup', {host:'127.0.0.1',port}));
    return;
  }
  check(['init','run','status'].includes(command) && ['mainnet','testnet-10'].includes(network) &&
        extra === undefined, usage);
  if (command === 'init') mkdirSync(home, {recursive:true,mode:0o700});
  privateDir(home);
  const target = join(home,network);
  const dbfile = join(target,network+'.db');
  if (command !== 'init') {
    privateDir(target);
    file(dbfile);
  }
  if (command === 'status') {
    const db = new DatabaseSync(dbfile, {readOnly:true});
    try {
      const read = name => JSON.parse(db.prepare('SELECT value FROM meta WHERE key=?').get(name)?.value ?? 'null');
      check(read('network') === network, 'Network mismatch');
      const delivery = db.prepare('SELECT seq,daa,tip FROM ix_delivery ORDER BY seq DESC LIMIT 1').get();
      log('checkpoint', {anchor:read('operatorAnchor'),live:read('live'),recovery:read('reorg:live'),
                         recheck:read('recheckPublication'),publication:delivery ?? null});
    } finally { db.close(); }
    return;
  }
  const url = endpoint('KCC20_RPC'), peer = endpoint('KCC20_WITNESS');
  check(url !== peer, 'Choose two independent sources');
  reserve();
  // A crash releases this OS-backed SQLite lock. No stale PID file cleanup.
  const lock = new DatabaseSync(join(home, network+'.writer.lock'));
  try {
    try { lock.exec('BEGIN EXCLUSIVE'); }
    catch { throw Error('Writer lock unavailable for ' + network); }
    if (command === 'init') {
      check(!existsSync(target), 'State already exists. Use run to resume.');
      const rpc = await connect(k,network,url);
      let witness;
      try {
        witness = await connect(k,network,peer);
        await init(target,rpc,witness);
      } finally { await rpc.close(); await witness?.close(); }
    } else await follow(target,dbfile,url,peer);
  } finally { lock.close(); }
}

main().catch(error => {
  const message = String(error.message ?? error);
  console.error(message.includes('://') ? 'RPC configuration or connection failed' : message);
  process.exitCode = 1;
});

