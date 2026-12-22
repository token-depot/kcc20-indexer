// @ts-check
// Sign a network snapshot and its ordered change file with a dedicated service
// key. The verifier supplies the pinned public key and its own saved checkpoint.
// File contents and chain evidence still need independent validation.
import {createHash,createPrivateKey,createPublicKey,KeyObject,sign as edSign,verify as edVerify} from 'node:crypto';

/** @typedef {{time:number,tip:string,daa:number}} Stamp */
/** @typedef {{bytes:number,sha256:string}} Entry */
/** @typedef {{version:number,network:string,sequence:number,previous:string|null,
 * stamp:Stamp,files:Record<string,Entry>}} Body */
/** @typedef {{body:Body,signature:string}} Manifest */
/** @typedef {{sequence:number,digest:string}} Checkpoint */
/** @typedef {KeyObject|string|Buffer} Key */
const names = ['catalog.json','hints.json','changes.json'];
const domain = 'td-covenant-index/manifest/v1\0';
const dayMs = 86_400_000;
const clockSkewMs = 300_000;

/** @param {unknown} condition @param {string} field */
function check(condition,field) {
  if (!condition) throw new TypeError('Invalid index manifest '+field);
}
/** @param {unknown} value @param {string[]} fields */
function exact(value,fields) {
  check(value && typeof value === 'object' && [Object.prototype,null].includes(Object.getPrototypeOf(value)) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(name=>{
      const d = Object.getOwnPropertyDescriptor(value,name);
      return d?.enumerable && Object.hasOwn(d,'value');
    }),'schema');
}
/** @param {unknown} value */
function hash(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}
/** @param {number} value */
function positive(value) {
  return Number.isSafeInteger(value) && value > 0;
}
/** @param {Buffer|string} data */
function sha(data) {
  return createHash('sha256').update(data).digest('hex');
}
/** @param {Key} input @param {'private'|'public'} type */
function serviceKey(input,type) {
  let key;
  try {
    if (input instanceof KeyObject) key = input;
    else if (typeof input === 'string' || Buffer.isBuffer(input)) {
      if (type === 'private') key = createPrivateKey(input);
      else if (input.toString().startsWith('-----BEGIN PUBLIC KEY-----')) key = createPublicKey(input);
    }
  } catch { /* Never reflect key material or crypto errors. */ }
  if (key?.type !== type || key.asymmetricKeyType !== 'ed25519') throw new TypeError('Expected Ed25519 '+type+' key');
  return key;
}

/** @param {Record<string,Buffer>} files */
function entries(files) {
  exact(files,names);
  return Object.fromEntries(names.map(name=>{
    const bytes = files[name];
    check(Buffer.isBuffer(bytes) && bytes.length > 0,'file');
    return [name,{bytes:bytes.length,sha256:sha(bytes)}];
  }));
}

// Canonical JSON field order is explicit at every level. No paths or arbitrary
// metadata supplied by the caller become part of the published object.
/** @param {Body} body @returns {Body} */
function canonical(body) {
  exact(body,['version','network','sequence','previous','stamp','files']);
  const {version,network,sequence,previous,stamp,files} = body;
  check(version === 1 && (network === 'mainnet' || network === 'testnet-10'),'scope');
  check(positive(sequence) && (sequence === 1 ? previous === null : hash(previous)),'sequence');
  exact(stamp,['time','tip','daa']);
  const {time,tip,daa} = stamp;
  check(positive(time) && hash(tip) && Number.isSafeInteger(daa) && daa >= 0,'stamp');
  exact(files,names);
  const ordered = Object.fromEntries(names.map(name=>{
    const f = files[name];
    exact(f,['bytes','sha256']);
    check(positive(f.bytes) && hash(f.sha256),'entry');
    return [name,{bytes:f.bytes,sha256:f.sha256}];
  }));
  return {version,network,sequence,previous,stamp:{time,tip,daa},files:ordered};
}
/** @param {Manifest} manifest */
function envelope(manifest) {
  exact(manifest,['body','signature']);
  const {signature} = manifest;
  check(typeof signature === 'string' && signature.length === 88,'signature');
  const bytes = Buffer.from(signature,'base64');
  check(bytes.length === 64 && bytes.toString('base64') === signature,'signature');
  return {body:canonical(manifest.body),signature};
}
/** @param {Body} body */
function message(body) {
  return Buffer.from(domain+JSON.stringify(body));
}

/** @param {string} network @param {number} sequence @param {string|null} previous
 * @param {Record<string,Buffer>} files @param {Stamp} stamp @param {Key} privateKey
 * @returns {Manifest} */
export function sign(network,sequence,previous,files,stamp,privateKey) {
  const body = canonical({version:1,network,sequence,previous,stamp,files:entries(files)});
  const signature = edSign(null,message(body),serviceKey(privateKey,'private')).toString('base64');
  return {body,signature};
}

/** Digest identifies the signed envelope. Identity alone conveys no trust.
 * @param {Manifest} manifest */
export function digest(manifest) {
  return sha(JSON.stringify(envelope(manifest)));
}

/** Bootstrap a recent complete snapshot or verify one link from a trusted prior.
 * Historical links can be old. Supply maxAgeMs on the final head before use.
 * Persist the returned checkpoint together with the checked local projection.
 * @param {Manifest} manifest @param {string} network @param {Record<string,Buffer>} files
 * @param {Key} publicKey @param {Checkpoint|null} prior @param {number} [maxAgeMs]
 * @returns {Checkpoint} */
export function verify(manifest,network,files,publicKey,prior=null,maxAgeMs) {
  const checkpoint=verifyLink(manifest,network,publicKey,prior,maxAgeMs);
  const actual = entries(files);
  for (const name of names) {
    const expected = manifest.body.files[name];
    check(expected.bytes === actual[name].bytes && expected.sha256 === actual[name].sha256,'file hash');
  }
  return checkpoint;
}

/** Manifest lineage alone cannot establish the contents of any file.
 * Require verify() on the final snapshot before use.
 * @param {Manifest} manifest @param {string} network @param {Key} publicKey
 * @param {Checkpoint|null} prior @param {number} [maxAgeMs] */
export function verifyLink(manifest,network,publicKey,prior=null,maxAgeMs) {
  const signed = envelope(manifest);
  const {body,signature} = signed;
  check(network === body.network,'network');
  check(edVerify(null,message(body),serviceKey(publicKey,'public'),Buffer.from(signature,'base64')),'signature');
  if (prior !== null) {
    exact(prior,['sequence','digest']);
    check(positive(prior.sequence) && hash(prior.digest) &&
      body.sequence === prior.sequence+1 && body.previous === prior.digest,'continuity');
  }
  const age = Date.now()-body.stamp.time;
  const limit = maxAgeMs === undefined && prior === null ? dayMs : maxAgeMs;
  check(age >= -clockSkewMs &&
    (limit === undefined || Number.isSafeInteger(limit) && limit >= 0 && age <= limit),'age');
  return {sequence:body.sequence,digest:sha(JSON.stringify(signed))};
}
