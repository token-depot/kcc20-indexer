// @ts-check
// Everyone receives the same stream. The publisher sees the public chain
// facts. There is no per-recipient lookup, cleartext routing tag or key upload.
// Anyone with a public key can seal a hint. A successful open proves neither
// provenance nor current ownership. Check the signed feed, chain and live UTXO
// separately. Later compromise of the recipient key exposes prior envelopes.
import {createCipheriv, createECDH, hkdfSync, randomBytes} from 'node:crypto';

/** @typedef {{cid:string,transactionId:string,index:number,ownerHex:string,ownerScheme:number,
 * amountRaw:string,extensionCommitmentHex:string,scriptPublicKey:string,carrierSompi:string}} Hint */
const fields = ['cid','transactionId','index','ownerHex','ownerScheme','amountRaw',
  'extensionCommitmentHex','scriptPublicKey','carrierSompi'];
const hash = /^[0-9a-f]{64}$/;
const decimal = /^(0|[1-9][0-9]{0,19})$/;
const bodySize = 192;
const tagSize = 16;

/** @param {string} network */
function validNetwork(network) {
  return network === 'mainnet' || network === 'testnet-10';
}

/** @param {Hint} r */
function valid(r) {
  if (!r || typeof r !== 'object' ||
      ![Object.prototype,null].includes(Object.getPrototypeOf(r)) ||
      Reflect.ownKeys(r).length !== fields.length || !fields.every(name => {
        const d = Object.getOwnPropertyDescriptor(r,name);
        return d?.enumerable && Object.hasOwn(d,'value');
      })) return false;
  return r.ownerScheme === 0 && Number.isInteger(r.index) && r.index >= 0 && r.index <= 0xffffffff &&
    [r.cid,r.transactionId,r.ownerHex,r.extensionCommitmentHex].every(v => typeof v === 'string' && hash.test(v)) &&
    typeof r.scriptPublicKey === 'string' && /^0000aa20[0-9a-f]{64}87$/.test(r.scriptPublicKey) &&
    typeof r.amountRaw === 'string' && decimal.test(r.amountRaw) && BigInt(r.amountRaw) < 1n << 63n &&
    typeof r.carrierSompi === 'string' && decimal.test(r.carrierSompi) && r.carrierSompi !== '0' &&
    BigInt(r.carrierSompi) < 1n << 64n;
}

// Fixed-width public fields, little-endian integers, six random padding bytes.
/** @param {Hint} r */
function encode(r) {
  const b = randomBytes(bodySize);
  b.write(r.cid,0,32,'hex');
  b.write(r.transactionId,32,32,'hex');
  b.writeUInt32LE(r.index,64);
  b.write(r.ownerHex,68,32,'hex');
  b[100] = r.ownerScheme;
  b.writeBigUInt64LE(BigInt(r.amountRaw),101);
  b.write(r.extensionCommitmentHex,109,32,'hex');
  b.write(r.scriptPublicKey,141,37,'hex');
  b.writeBigUInt64LE(BigInt(r.carrierSompi),178);
  return b;
}

// Bind both complete public points, version and network. ECDH returns the
// shared x coordinate, so either parity of the recipient secret works.
/** @param {string} network @param {Buffer} secret @param {Buffer} ephemeral
 * @param {Buffer} recipient @param {Buffer} nonce */
function derive(network,secret,ephemeral,recipient,nonce) {
  try {
    const context = Buffer.concat([Buffer.from('td-covenant-index/receive/v1/'+network+'\0'),ephemeral,recipient]);
    return {context,key:Buffer.from(hkdfSync('sha256',secret,nonce,context,32))};
  } finally { secret.fill(0); }
}

/** @param {string} network @param {Hint} record */
export function seal(network,record) {
  if (!validNetwork(network) || !valid(record)) throw new TypeError('Unsupported receive evidence');
  const recipient = Buffer.from('02'+record.ownerHex,'hex');
  const sender = createECDH('secp256k1');
  sender.generateKeys();
  const ephemeral = sender.getPublicKey(null,'compressed');
  const nonce = randomBytes(12);
  let secret;
  try { secret = sender.computeSecret(recipient); }
  catch { throw new TypeError('Unsupported receive evidence'); }
  const {context,key} = derive(network,secret,ephemeral,recipient,nonce);
  try {
    const cipher = createCipheriv('aes-256-gcm',key,nonce,{authTagLength:tagSize});
    cipher.setAAD(context);
    return Buffer.concat([ephemeral,nonce,cipher.update(encode(record)),cipher.final(),cipher.getAuthTag()])
      .toString('base64');
  } finally { key.fill(0); }
}
