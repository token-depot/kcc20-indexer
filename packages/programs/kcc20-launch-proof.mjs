// KCC-23 draft 1ed87aef, §§3.1–3.3. The input is public, normalized
// accepted-chain data. A binding is independent of acceptance and ownership.
// @ts-check

/** @typedef {typeof import('../../vendor/sdk23/kaspa.js')} SDK */
/** @typedef {Pick<SDK, 'Transaction' | 'covenantId'>} ProofSDK */
/** @typedef {{transactionId:string, index:number, sequence:string, signatureScript:string,
 *             sigOpCount:number, computeBudget:number}} PublicInput */
/** @typedef {{value:string, scriptPublicKey:string,
 *             covenant:null | {authorizingInput:number, covenantId:string}}} PublicOutput */
/** @typedef {{id?:string, version:number, subnetworkId:string, lockTime:string, gas:string,
 *             storageMass:string, payload:string, inputs:PublicInput[], outputs:PublicOutput[]}} PublicTransaction */
/** @typedef {{network:string, covenantId:string}} Family */
/** @typedef {{network:string, preparation:PublicTransaction, genesis:PublicTransaction,
 *             preparationOutputIndex:number, authorizingInput:number, genesisOutputIndices:number[]}} LaunchProof */
/** @typedef {{status:'missing'|'unsupported'|'invalid', reason:string}} Failure */
/** @typedef {Readonly<Record<string,unknown>>} Metadata */

// Local processing bounds, independent of protocol validity.
const MAX_BYTES = 1024 * 1024;
const MAX_ITEMS = 4096;
const U64 = (1n << 64n) - 1n;
const id = /^[0-9a-f]{64}$/;
const verified = new WeakSet();

/** @param {string} reason @returns {Failure} */
const invalid = reason => ({status:'invalid', reason});
/** @param {string} reason @returns {Failure} */
const unsupported = reason => ({status:'unsupported', reason});
/** @param {string} reason @returns {Failure} */
const missing = reason => ({status:'missing', reason});

/** @param {string} value */
function hex(value) {
  return typeof value === 'string' && value.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(value);
}

/** @param {number} n @param {number} max */
function uint(n, max) {
  return Number.isInteger(n) && n >= 0 && n <= max;
}

/** @param {string} s */
function u64(s) {
  if (typeof s !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(s) || BigInt(s) > U64)
    throw new RangeError('Invalid public integer');
  return BigInt(s);
}

/** @param {string} s */
function checkUnicode(s) {
  for (const char of s) {
    const n = /** @type {number} */ (char.codePointAt(0));
    if ((n >= 0xd800 && n <= 0xdfff) || (n >= 0xfdd0 && n <= 0xfdef) || (n & 0xffff) >= 0xfffe)
      throw new SyntaxError('Invalid I-JSON character');
  }
}

// Check keys before JSON.parse can discard duplicates. Walk quoted strings
// linearly, leaving JSON grammar and escape validation to the built-in parser.
/** @param {string} text @returns {Metadata} */
function parseObject(text) {
  /** @type {(Set<string> | null)[]} */
  const stack = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{' || c === '[') {
      if (stack.length >= 64) throw new SyntaxError('Excess nesting');
      stack.push(c === '{' ? new Set() : null);
    } else if (c === '}' || c === ']') {
      if (!stack.length || (c === ']') !== (stack.pop() === null)) throw new SyntaxError('Delimiter');
    } else if (c === '"') {
      const start = i;
      while (++i < text.length && text[i] !== '"') {
        if (text[i] === '\\') i++;
      }
      if (i >= text.length) throw new SyntaxError('Unterminated string');
      let next = i + 1;
      while (next < text.length && /[ \t\r\n]/.test(text[next])) next++;
      if (text[next] === ':') {
        const keys = stack.at(-1);
        const key = JSON.parse(text.slice(start, i + 1));
        checkUnicode(key);
        if (!keys || keys.has(key)) throw new SyntaxError('Duplicate or misplaced key');
        keys.add(key);
      }
    }
  }
  const result = JSON.parse(text, (_, value) => {
    if (typeof value === 'string') checkUnicode(value);
    if (typeof value === 'number' && !Number.isFinite(value)) throw new SyntaxError('Nonfinite number');
    return value && typeof value === 'object' ? Object.freeze(value) : value;
  });
  if (!result || Array.isArray(result) || typeof result !== 'object') throw new SyntaxError('Expected object');
  return result;
}

/**
 * Hex is only a transport encoding. Keep it intact, never hash JSON.stringify.
 * @param {string | null | undefined} payload
 * @returns {Failure | {status:'parsed', payloadHex:string, metadata:Metadata}}
 */
export function readKcc23Declaration(payload) {
  if (payload == null || payload === '') return missing('no-payload');
  if (typeof payload !== 'string') return invalid('payload-hex');
  if (payload.length > 2 * MAX_BYTES) return unsupported('payload-size');
  if (!hex(payload)) return invalid('payload-hex');
  if (!payload.startsWith('00')) return unsupported('codec');
  try {
    const bytes = new Uint8Array(payload.length / 2 - 1);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(payload.slice(2*i+2, 2*i+4), 16);
    // Preserve the BOM in the decoded text so it is rejected by the JSON grammar.
    const text = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true}).decode(bytes);
    return {status:'parsed', payloadHex:payload, metadata:parseObject(text)};
  } catch {
    return invalid('declaration');
  }
}

/** @param {PublicTransaction} tx */
function withinLimits(tx) {
  if (!Array.isArray(tx.inputs) || !tx.inputs.length || !Array.isArray(tx.outputs) || !tx.outputs.length)
    throw new TypeError('Expected transaction');
  if (tx.inputs.length > MAX_ITEMS || tx.outputs.length > MAX_ITEMS) return false;
  let chars = tx.payload.length;
  for (const input of tx.inputs) chars += input.signatureScript.length;
  for (const output of tx.outputs) chars += output.scriptPublicKey.length;
  return chars <= 2 * MAX_BYTES;
}

/** Validate exact widths before conversion into the SDK's numeric fields.
 * @param {ProofSDK} k @param {PublicTransaction} tx */
function readTransaction(k, tx) {
  if (typeof tx.subnetworkId !== 'string' || !/^[0-9a-f]{40}$/.test(tx.subnetworkId) || !hex(tx.payload))
    throw new TypeError('Transaction fields');
  const spent = new Set();
  const inputs = tx.inputs.map(input => {
    const {transactionId, index, sequence, signatureScript, sigOpCount, computeBudget} = input;
    if (typeof transactionId !== 'string' || !id.test(transactionId) || !uint(index, 0xffffffff) ||
        !hex(signatureScript) || sigOpCount !== 0 || !uint(computeBudget, 0xffff))
      throw new TypeError('Input fields');
    const point = transactionId + ':' + index;
    if (spent.has(point)) throw new TypeError('Duplicate input');
    spent.add(point);
    return {previousOutpoint:{transactionId, index}, sequence:u64(sequence), signatureScript, sigOpCount, computeBudget};
  });
  /** @type {{value:bigint,scriptPublicKey:string,covenant?:NonNullable<PublicOutput['covenant']>}[]} */
  const outputs = tx.outputs.map(({value, scriptPublicKey, covenant}) => {
    // The SDK accepts a version-prefixed script, as in accepted-chain.mjs.
    if (!hex(scriptPublicKey) || scriptPublicKey.length < 4) throw new TypeError('Output script');
    const output = {value:u64(value), scriptPublicKey};
    if (covenant === null) return output;
    const {authorizingInput,covenantId} = covenant;
    if (!uint(authorizingInput, Math.min(0xffff, inputs.length - 1)) ||
        typeof covenantId !== 'string' || !id.test(covenantId))
      throw new TypeError('Output binding');
    return {...output, covenant:{authorizingInput,covenantId}};
  });
  const decoded = new k.Transaction({version:tx.version, inputs, outputs, lockTime:u64(tx.lockTime),
    subnetworkId:tx.subnetworkId, gas:u64(tx.gas), storageMass:u64(tx.storageMass), payload:tx.payload});
  try {
    const hash = decoded.finalize();
    try {
      const txid = hash.toString();
      if (tx.id !== undefined && tx.id !== txid) throw new TypeError('Transaction ID mismatch');
      return {txid, inputs, outputs};
    } finally { hash.free(); }
  } finally { decoded.free(); }
}

/**
 * Only a locally checked, immutable result can carry declaration provenance
 * into recognition. Deserialized proof data must pass verification again.
 * @param {unknown} value
 * @returns {value is Extract<ReturnType<typeof verifyKcc20LaunchProof>, {status:'verified'}>}
 */
export function isVerifiedKcc20Binding(value) {
  return typeof value === 'object' && value !== null && verified.has(value);
}

/**
 * Network is caller context. Neither a CID nor either transaction proves it.
 * KIP-20 §4 groups by (authorizing input, CID), in absolute output order.
 * @param {ProofSDK} k
 * @param {Family} expected
 * @param {LaunchProof | null | undefined} proof
 */
export function verifyKcc20LaunchProof(k, expected, proof) {
  if (!expected || !['mainnet','testnet-10'].includes(expected.network) ||
      typeof expected.covenantId !== 'string' || !id.test(expected.covenantId)) return invalid('context');
  if (proof == null) return missing('proof');
  if (typeof proof !== 'object' || Array.isArray(proof)) return invalid('proof');
  if (proof.network !== expected.network) return invalid('network');
  const {preparation, genesis, authorizingInput, preparationOutputIndex, genesisOutputIndices} = proof;
  if (preparation == null || genesis == null) return missing('transactions');
  if (preparation.version !== 1 || genesis.version !== 1) return invalid('version');
  if (!uint(authorizingInput, 0xffff) || !uint(preparationOutputIndex, 0xffffffff) ||
      !Array.isArray(genesisOutputIndices) || !genesisOutputIndices.length) return invalid('indices');
  if (genesisOutputIndices.length > MAX_ITEMS) return unsupported('group-size');
  const declaration = readKcc23Declaration(preparation.payload);
  if (declaration.status !== 'parsed') return declaration;
  try {
    // The exact bytes parsed above are also the bytes committed by the parent.
    const original = {...preparation, payload:declaration.payloadHex};
    if (!withinLimits(original) || !withinLimits(genesis)) return unsupported('transaction-size');
    const parent = readTransaction(k, original);
    const child = readTransaction(k, genesis);
    const point = child.inputs[authorizingInput]?.previousOutpoint;
    if (!point || point.transactionId !== parent.txid || point.index !== preparationOutputIndex ||
        point.index >= parent.outputs.length) return invalid('preparation-outpoint');
    const {covenantId, network} = expected;
    if (parent.outputs[point.index].covenant?.covenantId === covenantId) return invalid('continuation');

    const group = [];
    for (const [index, output] of child.outputs.entries()) {
      const binding = output.covenant;
      if (binding?.authorizingInput === authorizingInput && binding.covenantId === covenantId) {
        if (genesisOutputIndices[group.length] !== index) return invalid('group');
        group.push({index, output});
      }
    }
    if (group.length !== genesisOutputIndices.length) return invalid('group');
    const hash = k.covenantId(point, group);
    try {
      if (hash.toString() !== covenantId) return invalid('covenant-id');
    } finally { hash.free(); }

    const result = Object.freeze({status:/** @type {const} */ ('verified'), network, covenantId,
      preparationId:parent.txid, genesisId:child.txid, preparationOutputIndex, authorizingInput,
      genesisOutputIndices:Object.freeze(group.map(item => item.index)),
      payloadHex:declaration.payloadHex, metadata:declaration.metadata});
    verified.add(result);
    return result;
  } catch {
    return invalid('transaction');
  }
}
