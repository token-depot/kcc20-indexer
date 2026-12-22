// @ts-check
// Offline, trusted local callers only. A reviewed hash and the local SDK and
// digest implementation must be selected independently of the supplied bytes.
/** @typedef {typeof import('../../vendor/sdk23/kaspa.js')} SDK */
/** @typedef {(data:Uint8Array)=>Uint8Array} Digest */
/** @typedef {{artifactSha256:string,profileSha256?:string,actor:string,
 *    configuration?:{entrypoints:{transfer:string,delegator:string},owner_schemes:number[],
 *    max_token_inputs:number,max_token_outputs:number}}} Review */

const checked = new WeakSet();
const widths = [8,32,1,1,32,32];
const names = ['amount','owner','owner_scheme','borrow_scheme','borrow_guard','extension_commitment'];
const identifier = /^[A-Za-z_][A-Za-z0-9_]{0,95}$/;

/** @param {unknown} ok @param {string} reason @returns {asserts ok} */
function requireFact(ok,reason) {
  if (!ok) throw new TypeError(reason);
}

/** @param {Uint8Array} bytes */
export function hex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

/** @param {string} value @param {number} limit */
export function unhex(value,limit) {
  requireFact(typeof value === 'string' && value.length <= 2*limit &&
    value.length % 2 === 0 && /^[a-f0-9]*$/.test(value),'hex');
  return Buffer.from(value,'hex');
}

/** @param {Uint8Array} a @param {Uint8Array} b */
function equal(a,b) {
  return a.length === b.length && a.every((v,i) => v === b[i]);
}

/** @param {number[]} list @param {number} max */
function octets(list,max) {
  requireFact(Array.isArray(list) && list.length <= max &&
    list.every(n => Number.isInteger(n) && n >= 0 && n <= 255),'bytecode');
  return Buffer.from(list);
}

/** Decode all pushes. Arguments use minimal encodings, state uses explicit ones.
 * @param {Uint8Array} bytes @param {'state'|'arguments'} mode @param {number} count */
export function readKccPushes(bytes,mode,count) {
  requireFact(bytes instanceof Uint8Array && bytes.length <= 1048576 &&
    (mode === 'state' || mode === 'arguments') && Number.isInteger(count) && count > 0 && count <= 64,'push-limit');
  const view = new DataView(bytes.buffer,bytes.byteOffset,bytes.length);
  const minimal = mode === 'arguments';
  const result = [];
  for (let i = 0; i < bytes.length;) {
    requireFact(result.length < count,'excess-push');
    const op = bytes[i++];
    if (minimal && (op === 79 || (op >= 81 && op <= 96))) {
      result.push(Uint8Array.of(op === 79 ? 129 : op - 80));
      continue;
    }
    let n = op;
    if (op >= 76) {
      requireFact(op <= 78,'non-push');
      const size = 1 << (op-76);
      requireFact(i + size <= bytes.length,'truncated-size');
      n = op === 76 ? bytes[i] : op === 77 ? view.getUint16(i,true) : view.getUint32(i,true);
      requireFact(n >= (op === 76 ? 76 : op === 77 ? 256 : 65536),'noncanonical-size');
      i += size;
    }
    requireFact(i+n <= bytes.length,'truncated-push');
    if (minimal && n === 1)
      requireFact(bytes[i] !== 129 && !(bytes[i] >= 1 && bytes[i] <= 16),'noncanonical-argument');
    result.push(bytes.subarray(i,i+n));
    i += n;
  }
  return result;
}

/** @param {string} script */
export function readKccInvocation(script) {
  const fields = readKccPushes(unhex(script,1048576),'arguments',widths.length+3);
  const redeem = fields.pop(), tag = fields.pop();
  requireFact(redeem && redeem.length && tag?.length === 4,'invocation');
  return {redeem,tag:hex(tag),args:fields};
}

/** Parse only after hashing a private snapshot. No fetching program.artifact.
 * @param {Uint8Array} data @param {string} pin */
async function reviewedJSON(data,pin) {
  requireFact(data instanceof Uint8Array && data.length > 0 && data.length <= 1048576 &&
    typeof pin === 'string' && /^[a-f0-9]{64}$/.test(pin),'artifact-size-or-pin');
  const bytes = Uint8Array.from(data);
  requireFact(hex(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))) === pin,'artifact-digest');
  return JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
}

/** @param {any[]} fields */
function checkFields(fields) {
  requireFact(Array.isArray(fields) && fields.length === widths.length,'fields');
  fields.forEach(({name,type},i) => {
    requireFact(name === names[i] && (widths[i] === 32 ?
      type.kind === 'fixed_bytes' && type.len === 32 :
      type.kind === (widths[i] === 8 ? 'int' : 'byte')),'state-schema');
  });
}

/** @param {any[]} list @param {(item:any)=>boolean} matches */
function one(list,matches) {
  const items = list.filter(matches);
  requireFact(items.length === 1,'ambiguous-abi');
  return items[0];
}

/** @param {string} name @param {string} args @param {Digest} hash */
function dispatch(name,args,hash) {
  requireFact(typeof name === 'string' && identifier.test(name),'entrypoint');
  return hex(hash(new TextEncoder().encode(name+'('+args+')')).subarray(0,4));
}

/** @param {any} artifact @param {string} role @param {any} config @param {Digest} hash */
function holderABI(artifact,role,config,hash) {
  requireFact(artifact.schema_version === 1 && typeof role === 'string' && identifier.test(role),'artifact-schema');
  const {argent,sil_abi:abi} = artifact;
  const actor = one(argent.actors,a => a.name === role);
  const contract = actor.abi.contract;
  requireFact(Object.hasOwn(abi.contracts,contract),'contract');
  const {compiled,runtime_state,entries} = abi.contracts[contract];
  const {transfer,delegator} = config.entrypoints;
  const inputLimit = config.max_token_inputs, outputLimit = config.max_token_outputs;
  requireFact([inputLimit,outputLimit].every(n => Number.isInteger(n) && n > 0 && n <= 64),'unsupported-limits');
  const ownerSchemes = /** @type {number[]} */ (config.owner_schemes);
  requireFact(Array.isArray(ownerSchemes) && ownerSchemes.length > 0 &&
    new Set(ownerSchemes).size === ownerSchemes.length &&
    ownerSchemes.every(n => Number.isInteger(n) && n >= 0 && n <= 4),'owner-schemes');
  const leader = one(actor.entries,e => e.name === transfer && e.kind === 'leader');
  const delegate = one(actor.entries,e => e.name === delegator && e.kind === 'delegate');
  const consumed = one(leader.consumes,c => c.actor === role);
  const emitted = one(leader.emits.outputs,o => o.actors.length === 1 && o.actors[0] === role);
  requireFact(leader.abi.contract === contract && delegate.abi.contract === contract &&
    leader.abi.entry === transfer && delegate.abi.entry === delegator &&
    leader.consumes.length === 1 && leader.emits.outputs.length === 1 && delegate.emits.kind === 'none' &&
    consumed.cardinality.kind === 'range' && consumed.cardinality.minimum === 0 &&
    consumed.cardinality.maximum === inputLimit-1 && emitted.cardinality.kind === 'range' &&
    emitted.cardinality.minimum === 1 && emitted.cardinality.maximum === outputLimit,'role-bounds');
  one(actor.leader_for,e => e.actor === role && e.entry === delegator);
  const t = entries[transfer], d = entries[delegator];
  const array = t.params[0].type;
  requireFact(t.params.length === 2 && t.params[1].type.kind === 'bytes' &&
    d.params.length === 1 && d.params[0].type.kind === 'bytes' &&
    array.kind === 'dynamic_array' && array.item.kind === 'struct','argument-schema');
  checkFields(one(argent.states,x => x.name === actor.state).fields);
  const runtime = runtime_state.fields;
  const plan = argent.template_plan;
  const generated = /** @type {any[]} */ (plan.runtime_states).filter(s => s.contract === contract);
  requireFact(generated.length <= 1,'runtime-layout');
  const embedded = generated.length === 1;
  if (embedded) {
    const slot = generated[0].field_roles;
    requireFact(generated[0].source === actor.state && slot.length === 1 &&
      slot[0].role.kind === 'template' && slot[0].role.contract === contract &&
      runtime[0].name === slot[0].name && runtime[0].type.kind === 'fixed_bytes' &&
      runtime[0].type.len === 32,'template-slot');
  }
  checkFields(runtime.slice(embedded ? 1 : 0));
  if (array.item.name === runtime_state.source) checkFields(runtime);
  else {
    requireFact(array.item.name === actor.state && Object.hasOwn(abi.structs,array.item.name),'state-record');
    checkFields(abi.structs[array.item.name].fields);
  }
  const tag = dispatch(transfer,'{int,byte[32],byte,byte,byte[32],byte[32]}[],byte[]',hash);
  const delegateTag = dispatch(delegator,'byte[]',hash);
  const tags = Object.values(entries).map(e => e.dispatch_tag);
  requireFact(t.dispatch_tag === tag && d.dispatch_tag === delegateTag &&
    tag !== delegateTag && new Set(tags).size === tags.length,'dispatch');

  const code = octets(compiled.bytecode,65536);
  const {offset,len} = compiled.state_span;
  const stateLength = widths.reduce((sum,n) => sum+1+n,embedded ? 33 : 0);
  requireFact(Number.isInteger(offset) && offset >= 0 && len === stateLength &&
    offset+len <= code.length,'state-span');
  const prefix = code.subarray(0,offset), suffix = code.subarray(offset+len);
  const framed = Buffer.alloc(prefix.length+suffix.length+16);
  framed.writeBigUInt64LE(BigInt(prefix.length),0);
  prefix.copy(framed,8);
  framed.writeBigUInt64LE(BigInt(suffix.length),8+prefix.length);
  suffix.copy(framed,16+prefix.length);
  const template = hash(framed);
  const planned = one(plan.templates,f => f.actor === role && f.contract === contract);
  const original = leader.route_plan, other = delegate.route_plan;
  const route = leader.routes[0];
  requireFact(original.active_input.cov_index === 0 && original.active_input.actor === role &&
    other.active_input.cov_index === null && other.active_input.actor === role &&
    [original,other].every(p => p.leader_input.cov_index === 0 && p.leader_input.actor === role) &&
    delegate.consumes.length === 1 && delegate.consumes[0].actor === role &&
    delegate.consumes[0].name === other.leader_input.name && other.outputs.length === 0 &&
    delegate.routes.length === 0 && leader.routes.length === 1 && route.output === emitted.name &&
    route.successor.kind === 'constructed' && route.successor.actor === role &&
    route.successor.template_id === planned.id && route.successor.state_expr === t.params[0].name,'role-route');
  requireFact(equal(template,octets(compiled.template_hash,32)) &&
    equal(template,octets(planned.sil_template_hash,32)),'template-hash');
  return {prefix,suffix,embedded,template,tag,delegateTag,inputLimit:Number(inputLimit),
    outputLimit:Number(outputLimit),owners:new Set(ownerSchemes),stateLength};
}

/**
 * Only inert, reviewed Argent artifacts with the standard transfer ABI are
 * supported. An inline configuration is independent local review data for
 * artifacts without a kcc20.json. The digest function is local, never supplied
 * by a program. It must use the qualified unkeyed BLAKE3 implementation.
 * @param {Pick<SDK,'payToScriptHashScript'>} k @param {Digest} digest
 * @param {Review} review @param {Uint8Array} artifactBytes @param {Uint8Array} [profileBytes]
 */
export async function openKcc20Program(k,digest,review,artifactBytes,profileBytes) {
  const {actor,artifactSha256,profileSha256,configuration} = structuredClone(review);
  requireFact(profileSha256 === undefined ? profileBytes === undefined && !!configuration :
    profileBytes !== undefined && configuration === undefined,'configuration');
  const [artifact,config] = await Promise.all([
    reviewedJSON(artifactBytes,artifactSha256),
    profileBytes && profileSha256 !== undefined ? reviewedJSON(profileBytes,profileSha256) : configuration,
  ]);
  if (profileBytes) {
    const program = config.program;
    requireFact(program.artifact === 'artifact.json' &&
      (program.artifact_sha256 === undefined || program.artifact_sha256 === artifactSha256),'profile-artifact');
  }
  /** @param {Uint8Array} data */
  function hash(data) {
    requireFact(data.length <= 65536,'digest-size');
    const value = digest(data);
    requireFact(value instanceof Uint8Array && value.length === 32,'digest');
    return Uint8Array.from(value);
  }
  const abi = holderABI(artifact,actor,config,hash);
  const {prefix,suffix,stateLength,template,embedded,tag,delegateTag,inputLimit,outputLimit} = abi;

  /** @param {Uint8Array} redeem */
  function p2sh(redeem) {
    const script = k.payToScriptHashScript(redeem);
    try {
      requireFact(script.version === 0 && /^aa20[0-9a-f]{64}87$/.test(script.script),'p2sh');
      return '0000'+script.script;
    } finally { script.free(); }
  }

  /** @param {Uint8Array[]} fields */
  function state(fields) {
    requireFact(fields.length === widths.length &&
      fields.every((field,i) => field.length === widths[i]),'state-width');
    const [raw,owner,scheme,borrow,guard,extension] = fields;
    const amount = new DataView(raw.buffer,raw.byteOffset,8).getBigUint64(0,true);
    requireFact(amount <= 0x7fffffffffffffffn,'amount');
    requireFact(abi.owners.has(scheme[0]) && borrow[0] <= 3,'state-scheme');
    return Object.freeze({amountRaw:amount.toString(),ownerHex:hex(owner),ownerScheme:scheme[0],
      borrowScheme:borrow[0],borrowGuard:hex(guard),extensionCommitmentHex:hex(extension)});
  }

  /** @param {Uint8Array} redeem @param {string} script */
  function readHolder(redeem,script) {
    requireFact(redeem instanceof Uint8Array && redeem.length === prefix.length+stateLength+suffix.length &&
      equal(prefix,redeem.subarray(0,prefix.length)) &&
      equal(suffix,redeem.subarray(prefix.length+stateLength)),'program-template');
    requireFact(script === p2sh(redeem),'script-commitment');
    const bytes = redeem.subarray(prefix.length,prefix.length+stateLength);
    const fields = readKccPushes(bytes,'state',widths.length+Number(embedded));
    if (embedded) requireFact(fields.length && equal(fields.shift() ?? new Uint8Array(),template),'embedded-template');
    return state(fields);
  }

  // Check every successor, including unrelated owners, before returning any.
  /** @param {Uint8Array[]} columns @param {readonly string[]} scripts */
  function readSuccessors(columns,scripts) {
    const n = scripts.length;
    requireFact(n > 0 && n <= outputLimit && columns.length === widths.length &&
      widths.every((w,i) => columns[i] instanceof Uint8Array && columns[i].length === n*w),'output-columns');
    return Array.from(scripts,(script,i) => {
      const fields = columns.map((column,j) => column.subarray(i*widths[j],(i+1)*widths[j]));
      const decoded = state(fields);
      const parts = embedded ? [template,...fields] : fields;
      // All supported explicit state pushes have fixed widths between 1 and 32.
      const redeem = Buffer.concat([prefix,...parts.flatMap(f => [Uint8Array.of(f.length),f]),suffix]);
      requireFact(p2sh(redeem) === script,'successor-script');
      return decoded;
    });
  }

  const result = Object.freeze({artifactSha256,templateHash:hex(template),tag,delegateTag,
    inputLimit,outputLimit,readHolder,readSuccessors,hash});
  checked.add(result);
  return result;
}

/** @typedef {Awaited<ReturnType<typeof openKcc20Program>>} Program */
/** @param {unknown} value @returns {value is Program} */
export function isReviewedKcc20Program(value) {
  return typeof value === 'object' && value !== null && checked.has(value);
}
