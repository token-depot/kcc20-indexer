import {install} from '../kcc20-index/install.mjs';
import {recordPacket,witness,schema} from '../kcc20-index/witness.mjs';
import {installFeed,snapshot} from '../kcc20-index/publication.mjs';
import {captureTransaction} from '../kcc20-index/segments.mjs';
import {launchCandidate} from '../kcc20-index/fixed.mjs';
import {attach} from '../kcc20-index/follow.mjs';
import {indexPage} from '../kcc20-index/deployments.mjs';
// A database belongs to one network and one writer. The current tail, older
// ranges and public recovery records may arrive in a different order.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {deflateRawSync,inflateRawSync} from 'node:zlib';
import {k,artifact,genesis,point,check,hash} from './sdk.mjs';
import {createOmaDecoder} from './oma-decoder.mjs';
import {known,account,label,sphereProfile,kusdtProfile} from './accounting.mjs';
import {readKcc23Declaration,verifyKcc20LaunchProof} from '../programs/kcc20-launch-proof.mjs';
import {seal} from './sealed.mjs';
import {decodeProfile} from './profiles.mjs';
import {stateKey,validateRecovery} from './reorg.mjs';
import {readFileSync} from 'node:fs';
import {createReferenceDecoder} from './reference.mjs';
const reference=createReferenceDecoder(k,readFileSync(new URL('../../static/covenants/kcc20-public-mint/artifact.json',import.meta.url)));
// Public candidate caps confirmed against the deployed minter commitments.
// Never adopt a cap unless the exact program hashes to the genesis script.
import {july} from './legacy.mjs';
import {october} from './profiles.mjs';
// The artifact and the reference implementation share the two transfer tags.
// A tag alone neither establishes family identity nor qualifies an output.
const programsForSelection=JSON.parse(Buffer.from(artifact).toString('utf8')).sil_abi.contracts;
const tokenDispatch=[...new Set(['KCC20','IssuerMinter'].flatMap(name=>
  Object.values(programsForSelection[name].entries).map(entry=>entry.dispatch_tag)))];
check(tokenDispatch.every(tag=>/^[a-f0-9]{8}$/.test(tag)),'missing token dispatch');
const familyMarkers=['OMA D-Stablecoin family v','OMA Kraken demo family on Testnet-10\n',
  'OMA Kraken demo vault expansion family on Testnet-10\n'].map(s=>Buffer.from(s).toString('hex'));
function stableFamily(payload){
  if(!payload||!familyMarkers.some(v=>payload.startsWith(v)))return false;
  const header=Buffer.from(payload.slice(0,128),'hex').toString('latin1');
  return /^OMA D-Stablecoin family v(?:[1-9]|10|11)\n/.test(header)||
    /^OMA Kraken demo (?:vault expansion )?family on Testnet-10\n/.test(header);
}
const capCandidates={TDPLUS:'10000000',TDPRO:'1000000000000',TDETL:'1000000000'};

const encode=v=>deflateRawSync(JSON.stringify(v),{level:6});
const decode=v=>JSON.parse(inflateRawSync(v,{maxOutputLength:256*1024*1024}));
const ZERO='00'.repeat(32);
function hint(row) {
  const {cid,transactionId,index,ownerHex,ownerScheme,amountRaw,extensionCommitmentHex,scriptPublicKey,value}=row;
  return {cid,transactionId,index,ownerHex,ownerScheme,amountRaw,extensionCommitmentHex,scriptPublicKey,carrierSompi:value};
}
function existing(network,tx,i,verify) {
  const o=tx.outputs[i], cid=o.covenant.covenantId, f=network==='mainnet'&&known.get(cid);
  if(!f||f.txid!==tx.id||f.genesis[i]?.script!==o.scriptPublicKey||o.value!==f.genesis[i].carrier)return;
  const ownerHex=/^000020([a-f0-9]{64})ac$/.exec(tx.outputs.at(-1)?.scriptPublicKey)?.[1];
  if(!ownerHex)return;
  const row={cid,index:i,transactionId:tx.id,scriptPublicKey:o.scriptPublicKey,value:o.value,ownerHex,
    extensionCommitmentHex:ZERO,ownerScheme:0,kind:'deploy',role:i===0?'minter':'holder',amountRaw:i===0?'0':f.initial};
  if(i===0) {
    row.maxSupplyRaw=capCandidates[f.symbol];
    row.remainingRaw=String(BigInt(row.maxSupplyRaw)-BigInt(f.initial));
  }
  return verify(row)?row:undefined;
}

export function openLedger(path,network,{reader=createOmaDecoder(k,artifact),sphere=null,readOnly=false,discovery={},receipt=null,bootstrap=null}={}) {
  check(['testnet-10','mainnet'].includes(network),'network');
  const db=new DatabaseSync(path,{readOnly});
  db.exec('PRAGMA busy_timeout=8000; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-32768;');
  if(!readOnly)db.exec(`
    ${network==='testnet-10'?'PRAGMA cache_size=-131072;':''}
    PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA journal_size_limit=16777216;
    CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS trail(lane TEXT,h TEXT,prev TEXT,daa INTEGER,t INTEGER,PRIMARY KEY(lane,h));
    CREATE TABLE IF NOT EXISTS pages(n INTEGER PRIMARY KEY, lane TEXT,anchor TEXT,last TEXT,span INTEGER,checked INTEGER,payload BLOB,digest TEXT);
    CREATE TABLE IF NOT EXISTS family_pages(n INTEGER PRIMARY KEY,digest TEXT NOT NULL,possible INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS tx(id TEXT PRIMARY KEY,b TEXT,score INTEGER,p INTEGER,ordinal INTEGER);
    CREATE INDEX IF NOT EXISTS accepted ON tx(b);
    CREATE INDEX IF NOT EXISTS txpage ON tx(p,ordinal);
    CREATE TABLE IF NOT EXISTS prep(id TEXT PRIMARY KEY REFERENCES tx ON DELETE CASCADE,body BLOB);
    CREATE TABLE IF NOT EXISTS coin(outpoint TEXT PRIMARY KEY,creator TEXT REFERENCES tx ON DELETE CASCADE,cid TEXT,script TEXT,value TEXT,born INTEGER,state TEXT,sealed TEXT);
    CREATE INDEX IF NOT EXISTS family ON coin(cid);
    CREATE INDEX IF NOT EXISTS created ON coin(creator);
    CREATE TABLE IF NOT EXISTS consumed(outpoint TEXT PRIMARY KEY,spender TEXT REFERENCES tx ON DELETE CASCADE);
    CREATE INDEX IF NOT EXISTS consumedBy ON consumed(spender);
    CREATE TABLE IF NOT EXISTS facts(cid TEXT,txid TEXT REFERENCES tx ON DELETE CASCADE,genesis INTEGER,recognized INTEGER,declared TEXT,burn TEXT,PRIMARY KEY(cid,txid));
    CREATE INDEX IF NOT EXISTS byTx ON facts(txid);
    CREATE INDEX IF NOT EXISTS births ON facts(cid,txid) WHERE genesis=1;
    CREATE INDEX IF NOT EXISTS tokens ON facts(cid) WHERE recognized=1;
    CREATE INDEX IF NOT EXISTS labels ON facts(cid) WHERE declared IS NOT NULL;
    CREATE TABLE IF NOT EXISTS launch_link(child TEXT REFERENCES tx ON DELETE CASCADE,
      parent TEXT,cid TEXT,PRIMARY KEY(child,cid));
    CREATE INDEX IF NOT EXISTS prepared_by ON launch_link(parent);
    CREATE TRIGGER IF NOT EXISTS retract_label AFTER DELETE ON prep BEGIN
      UPDATE facts SET declared=NULL WHERE (txid,cid) IN
        (SELECT child,cid FROM launch_link WHERE parent=OLD.id);
    END;
    CREATE TABLE IF NOT EXISTS recovered(outpoint TEXT PRIMARY KEY,via TEXT REFERENCES tx ON DELETE CASCADE,state TEXT);
    CREATE INDEX IF NOT EXISTS revealed ON recovered(via);
  `);
  const sql=new Map();
  function q(text){if(!sql.has(text))sql.set(text,db.prepare(text));return sql.get(text)}
  const get=key=>JSON.parse(q('SELECT value FROM meta WHERE key=?').get(key)?.value??'null');
  function put(key,value){
    if(!db.isTransaction)return atomic(()=>put(key,value));
    if(key.startsWith('checked:'))q('INSERT OR IGNORE INTO ix_dirty VALUES(?)').run(key.slice(8));
    q('INSERT OR REPLACE INTO meta VALUES(?,?)').run(key,JSON.stringify(value))}
  function atomic(work){return captureTransaction(db,work)}
  if(!readOnly&&!get('network'))put('network',network);
  check(get('network')===network,'wrong database');
  for(const lane of ['live','history'])validateRecovery(get(stateKey(lane)),network,lane,get(lane));
  // Only init supplies a checkpoint, in a newly created private directory.
  // The first indexed block is the first confirmed successor of the anchor.
  if(bootstrap){
    const {hash:tip,parent,daa,time,selected}=bootstrap;
    check(!readOnly&&!get('live')&&!get('history')&&!get('operatorAnchor')&&selected&&
      hash(tip)&&hash(parent)&&tip!==parent&&Number.isSafeInteger(daa)&&daa>0&&
      Number.isSafeInteger(time)&&time>0,'invalid initial checkpoint');
    const live={anchor:tip,tip,daa,time,blocks:0,joined:false,updated:Date.now()};
    atomic(()=>{
      put('live',live);
      put('history',{...live,joined:true});
      put('historyFirst',daa);
      put('historyFirstBlock',tip);
      put('gaps',[]);
      put('operatorAnchor',{network,tip,parent,daa,time});
      q('INSERT INTO trail VALUES(?,?,?,?,?)').run('live',tip,parent,daa,time);
    });
    install(db,network);
  }
  const index=readOnly?null:attach(db,network);
  if(index){installFeed(index.ctx);schema(db)}
  function before(tx,input,i) {
    const row=q('SELECT * FROM coin WHERE outpoint=?').get(point(input));
    const prev=tx.spent?.[i];
    if(!row&&!prev?.covenantId)return null;
    if(row&&prev)check(row.script===prev.scriptPublicKey&&row.value===prev.value&&
      (row.cid===prev.covenantId||tx.archiveEvidence==='kaspa-rest'&&prev.covenantId==null),'input conflict');
    const state=row?.state?JSON.parse(row.state):{};
    return {...state,cid:row?.cid??prev.covenantId,transactionId:input.transactionId,index:input.index,
      value:row?.value??prev.value,scriptPublicKey:row?.script??prev.scriptPublicKey,genesis:!!row?.born,
      verifiedInput:!!prev?.covenantId};
  }
  function declaration(preparation,tx,cid,indices){
    const ai=tx.outputs[indices[0]].covenant.authorizingInput,input=tx.inputs[ai];
    const proof=verifyKcc20LaunchProof(k,{network,covenantId:cid},{network,preparation,
      genesis:tx,preparationOutputIndex:input.index,authorizingInput:ai,genesisOutputIndices:indices});
    return proof.status==='verified'?JSON.stringify(proof.metadata):null;
  }
  function latePreparation(tx){
    for(const {child,cid,p,ordinal,digest} of q('SELECT l.child,l.cid,t.p,t.ordinal,g.digest FROM launch_link l JOIN tx t ON t.id=l.child JOIN pages g ON g.n=t.p WHERE l.parent=?').iterate(tx.id)){
      const body=witness(db,{id:child,p,ordinal,digest});
      check(body?.id===child,'late launch identity');
      const indices=body.outputs.flatMap((o,i)=>o.covenant?.covenantId===cid?[i]:[]);
      const metadata=declaration(tx,body,cid,indices);
      if(metadata)q('UPDATE facts SET declared=? WHERE txid=? AND cid=?').run(metadata,child,cid);
    }
  }
// Included inside openLedger. One selector per atomic page. It never trusts
// a name, ticker, URL, JSON declaration or user-provided family identifier.

  // This set can over-select after a rewind. It cannot authorize any write.
  // Only the original selectionPage and covenant decoders do that.
  let watched;
  function nodePolicy(){
    if(!watched){
      const ids=new Set();
      if(network==='mainnet'){
        for(const cid of [...known.keys(),sphereProfile.cid,kusdtProfile.cid,july.cid,july.issuer,october.cid])
          if(hash(cid))ids.add(cid);
      }
      // One seek per distinct ID at start. Never decode historical pages,
      // replay events, or walk every output to assemble the subscription.
      for(const source of ['facts INDEXED BY tokens WHERE recognized=1 AND ',
                            'ix_deployment INDEXED BY ix_deployment_cid WHERE ',
                            'ix_stable WHERE ','ix_family WHERE ']){
        const statement=q('SELECT cid FROM '+source+'cid>? ORDER BY cid LIMIT 1');
        let cid='';
        for(;;){
          const row=statement.get(cid);
          if(!row)break;
          check(typeof row.cid==='string'&&row.cid>cid,'family key');
          cid=row.cid;
          if(hash(cid))ids.add(cid);
        }
      }
      watched=ids;
    }
    for(const cid of [...(get('v11CatalogIds')??[]),...(discovery.families??[])])if(hash(cid))watched.add(cid);
    const anchors=[...(discovery.anchors??[])].map(key=>{
      const [id,n]=key.split(':');check(hash(id)&&/^\d+$/.test(n),'anchor key');
      return [id,Number(n)];
    });
    return {families:[...watched],anchors,tags:tokenDispatch.map(tag=>parseInt(tag,16))};
  }
function selectionPage(removed,p,evidence){
  const displaced=new Set(removed),seenHere=new Set(),membership=new Map();
  const totals={examined:0,skipped:0,pending:0,admitted:0,promoted:0};
  const boot=new Set(get('v11CatalogIds')??[]);
  const main=network==='mainnet';
  const enabled=cid=>{
    if(!hash(cid))return false;
    if(membership.has(cid))return membership.get(cid);
    const value=!!((main&&(known.has(cid)||cid===sphereProfile.cid||cid===kusdtProfile.cid||
      cid===july.cid||cid===july.issuer||cid===october.cid))||
      discovery.families?.has(cid)||boot.has(cid)||
      q('SELECT 1 FROM facts INDEXED BY tokens WHERE cid=? AND recognized=1 LIMIT 1').get(cid)||
      q('SELECT 1 FROM ix_stable WHERE cid=?').get(cid)||
      q('SELECT 1 FROM ix_deployment d INDEXED BY ix_deployment_cid JOIN tx t ON t.id=d.id AND t.b=d.b AND t.p=d.p WHERE d.cid=? LIMIT 1').get(cid));
    membership.set(cid,value);
    return value;
  };
  // Until a program is revealed a script hash cannot establish token status.
  // Save one compact birth or preparation, with no token/holder/event rows.
  // Meta participates in the existing transaction and incremental backup.
  function remember(tx,b,cids,prep){
    const data=encode(tx).toString('base64');
    const row={network,id:tx.id,block:b.hash,daa:b.daa,cids,prep,data};
    row.digest=createHash('sha256').update(JSON.stringify(row)).digest('hex');
    put('discovery:tx:'+tx.id,row);
    for(const cid of cids)put('discovery:cid:'+cid,tx.id);
    totals.pending++;
  }
  function saved(id){
    const item=get('discovery:tx:'+id);
    if(!item)return;
    const {digest,...row}=item;
    check(row.network===network&&row.id===id&&hash(row.block)&&
      createHash('sha256').update(JSON.stringify(row)).digest('hex')===digest,'deployment evidence mismatch');
    if(!seenHere.has(row.block)&&(displaced.has(row.block)||
      !q('SELECT 1 FROM ix_block WHERE hash=? AND daa=? AND canonical=1').get(row.block,row.daa)))return;
    const tx=decode(Buffer.from(row.data,'base64'));
    check(tx.id===id&&tx.accepted?.block===row.block,'deployment source changed');
    return {tx,b:{hash:row.block,daa:row.daa},cids:row.cids,prep:row.prep};
  }
  function preparation(id){
    const prior=saved(id);
    return prior?.prep?prior.tx:null;
  }
  function promote(cid){
    const id=get('discovery:cid:'+cid);
    if(!id)return;
    const item=saved(id);
    if(!item)return;
    const {tx,b,cids}=item;
    check(cids.includes(cid)&&genesis(tx,cid),'invalid saved deployment');
    if(q('SELECT 1 FROM facts WHERE cid=? AND txid=?').get(cid,id))return;
    // Preserve the original accepting block and score, including same-page
    // children. A mixed transaction can already have another admitted family.
    const old=q('SELECT b FROM tx WHERE id=?').get(id);
    if(old)check(old.b===b.hash,'conflicting deployment');
    else{
      q('INSERT INTO tx VALUES(?,?,?,?,?)').run(id,b.hash,b.daa,p,evidence.length);
      evidence.push(tx);
    }
    const indices=tx.outputs.flatMap((o,i)=>o.covenant?.covenantId===cid?[i]:[]);
    const input=tx.inputs[tx.outputs[indices[0]].covenant.authorizingInput];
    const prior=q('SELECT body FROM prep WHERE id=?').get(input.transactionId);
    const parent=prior?decode(prior.body):preparation(input.transactionId);
    const meta=parent?declaration(parent,tx,cid,indices):null;
    if(meta)q('INSERT INTO launch_link VALUES(?,?,?)').run(id,input.transactionId,cid);
    for(const j of indices){
      const o=tx.outputs[j];
      q('INSERT INTO coin VALUES(?,?,?,?,?,?,?,?)').run(id+':'+j,id,cid,o.scriptPublicKey,o.value,1,null,null);
    }
    q('INSERT INTO facts VALUES(?,?,?,?,?,?)').run(cid,id,1,0,meta,null);
    totals.promoted++;
  }
  function select(tx,b){
    totals.examined++;
    seenHere.add(b.hash);
    const hasBinding=tx.outputs.some(o=>o.covenant);
    const prep=tx.version===1&&tx.payload?.startsWith('00')&&readKcc23Declaration(tx.payload).status==='parsed';
    const anchor=discovery.anchors&&tx.inputs.some(input=>discovery.anchors.has(point(input)));
    const allow=new Set(),births=new Set();
    const add=cid=>{if(cid&&enabled(cid))allow.add(cid)};
    // Prefer accepted input IDs. Missing verbose inputs require a keyed
    // outpoint lookup, including a burn with no covenant successor.
    let unresolved=false;
    for(let i=0;i<tx.inputs.length;i++){
      const spent=tx.spent?.[i];
      if(spent)add(spent.covenantId);
      else unresolved=true;
    }
    for(const o of tx.outputs)if(o.covenant)add(o.covenant.covenantId);
    const reveal=tx.inputs.some(i=>tokenDispatch.some(tag=>i.signatureScript?.includes(tag)));
    let prior;
    if(unresolved||reveal){
      prior=tx.inputs.map((input,i)=>{
        const prev=tx.spent?.[i];
        if(prev&&!prev.covenantId)return null;
        const found=before(tx,input,i);
        if(found)return found;
        if(!prev){
          const item=saved(input.transactionId);
          const out=item?.tx.outputs[input.index],cid=out?.covenant?.covenantId;
          if(cid&&item.cids.includes(cid))return {cid,transactionId:input.transactionId,index:input.index,
            value:out.value,scriptPublicKey:out.scriptPublicKey,genesis:true};
        }
        return null;
      });
      for(const row of prior)if(row)add(row.cid);
    }
    if(reveal){
      // A dispatch tag is a cheap prefilter. Only the existing, pinned
      // decoders can promote a previously opaque KCC20 family.
      const decoded=reader(tx,prior);
      if(!decoded.length&&!decoded.burnCid&&prior.some(Boolean))decoded.push(...reference(tx,prior));
      const newly=new Set([...decoded,...(decoded.recovered??[])].map(r=>r.cid));
      if(decoded.burnCid)newly.add(decoded.burnCid);
      for(const cid of newly)if(hash(cid)){
        if(!enabled(cid))promote(cid);
        allow.add(cid);
      }
    }
    if(hasBinding){
      const checked=new Set();
      for(const o of tx.outputs){
        const binding=o.covenant;
        if(!binding)continue;
        const {covenantId:cid,authorizingInput:i}=binding;
        if(allow.has(cid)||checked.has(cid)||tx.spent?.[i]?.covenantId===cid||prior?.[i]?.cid===cid)continue;
        checked.add(cid);
        if(!genesis(tx,cid))continue;
        if(tx.outputs[0]?.covenant?.covenantId===cid&&stableFamily(tx.payload))allow.add(cid);
        else if(launchCandidate(tx,cid,preparation))allow.add(cid);
        else if(tx.outputs.some(v=>v.covenant?.covenantId===cid&&/^0000aa20[0-9a-f]{64}87$/.test(v.scriptPublicKey)))births.add(cid);
      }
    }
    if(prep||births.size)remember(tx,b,[...births],prep);
    if(!allow.size&&!anchor){totals.skipped++;return null}
    for(const cid of allow){membership.set(cid,true);watched?.add(cid)}
    totals.admitted++;
    return {allow,anchor,preparation};
  }
  return {select,totals};
}

  function accept(tx,b,p,ordinal,lane,scope) {
    const hasBinding=tx.outputs.some(o=>o.covenant);
    const claimed=tx.payload?.startsWith('00')&&readKcc23Declaration(tx.payload).status==='parsed';
    if(!scope?.anchor&&!hasBinding&&!claimed&&tx.spent?.length===tx.inputs.length&&tx.spent.every(v=>v&&v.covenantId==null))return false;
    const prior=tx.inputs.map((input,i)=>before(tx,input,i));
    // A missing verbose prevout may be a spend of a coin in an older
    // page that has yet to arrive. Keep a tombstone until replay catches up.
    if(!scope?.anchor&&!hasBinding&&!claimed&&!prior.some(Boolean)&&tx.inputs.every((_,i)=>tx.spent?.[i]))return false;
    check(hash(tx.id)&&hash(b.hash),'body identity');
    const was=q('SELECT b FROM tx WHERE id=?').get(tx.id);
    const specialist=sphere&&network==='mainnet'&&prior.some(x=>x?.cid===sphereProfile.cid);
    if(was){
      check(was.b===b.hash,'acceptance conflict');
      // Old worker versions retained the public bodies of SPHERE spends
      // without a decoder. Fill only exact, still-opaque commitments.
      if(lane==='recovery'&&specialist){
        const rows=sphere(tx,prior);
        for(const row of rows){
          const c=q('SELECT cid,script,value,state FROM coin WHERE outpoint=?').get(point(row));
          check(c&&c.cid===row.cid&&c.script===row.scriptPublicKey&&c.value===row.value,'specialist overlap');
          if(c.state)continue;
          const encrypted=row.role==='holder'&&row.ownerScheme===0&&row.amountRaw!=='0'?seal(network,hint(row)):null;
          q('UPDATE coin SET state=?,sealed=? WHERE outpoint=?').run(JSON.stringify(row),encrypted,point(row));
          q('UPDATE facts SET recognized=1 WHERE cid=? AND txid=?').run(row.cid,tx.id);
        }
      }
      return false;
    }
    q('INSERT INTO tx VALUES(?,?,?,?,?)').run(tx.id,b.hash,b.daa,p,ordinal);
    if(claimed){
      q('INSERT INTO prep VALUES(?,?)').run(tx.id,encode(tx));
      latePreparation(tx);
    }
    const decoded=reader(tx,prior);
    if(specialist)decoded.push(...sphere(tx,prior));
    if(!decoded.length&&!decoded.burnCid&&prior.some(Boolean)) decoded.push(...reference(tx,prior));
    if(network==='mainnet'&&prior[0]?.cid===kusdtProfile.cid&&!decoded.some(x=>x.cid===kusdtProfile.cid))
      decoded.push(...reference.kusdtAllocation(tx,prior));
    if(network==='mainnet'&&!decoded.length&&!decoded.burnCid){
      const extra=decodeProfile(tx,prior);
      if(extra.length||extra.burnCid){
        decoded.push(...extra);
        if(extra.burnCid){decoded.burnCid=extra.burnCid;decoded.burnRaw=extra.burnRaw}
      }
    }
    const save=lane==='live'&&scope&&receipt?id=>{
      check(db.isTransaction&&!readOnly,'missing envelope transaction');
      put('original-envelope:'+id,receipt(id));
    }:undefined;
    const grouped=new Map();
    function touch(cid){
      check(hash(cid),'invalid family');
      if(!grouped.has(cid))grouped.set(cid,[]);
      return grouped.get(cid);
    }
    prior.forEach((v,i)=>{
      if(scope){
        if(v&&!scope.allow.has(v.cid)&&!discovery.anchors?.has(point(tx.inputs[i])))return;
        if(!v&&!discovery.anchors?.has(point(tx.inputs[i])))return;
      }else if(!v&&tx.spent?.[i])return;
      if(v)touch(v.cid);
      q('INSERT INTO consumed VALUES(?,?)').run(point(tx.inputs[i]),tx.id);
    });
    for(const row of decoded.recovered??[]){
      if(scope&&!scope.allow.has(row.cid))continue;
      q('INSERT INTO recovered VALUES(?,?,?)').run(point(row),tx.id,JSON.stringify(row));
    }
    tx.outputs.forEach((o,i)=>{if(o.covenant&&(!scope||scope.allow.has(o.covenant.covenantId)))touch(o.covenant.covenantId).push(i)});
    for(const [cid,indices] of grouped){
      const born=indices.length>0&&genesis(tx,cid);
      let meta=null,recognized=born&&launchCandidate(tx,cid,scope?.preparation??(()=>null));
      if(born){
        const ai=tx.outputs[indices[0]].covenant.authorizingInput,input=tx.inputs[ai];
        const preparation=q('SELECT body FROM prep WHERE id=?').get(input.transactionId);
        const launch=preparation?decode(preparation.body):scope?.preparation(input.transactionId);
        if(launch)meta=declaration(launch,tx,cid,indices);
        // An earlier preparation may be in the as-yet unscanned archive.
        if(meta||lane==='live'&&!get('history')?.joined)
          q('INSERT INTO launch_link VALUES(?,?,?)').run(tx.id,input.transactionId,cid);
      }
      for(const index of indices){
        const o=tx.outputs[index];
        const row=decoded.find(x=>x.cid===cid&&x.index===index)??(born?existing(network,tx,index,reader.verifyOutput):undefined);
        let encrypted=null;
        if(row) {
          recognized=true;
          if(row.role==='holder'&&row.ownerScheme===0&&row.amountRaw!=='0'&&row.profile!=='kcc20-46'){
            try{encrypted=seal(network,hint(row),save)}
            catch(e){
              if(!(e instanceof TypeError&&e.message==='Unsupported receive evidence'))throw e;
              put('unsupportedRecipients',(get('unsupportedRecipients')??0)+1);
            }
          }
        }
        q('INSERT INTO coin VALUES(?,?,?,?,?,?,?,?)').run(tx.id+':'+index,tx.id,cid,o.scriptPublicKey,o.value,
          +born,row?JSON.stringify(row):null,encrypted);
      }
      if(decoded.recovered?.some(r=>r.cid===cid)||decoded.burnCid===cid)recognized=true;
      q('INSERT INTO facts VALUES(?,?,?,?,?,?)').run(cid,tx.id,+born,+recognized,meta,decoded.burnCid===cid?decoded.burnRaw:null);
    }
    return true;
  }
  function fingerprint(rows){
    return createHash('sha256').update(JSON.stringify(rows.map(c=>[c.outpoint,c.script,c.value]).sort())).digest('hex');
  }
  function start(lane,anchor) {
    check(['live','history'].includes(lane)&&hash(anchor),'start');
    if(!get(lane))put(lane,{anchor,tip:anchor,daa:0,time:0,blocks:0,joined:false});
    return get(lane);
  }
  // Cache only the presence of an Analyzer marker. Older databases and
  // writes from an older worker remain readable and default to a full scan.
  function mark(n,digest,evidence){
    const possible=evidence.some(t=>t.payload?.startsWith('4f4d4120')&&t.outputs[0]?.covenant);
    const v11=possible && evidence.some(t=>t.outputs[0]?.covenant && t.payload?.startsWith(
      '4f4d4120442d537461626c65636f696e2066616d696c79207631310a') && t.accepted);
    if(network==='testnet-10'||v11)
      q('INSERT OR REPLACE INTO family_pages VALUES(?,?,?)').run(n,digest,v11?2:+possible);
  }
  function warm(){return false}
  function deep(reason){
    throw Object.assign(Error(reason),{code:'TD_DEEP'});
  }
  function row(lane,h){
    const v=q('SELECT h,prev,daa,t FROM trail WHERE lane=? AND h=?').get(lane,h);
    if(!v||!hash(v.h)||!hash(v.prev)||v.h===v.prev||!Number.isSafeInteger(v.daa)||v.daa<=0||
        !Number.isSafeInteger(v.t)||v.t<=0)deep('Missing retained parent metadata');
    return v;
  }
  function fork(lane,removed){
    const saved=get(lane);
    check(saved&&!saved.joined&&hash(saved.tip),'invalid lane');
    if(removed.length>16384||removed.length>=saved.blocks)deep('Rewind past retained lane');
    let tip=row(lane,saved.tip);
    check(saved.daa===tip.daa&&saved.time===tip.t,'retained tip differs');
    for(const old of removed){
      check(old===tip.h,'invalid rewind');
      const previous=row(lane,tip.prev);
      check(previous.daa<=tip.daa,'corrupt parent order');
      tip=previous;
    }
    return tip;
  }
  function apply(lane,from,{blocks,removed=[]},transition,commitRebuild){
    return atomic(()=>{
      const recovered=lane==='recovery';
      const progress=recovered?{anchor:from,tip:from,daa:0,time:0,blocks:0}:get(lane);
      check(hash(from)&&progress?.tip===from&&!progress.joined,'stale progress');
      const now=Date.now();
      check(['live','history','recovery'].includes(lane)&&removed.length<=16384&&
        (recovered||blocks.length<=16384),'page bounds');
      if(transition){
        check(!recovered&&blocks.length>0&&get(stateKey(lane))?.cursor===from,'missing recovery cursor');
        const p=transition.parent;
        check(p.selected===true&&Number.isSafeInteger(p.blue)&&p.blue>0,'fork changed');
        if(!progress.blocks&&!removed.length){
          check(progress.anchor===from&&p.hash===from&&p.daa>0&&p.time>0,'starting anchor changed');
        }else{
          const expected=fork(lane,removed);
          check(p.hash===expected.h&&p.daa===expected.daa&&p.time===expected.t&&p.parent===expected.prev,'fork changed');
        }
      }else if(!recovered)check(!get(stateKey(lane)),'recovery pending');
      const seen=new Set();
      for(const h of removed){
        check(!seen.has(h),'duplicate reversal');seen.add(h);
        check(h===progress.tip&&!recovered,'invalid rewind');
        const row=q('SELECT prev FROM trail WHERE lane=? AND h=?').get(lane,h);
        check(row,'reorg beyond retained anchor');
        q('DELETE FROM tx WHERE b=?').run(h);
        q('DELETE FROM trail WHERE lane=? AND h=?').run(lane,h);
        const parent=q('SELECT daa,t FROM trail WHERE lane=? AND h=?').get(lane,row.prev);
        if(parent){
          check(Number.isSafeInteger(parent.daa)&&parent.daa>0&&Number.isSafeInteger(parent.t)&&parent.t>0,'missing parent metadata');
          Object.assign(progress,{tip:row.prev,daa:parent.daa,time:parent.t,blocks:progress.blocks-1});
        }else{
          // Direct offline callers can replace a lane entirely at its own
          // starting anchor. Online recovery always requires a proved parent.
          if(transition||progress.blocks!==1||row.prev!==progress.anchor||!blocks.length)deep('Missing retained parent');
          Object.assign(progress,{tip:row.prev,daa:blocks[0].daa,time:blocks[0].time,blocks:0});
        }
      }
      if(removed.length){
        watched=undefined;
        q("DELETE FROM meta WHERE key>='profile:' AND key<'profile;'").run();
        if(transition)put('recheckPublication',true);
      }
      if(removed.length&&network==='mainnet')q("DELETE FROM meta WHERE (key>='checked:' AND key<'checked;') OR key='supplementProof'").run();
      const join=lane==='history'?get('live')?.anchor:null;
      if(!removed.length&&!blocks.length)return {...progress,saved:0};
      const n=q('INSERT INTO pages(lane,anchor,checked) VALUES (?,?,?)').run(lane,from,now).lastInsertRowid;
      const evidence=[];
      const selection=lane==='live'?selectionPage(removed,n,evidence):null;
      let count=0;
      for(const b of blocks){
        check(!seen.has(b.hash)&&hash(b.hash)&&b.hash!==progress.tip&&Number.isSafeInteger(b.time)&&Number.isSafeInteger(b.daa)&&
          b.daa>=progress.daa&&b.time>0,'block order');
        seen.add(b.hash);
        if(lane==='history'&&b.hash!==join&&b.daa>=Number(get('liveFirst')??Infinity)&&
            q("SELECT h FROM trail WHERE lane='live' AND h=?").get(b.hash)){
          // A later intersection cannot prove continuity through a missing anchor.
          progress.joined=true;
          const holes=get('gaps')??[];
          holes.push({lane,tip:progress.tip,next:b.hash,at:now});put('gaps',holes);
          break;
        }
        if(!recovered&&!progress.blocks){put(lane+'First',b.daa);put(lane+'FirstBlock',b.hash)}
        if(!recovered)q('INSERT INTO trail VALUES(?,?,?,?,?)').run(lane,b.hash,progress.tip,b.daa,b.time);
        for(const tx of b.transactions){
          const scope=selection?.select(tx,b);
          if(selection&&!scope)continue;
          if(accept(tx,b,n,evidence.length,lane,scope))evidence.push(tx);
        }
        Object.assign(progress,{tip:b.hash,daa:b.daa,time:b.time});
        progress.blocks++;count++;
        if(join===b.hash){progress.joined=true;break}
      }
      const compressed=encode({removed,evidence});
      const digest=createHash('sha256').update(compressed).digest('hex');
      q('UPDATE pages SET last=?,span=?,payload=?,digest=? WHERE n=?').run(progress.tip,count,compressed,digest,n);
      recordPacket(db,n,digest,evidence,removed);
      mark(n,digest,evidence);
      if(!recovered){
        progress.updated=now;
        put(lane,progress);
        if(transition)put(stateKey(lane),validateRecovery(transition.replay,network,lane,progress));
        // Long-term anchors are recorded in pages. Only the most recent
        // selected-chain headers are needed for exact short reorg recovery.
        if(n%32===0)q('DELETE FROM trail WHERE rowid < (SELECT max(rowid) FROM trail)-65536').run();
      }
      indexPage(index.ctx,n,digest,evidence);
      index.accept({lane,from,progress,removed,get});
      if(commitRebuild){
        const result=commitRebuild({...progress,saved:evidence.length});
        check(!result?.then,'asynchronous rebuild metadata');
      }
      return {...progress,saved:evidence.length,selection:selection?.totals};
    });
  }
  function gap(lane,next){
    check(hash(next),'gap anchor');
    atomic(()=>{
      const old=get(lane);
      check(old&&old.tip!==next,'same anchor');
      const gaps=get('gaps')??[];
      gaps.push({lane,tip:old.tip,next,at:Date.now()});put('gaps',gaps);
      put(lane,null);start(lane,next);
      if(lane==='live'&&get('history')?.joined)put('history',{...get('history'),joined:false});
    });
  }
  function report(){return snapshot(db,network,get,readOnly)}
  function records(cid) {
    return q('SELECT outpoint,creator,cid,script,value,born,state,sealed FROM ix_live WHERE cid=?').all(cid);
  }
  return {nodePolicy,index,db,file:path,network,get,put,start,row,fork,apply,gap,report,records,fingerprint,warm,close:()=>db.close()};
}
