// A deployment is a candidate until the normal family verifier accepts it.
// Bind the locator to the active transaction and to its original page digest.
import {createHash} from 'node:crypto';
import {inflateRawSync} from 'node:zlib';
const marker=Buffer.from('OMA D-Stablecoin family v11\n').toString('hex');
const sha=b=>createHash('sha256').update(b).digest('hex');
const check=v=>{if(!v)throw Error('Invalid KCC20 deployment record')};
function retain(ctx,p,digest,ordinal,tx){
  const cid=tx.outputs[0]?.covenant?.covenantId;
  if(!cid||!tx.payload?.startsWith('4f4d4120'))return;
  const row=ctx.q('SELECT t.b FROM tx t JOIN facts f ON f.txid=t.id WHERE t.id=? AND t.p=? AND t.ordinal=? AND f.cid=? AND f.genesis=1')
    .get(tx.id,p,ordinal,cid);
  if(!row)return;
  const v11=tx.payload.startsWith(marker)&&!!tx.accepted;
  if(!v11&&ctx.network!=='testnet-10')return;
  const body=JSON.stringify(tx);
  ctx.q('INSERT INTO ix_deployment VALUES(?,?,?,?,?,?,?,?,?)')
    .run(tx.id,cid,row.b,p,ordinal,digest,Number(v11),body,sha(body));
}
export function initializeDeployments(ctx){
  const {db,q}=ctx;
  db.exec(`CREATE TABLE ix_deployment(id TEXT PRIMARY KEY,cid TEXT NOT NULL,b TEXT NOT NULL,p INTEGER NOT NULL,
    ordinal INTEGER NOT NULL,digest TEXT NOT NULL,v11 INTEGER NOT NULL,body TEXT NOT NULL,checksum TEXT NOT NULL);
    CREATE INDEX ix_deployment_page ON ix_deployment(p,ordinal);
    CREATE INDEX ix_deployment_v11 ON ix_deployment(v11,p,ordinal);
    CREATE INDEX ix_deployment_cid ON ix_deployment(cid);`);
  // Select genesis records from the existing birth index. Do not walk blocks,
  // decompress ordinary transfer pages, or fall back to any network source.
  const refs=q(`SELECT t.id,t.p,t.ordinal,g.digest FROM facts f INDEXED BY births
    JOIN tx t ON t.id=f.txid JOIN pages g ON g.n=t.p
    LEFT JOIN family_pages m ON m.n=g.n AND m.digest=g.digest
    WHERE f.genesis=1 AND g.lane IN ('live','history')
      AND (m.possible=2 OR (?=1 AND (m.possible IS NULL OR m.possible<>0)))
    ORDER BY t.p,t.ordinal`);
  let page,rows,last;
  for(const r of refs.iterate(Number(ctx.network==='testnet-10'))){
    if(page!==r.p){
      const blob=q('SELECT payload FROM pages WHERE n=? AND length(payload)<=67108864').get(r.p)?.payload;
      check(blob&&sha(blob)===r.digest);
      rows=JSON.parse(inflateRawSync(blob,{maxOutputLength:64*1024*1024})).evidence;
      check(Array.isArray(rows));page=r.p;
    }
    const tx=rows[r.ordinal];check(tx?.id===r.id);
    if(last!==r.id)retain(ctx,r.p,r.digest,r.ordinal,tx);
    last=r.id;
  }
}
export function indexPage(ctx,p,digest,evidence){
  ctx.q(`DELETE FROM ix_deployment WHERE id IN (SELECT txid FROM ix_fact)
    AND NOT EXISTS(SELECT 1 FROM tx t WHERE t.id=ix_deployment.id AND t.b=ix_deployment.b AND t.p=ix_deployment.p)`).run();
  for(const [n,tx] of evidence.entries())retain(ctx,p,digest,n,tx);
}
export function deploymentBody(r){
  check(sha(r.body)===r.checksum);
  const tx=JSON.parse(r.body);
  check(tx.id===r.id&&tx.outputs[0]?.covenant?.covenantId===r.cid);
  return tx;
}
export const deployments=`SELECT d.* FROM ix_deployment d JOIN tx t ON t.id=d.id
  AND t.b=d.b AND t.ordinal=d.ordinal AND t.p=d.p JOIN pages g ON g.n=t.p AND g.digest=d.digest
  JOIN facts f ON f.txid=d.id AND f.cid=d.cid AND f.genesis=1`;
