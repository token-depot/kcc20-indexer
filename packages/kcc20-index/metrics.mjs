// The strict v2 family remains compatible with the wallet catalog.
// Observations are explicitly qualified and cannot authorize spending.
export function setupMetrics(db){
  db.exec(`
    CREATE TABLE IF NOT EXISTS ix_metrics_v1(cid TEXT PRIMARY KEY,body TEXT,dirty INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ix_pending_metrics ON ix_metrics_v1(cid) WHERE dirty=1;
    CREATE TABLE IF NOT EXISTS ix_public_metrics_v1(cid TEXT PRIMARY KEY,body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS ix_metrics_head_v1(id INTEGER PRIMARY KEY,body TEXT NOT NULL,signature TEXT NOT NULL);
  `);
}
export function metrics(result,owners,fixed,coverage){
  const {amounts,conflict,observed}=result;
  const {covered,orphan,unresolved}=coverage;
  const complete=covered&&!orphan&&!unresolved&&!owners.unknownOutputs;
  const identities=complete&&!owners.unidentifiedOutputs;
  const verification={};
  for(const [name,value] of Object.entries(amounts))
    verification[name]=conflict?'conflict':value===null?'unknown':'verified';
  const verifiedOwners={};
  for(const key of ['holderCount','walletHolders','scriptHolders','contractHolders',
      'walletBalance','scriptBalance','contractBalance','unclassifiedBalance']){
    const ok=key==='unclassifiedBalance'?complete:identities;
    verifiedOwners[key]=ok&&!conflict?owners[key]:null;
    verification[key]=conflict?'conflict':ok?'verified':'partial';
  }
  // An index with missing outputs provides a lower bound only for the
  // observed set. Never present that as the definitive circulating supply.
  return {policy:fixed?.type??'other',...amounts,...verifiedOwners,verification,
    coverage:{...coverage,unknownOutputs:owners.unknownOutputs,unidentifiedOutputs:owners.unidentifiedOutputs},
    observed:conflict?null:{...owners,amount:observed}};
}
export function saveMetrics(q,cid,data){
  const body=data?JSON.stringify(data):null;
  q(`INSERT INTO ix_metrics_v1 VALUES(?,?,1) ON CONFLICT(cid)
     DO UPDATE SET body=excluded.body,dirty=1 WHERE body IS NOT excluded.body`).run(cid,body);
}
