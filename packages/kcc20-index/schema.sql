-- One private ledger per network. No private keys or wallet/address queries.
CREATE TABLE IF NOT EXISTS ix_identity(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),network TEXT NOT NULL CHECK(network IN ('mainnet','testnet-10')),
 version INTEGER NOT NULL, source TEXT NOT NULL, first_daa INTEGER, coverage TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ix_point(
 seq INTEGER PRIMARY KEY,daa INTEGER NOT NULL CHECK(daa>0),hash TEXT NOT NULL,
 parent_seq INTEGER REFERENCES ix_point,at_ms INTEGER NOT NULL,recorded INTEGER NOT NULL,
 lane TEXT NOT NULL, source_seq INTEGER, source_digest TEXT, gaps INTEGER NOT NULL,
 joined INTEGER NOT NULL,removed TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_by_daa ON ix_point(daa,hash,seq);
CREATE INDEX IF NOT EXISTS ix_by_hash ON ix_point(hash,seq);
CREATE TABLE IF NOT EXISTS ix_block(
 hash TEXT PRIMARY KEY,daa INTEGER NOT NULL,prior TEXT,ms INTEGER,canonical INTEGER NOT NULL,seq INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_block_score ON ix_block(daa,canonical,hash);
CREATE INDEX IF NOT EXISTS ix_block_seq ON ix_block(seq);
CREATE TABLE IF NOT EXISTS ix_event(
 cid TEXT NOT NULL,txid TEXT NOT NULL,daa INTEGER NOT NULL,block TEXT NOT NULL,ord INTEGER,
 genesis INTEGER,recognized INTEGER,declared TEXT,burn TEXT, PRIMARY KEY(cid,txid));
CREATE INDEX IF NOT EXISTS ix_timeline ON ix_event(cid,daa DESC,block,ord,txid);
CREATE INDEX IF NOT EXISTS ix_tx ON ix_event(txid);
CREATE INDEX IF NOT EXISTS ix_recent ON ix_event(daa,cid);
CREATE INDEX IF NOT EXISTS ix_birth ON ix_event(cid) WHERE genesis=1;
CREATE INDEX IF NOT EXISTS ix_eligible ON ix_event(cid) WHERE recognized=1 OR declared IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_incomplete ON ix_event(cid) WHERE genesis=0 AND recognized=0;
CREATE TABLE IF NOT EXISTS ix_live(
 outpoint TEXT PRIMARY KEY,cid TEXT NOT NULL,creator TEXT NOT NULL,score INTEGER NOT NULL,
 script TEXT,value TEXT,born INTEGER,state TEXT,sealed TEXT);
CREATE INDEX IF NOT EXISTS ix_live_family ON ix_live(cid,outpoint);
CREATE INDEX IF NOT EXISTS ix_live_hints ON ix_live(sealed) WHERE sealed IS NOT NULL;
CREATE TABLE IF NOT EXISTS ix_orphan(cid TEXT NOT NULL,outpoint TEXT PRIMARY KEY);
CREATE INDEX IF NOT EXISTS ix_missing ON ix_orphan(cid);
CREATE TABLE IF NOT EXISTS ix_totals(cid TEXT PRIMARY KEY,burn TEXT NOT NULL,issued_epoch TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ix_family(
 cid TEXT PRIMARY KEY,seq INTEGER NOT NULL,body TEXT NOT NULL,symbol TEXT,name TEXT,valid_until INTEGER);
CREATE INDEX IF NOT EXISTS ix_symbol ON ix_family(symbol COLLATE NOCASE,cid);
CREATE INDEX IF NOT EXISTS ix_name ON ix_family(name COLLATE NOCASE,cid);
CREATE INDEX IF NOT EXISTS ix_expiry ON ix_family(valid_until) WHERE valid_until IS NOT NULL;
CREATE TABLE IF NOT EXISTS ix_vault(outpoint TEXT PRIMARY KEY,cid TEXT NOT NULL,seq INTEGER NOT NULL,body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_vault_cid ON ix_vault(cid,outpoint);
CREATE TABLE IF NOT EXISTS ix_dirty(cid TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS ix_change(
 id INTEGER PRIMARY KEY,seq INTEGER NOT NULL,kind TEXT NOT NULL,k TEXT NOT NULL,before_value TEXT,after_value TEXT);
CREATE INDEX IF NOT EXISTS ix_delta ON ix_change(seq,id);
CREATE TABLE IF NOT EXISTS ix_delivery(
 seq INTEGER PRIMARY KEY,revision INTEGER NOT NULL,tip TEXT NOT NULL,daa INTEGER NOT NULL,
 digest TEXT NOT NULL UNIQUE,predecessor TEXT,manifest TEXT NOT NULL,patch TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_delivery_rev ON ix_delivery(revision);
CREATE TABLE IF NOT EXISTS ix_frozen(
 hash TEXT NOT NULL,daa INTEGER NOT NULL,outpoint TEXT NOT NULL,cid TEXT NOT NULL,
 score INTEGER NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(hash,outpoint)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_frozen_cid ON ix_frozen(cid,daa);
