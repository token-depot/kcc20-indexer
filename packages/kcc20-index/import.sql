-- Only existing normalized tables. No block RPCs or expansion of the page archive.
INSERT INTO ix_block SELECT h,daa,prev,t,1,1 FROM legacy.trail WHERE lane='live';
INSERT INTO ix_event
 SELECT f.cid,f.txid,t.score,t.b,t.ordinal,f.genesis,f.recognized,f.declared,f.burn
 FROM legacy.facts f JOIN legacy.tx t ON t.id=f.txid;
INSERT INTO ix_live
 SELECT c.outpoint,c.cid,c.creator,t.score,c.script,c.value,c.born,c.state,c.sealed
 FROM legacy.coin c JOIN legacy.tx t ON t.id=c.creator
 WHERE NOT EXISTS (SELECT 1 FROM legacy.consumed s WHERE s.outpoint=c.outpoint);
INSERT INTO ix_orphan
 SELECT c.cid,c.outpoint FROM legacy.coin c JOIN legacy.consumed s ON s.outpoint=c.outpoint
 WHERE NOT EXISTS(SELECT 1 FROM legacy.facts f WHERE f.cid=c.cid AND f.txid=s.spender);
INSERT INTO ix_dirty SELECT DISTINCT cid FROM ix_event WHERE recognized=1 OR declared IS NOT NULL;
