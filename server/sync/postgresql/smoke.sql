-- Run only against a fresh disposable database: no external keys or records.
\set ON_ERROR_STOP on
DO $$
BEGIN
  IF to_regnamespace('sp_sync') IS NOT NULL OR to_regclass('fixture_legacy_relay') IS NOT NULL
  THEN RAISE EXCEPTION 'Fresh isolated test database required'; END IF;
END $$;
\ir 001_up.sql
\ir 001_down_empty.sql
CREATE TABLE fixture_legacy_relay(cipher bytea NOT NULL);
INSERT INTO fixture_legacy_relay VALUES(decode('0102','hex'));
\ir 001_up.sql
\ir 001_up.sql

BEGIN;
INSERT INTO sp_sync.vaults(vault_id,current_epoch) VALUES
 ('00000000-0000-0000-0000-000000000001',1),('00000000-0000-0000-0000-000000000002',1);
INSERT INTO sp_sync.devices(vault_id,device_id) VALUES
 ('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000003'),
 ('00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000004');

\timing on
INSERT INTO sp_sync.changes(vault_id,device_id,operation_id,record_id,revision_id,epoch,envelope)
SELECT '00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000003',
       md5('op'||i::text)::uuid,md5('record'||i::text)::uuid,md5('rev'||i::text)::uuid,
       1,decode(repeat('ff',256),'hex')
FROM generate_series(1,10000) AS i;
ANALYZE sp_sync.changes;
EXPLAIN (ANALYZE, BUFFERS) SELECT seq, envelope FROM sp_sync.changes
 WHERE vault_id='00000000-0000-0000-0000-000000000001' AND seq>5000 ORDER BY seq LIMIT 100;
SELECT pg_table_size('sp_sync.changes') AS heap_bytes,
       pg_indexes_size('sp_sync.changes') AS index_bytes;
DO $$
BEGIN
  IF (SELECT count(*) FROM sp_sync.changes) <> 10000
     OR (SELECT count(*) FROM sp_sync.schema_migrations) <> 1
     OR (SELECT cipher FROM fixture_legacy_relay) <> decode('0102','hex')
  THEN RAISE EXCEPTION 'Data preservation/fixture count mismatch'; END IF;
  BEGIN
    INSERT INTO sp_sync.cursors(vault_id,device_id,applied_seq)
    SELECT '00000000-0000-0000-0000-000000000002',
      '00000000-0000-0000-0000-000000000004',MIN(seq) FROM sp_sync.changes;
    RAISE EXCEPTION 'Cross-vault cursor unexpectedly accepted';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO sp_sync.parents(vault_id,record_id,revision_id,parent_id)
    SELECT a.vault_id,a.record_id,a.revision_id,b.revision_id
      FROM sp_sync.changes a JOIN sp_sync.changes b ON b.vault_id=a.vault_id AND b.seq=a.seq+1 WHERE a.seq=1;
    RAISE EXCEPTION 'Cross-record causal link unexpectedly accepted';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
END $$;
ROLLBACK;
