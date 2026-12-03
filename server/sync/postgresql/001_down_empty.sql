-- Disposable empty rehearsal only. Never run on an active deployment.
BEGIN;
SELECT pg_advisory_xact_lock(837154925, 1);
LOCK TABLE sp_sync.vaults,sp_sync.devices,sp_sync.changes,sp_sync.parents,
  sp_sync.cursors,sp_sync.retention_fences IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
  IF EXISTS(SELECT 1 FROM sp_sync.vaults) OR EXISTS(SELECT 1 FROM sp_sync.devices)
    OR EXISTS(SELECT 1 FROM sp_sync.changes) OR EXISTS(SELECT 1 FROM sp_sync.parents)
    OR EXISTS(SELECT 1 FROM sp_sync.cursors) OR EXISTS(SELECT 1 FROM sp_sync.retention_fences)
  THEN RAISE EXCEPTION 'Nonempty sync schema cannot be rolled back destructively'; END IF;
END $$;
DROP TABLE sp_sync.retention_fences,sp_sync.cursors,sp_sync.parents,sp_sync.changes,
  sp_sync.devices,sp_sync.vaults,sp_sync.schema_migrations;
DROP FUNCTION sp_sync.assign_vault_sequence();
DROP SCHEMA sp_sync;
COMMIT;
