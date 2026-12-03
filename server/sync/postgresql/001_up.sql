-- Additive: does not read or modify legacy relay tables.
BEGIN;
SELECT pg_advisory_xact_lock(837154925, 1);
CREATE SCHEMA IF NOT EXISTS sp_sync;
CREATE TABLE IF NOT EXISTS sp_sync.schema_migrations(
  version integer PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS sp_sync.vaults(
  vault_id uuid PRIMARY KEY,
  current_epoch integer NOT NULL CHECK(current_epoch > 0),
  last_seq bigint NOT NULL DEFAULT 0 CHECK(last_seq >= 0)
);
CREATE TABLE IF NOT EXISTS sp_sync.devices(
  vault_id uuid NOT NULL REFERENCES sp_sync.vaults ON DELETE RESTRICT,
  device_id uuid NOT NULL,
  revoked boolean NOT NULL DEFAULT false,
  PRIMARY KEY(vault_id,device_id)
);
CREATE TABLE IF NOT EXISTS sp_sync.changes(
  seq bigint NOT NULL CHECK(seq > 0),
  vault_id uuid NOT NULL,
  device_id uuid NOT NULL,
  operation_id uuid NOT NULL,
  record_id uuid NOT NULL,
  revision_id uuid NOT NULL,
  epoch integer NOT NULL CHECK(epoch > 0),
  envelope bytea NOT NULL CHECK(octet_length(envelope) BETWEEN 1 AND 262144),
  FOREIGN KEY(vault_id,device_id) REFERENCES sp_sync.devices ON DELETE RESTRICT,
  PRIMARY KEY(vault_id,seq),
  UNIQUE(vault_id,device_id,operation_id),
  UNIQUE(vault_id,record_id,revision_id)
);
-- Serialize assignment and commit within each vault. Global PostgreSQL identity
-- sequences alone would allow a later commit to appear before an earlier number.
CREATE OR REPLACE FUNCTION sp_sync.assign_vault_sequence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  UPDATE sp_sync.vaults SET last_seq = last_seq + 1
    WHERE vault_id = NEW.vault_id RETURNING last_seq INTO NEW.seq;
  IF NOT FOUND THEN RAISE foreign_key_violation USING MESSAGE = 'Unknown sync vault'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS assign_vault_sequence ON sp_sync.changes;
CREATE TRIGGER assign_vault_sequence BEFORE INSERT ON sp_sync.changes
  FOR EACH ROW EXECUTE FUNCTION sp_sync.assign_vault_sequence();
CREATE TABLE IF NOT EXISTS sp_sync.parents(
  vault_id uuid NOT NULL,
  record_id uuid NOT NULL,
  revision_id uuid NOT NULL,
  parent_id uuid NOT NULL,
  CHECK(revision_id <> parent_id),
  PRIMARY KEY(vault_id,record_id,revision_id,parent_id),
  FOREIGN KEY(vault_id,record_id,revision_id)
    REFERENCES sp_sync.changes(vault_id,record_id,revision_id) ON DELETE RESTRICT,
  FOREIGN KEY(vault_id,record_id,parent_id)
    REFERENCES sp_sync.changes(vault_id,record_id,revision_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS sp_sync_parents_reverse ON sp_sync.parents(vault_id,record_id,parent_id);
CREATE TABLE IF NOT EXISTS sp_sync.cursors(
  vault_id uuid NOT NULL,
  device_id uuid NOT NULL,
  applied_seq bigint,
  PRIMARY KEY(vault_id,device_id),
  FOREIGN KEY(vault_id,device_id) REFERENCES sp_sync.devices ON DELETE RESTRICT,
  FOREIGN KEY(vault_id,applied_seq) REFERENCES sp_sync.changes(vault_id,seq) ON DELETE RESTRICT
);
-- Opt-in retention marker only for a later version explicitly accepting this
-- metadata exposure. V1 transports deletion only inside the opaque envelope.
CREATE TABLE IF NOT EXISTS sp_sync.retention_fences(
  vault_id uuid NOT NULL REFERENCES sp_sync.vaults ON DELETE RESTRICT,
  record_id uuid NOT NULL,
  tombstone_revision uuid NOT NULL,
  retained_until timestamptz NOT NULL,
  PRIMARY KEY(vault_id,record_id),
  FOREIGN KEY(vault_id,record_id,tombstone_revision)
    REFERENCES sp_sync.changes(vault_id,record_id,revision_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS sp_sync_retention_due ON sp_sync.retention_fences(retained_until);
INSERT INTO sp_sync.schema_migrations VALUES(1) ON CONFLICT DO NOTHING;
COMMIT;
