PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;
CREATE TABLE vaults (
    vault_id TEXT PRIMARY KEY NOT NULL,
    current_epoch INTEGER NOT NULL CHECK (current_epoch > 0),
    next_sequence INTEGER NOT NULL DEFAULT 1 CHECK (next_sequence > 0)
);
CREATE TABLE vault_devices (
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
    PRIMARY KEY (vault_id, device_id)
);
CREATE TABLE records (
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE RESTRICT,
    record_id TEXT NOT NULL,
    PRIMARY KEY (vault_id, record_id)
);
CREATE TABLE revisions (
    vault_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    created_by_device TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    key_epoch INTEGER NOT NULL CHECK (key_epoch > 0),
    envelope BLOB NOT NULL CHECK (typeof(envelope) = 'blob' AND length(envelope) BETWEEN 1 AND 262144),
    PRIMARY KEY (vault_id, record_id, revision_id),
    UNIQUE (vault_id, sequence),
    UNIQUE (vault_id, created_by_device, operation_id),
    FOREIGN KEY (vault_id, record_id) REFERENCES records(vault_id, record_id) ON DELETE RESTRICT,
    FOREIGN KEY (vault_id, created_by_device) REFERENCES vault_devices(vault_id, device_id) ON DELETE RESTRICT
);
CREATE TABLE revision_parents (
    vault_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    child_id TEXT NOT NULL,
    parent_id TEXT NOT NULL CHECK (parent_id <> child_id),
    PRIMARY KEY (vault_id, record_id, child_id, parent_id),
    FOREIGN KEY (vault_id, record_id, child_id) REFERENCES revisions(vault_id, record_id, revision_id) ON DELETE RESTRICT,
    FOREIGN KEY (vault_id, record_id, parent_id) REFERENCES revisions(vault_id, record_id, revision_id) ON DELETE RESTRICT
);
CREATE INDEX ix_revision_parent_lookup ON revision_parents(vault_id, record_id, parent_id);
CREATE TRIGGER revision_parents_forward_only
BEFORE INSERT ON revision_parents
WHEN (SELECT sequence FROM revisions
      WHERE vault_id=NEW.vault_id AND record_id=NEW.record_id AND revision_id=NEW.parent_id)
  >= (SELECT sequence FROM revisions
      WHERE vault_id=NEW.vault_id AND record_id=NEW.record_id AND revision_id=NEW.child_id)
BEGIN
  SELECT RAISE(ABORT, 'parent must precede child');
END;
CREATE TABLE device_acks (
    vault_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    acknowledged_sequence INTEGER NOT NULL CHECK (acknowledged_sequence > 0),
    PRIMARY KEY (vault_id, device_id),
    FOREIGN KEY (vault_id, device_id) REFERENCES vault_devices(vault_id, device_id) ON DELETE RESTRICT,
    FOREIGN KEY (vault_id, acknowledged_sequence) REFERENCES revisions(vault_id, sequence) ON DELETE RESTRICT
);
CREATE INDEX ix_ack_by_sequence ON device_acks(vault_id, acknowledged_sequence);
PRAGMA user_version = 1;
COMMIT;
