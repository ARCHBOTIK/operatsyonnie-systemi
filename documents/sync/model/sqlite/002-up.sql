BEGIN IMMEDIATE;
CREATE TABLE push_receipts (
    vault_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest BLOB NOT NULL CHECK (typeof(request_digest) = 'blob' AND length(request_digest) = 32),
    receipt BLOB NOT NULL CHECK (typeof(receipt) = 'blob' AND length(receipt) BETWEEN 1 AND 16384),
    expires_at_epoch INTEGER NOT NULL CHECK (expires_at_epoch > 0),
    PRIMARY KEY (vault_id, device_id, idempotency_key),
    FOREIGN KEY (vault_id, device_id) REFERENCES vault_devices(vault_id, device_id) ON DELETE RESTRICT
);
CREATE INDEX ix_push_receipts_expiry ON push_receipts(expires_at_epoch);
PRAGMA user_version = 2;
COMMIT;
