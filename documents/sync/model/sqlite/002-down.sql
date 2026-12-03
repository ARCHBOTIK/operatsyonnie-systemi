BEGIN IMMEDIATE;
-- Do not remove live receipts. Installation code executes this script inside
-- a stopped writer window, and must roll back a failed migration invocation.
CREATE TEMP TABLE rollback_receipt_guard (live_count INTEGER CHECK (live_count = 0));
INSERT INTO rollback_receipt_guard
SELECT count(*) FROM push_receipts WHERE expires_at_epoch > unixepoch();
DROP TABLE rollback_receipt_guard;
DROP TABLE push_receipts;
PRAGMA user_version = 1;
COMMIT;
