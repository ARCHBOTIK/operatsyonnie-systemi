-- Run atomically after SP-013 DDL; do not assume earlier changes were delivered.
CREATE TABLE outbox_limits(
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  max_count INTEGER NOT NULL CHECK(max_count>0),
  max_bytes INTEGER NOT NULL CHECK(max_bytes>0),
  queued_count INTEGER NOT NULL DEFAULT 0 CHECK(queued_count>=0),
  queued_bytes INTEGER NOT NULL DEFAULT 0 CHECK(queued_bytes>=0)
);
INSERT INTO outbox_limits(singleton,max_count,max_bytes) VALUES(1,12000,16777216);
CREATE TABLE outbox_pending(
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  vault TEXT NOT NULL, device TEXT NOT NULL, operation TEXT NOT NULL,
  payload_bytes INTEGER NOT NULL CHECK(payload_bytes>0),
  UNIQUE(vault,device,operation),
  FOREIGN KEY(vault,device,operation) REFERENCES changes(vault,device,operation) ON DELETE RESTRICT
);
CREATE INDEX outbox_scope_order ON outbox_pending(vault,device,sequence);
CREATE TRIGGER outbox_budget BEFORE INSERT ON outbox_pending
BEGIN
  SELECT CASE WHEN queued_count >= max_count OR NEW.payload_bytes > max_bytes - queued_bytes
              THEN RAISE(ABORT,'outbox limit reached') END FROM outbox_limits WHERE singleton=1;
END;
CREATE TRIGGER outbox_count_insert AFTER INSERT ON outbox_pending BEGIN
  UPDATE outbox_limits SET queued_count=queued_count+1,queued_bytes=queued_bytes+NEW.payload_bytes
  WHERE singleton=1;
END;
CREATE TRIGGER outbox_count_delete AFTER DELETE ON outbox_pending BEGIN
  UPDATE outbox_limits SET queued_count=queued_count-1,queued_bytes=queued_bytes-OLD.payload_bytes
  WHERE singleton=1;
END;
CREATE TRIGGER change_enqueue AFTER INSERT ON changes BEGIN
  INSERT INTO outbox_pending(vault,device,operation,payload_bytes)
  VALUES(NEW.vault,NEW.device,NEW.operation,LENGTH(NEW.envelope));
END;
CREATE TRIGGER change_no_update BEFORE UPDATE ON changes BEGIN
  SELECT RAISE(ABORT,'journal entry is immutable');
END;
CREATE TRIGGER change_no_delete BEFORE DELETE ON changes BEGIN
  SELECT RAISE(ABORT,'journal entry is immutable');
END;
INSERT INTO outbox_pending(vault,device,operation,payload_bytes)
  SELECT vault,device,operation,LENGTH(envelope) FROM changes ORDER BY rowid;
PRAGMA user_version=14;
