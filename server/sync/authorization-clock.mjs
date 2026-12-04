// Observe time in the same transaction that checks a credential or invitation.
// Persist the high-water mark to reject backwards clock changes across restarts.
export function prepareAuthorizationClock(db,now,maxTtl) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS authorization_clock (
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), floor_ms INTEGER NOT NULL CHECK(floor_ms>=0));
    INSERT OR IGNORE INTO authorization_clock VALUES(1,0);
  `);
  const read=db.prepare('SELECT floor_ms FROM authorization_clock WHERE singleton=1');
  const write=db.prepare('UPDATE authorization_clock SET floor_ms=? WHERE singleton=1');
  return ()=>{
    const instant=now(), floor=read.get()?.floor_ms;
    if (!Number.isSafeInteger(instant) || !Number.isSafeInteger(floor) ||
        instant<floor || instant>Number.MAX_SAFE_INTEGER-maxTtl) return null;
    if (instant>floor) write.run(instant);
    return instant;
  };
}
