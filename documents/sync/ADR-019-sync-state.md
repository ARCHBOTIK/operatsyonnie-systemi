# SP-019: One sync state and one worker lease

The C# reference exposes immutable UI snapshots for Idle, Queued, Connecting,
Syncing, Conflict, Degraded, Unauthorized, Blocked and Completed. The caller
publishes the same snapshot source to each UI surface. UI refresh cannot
launch an extra worker; a guarded generation admits one worker. On
cancel/disconnect, suppress late updates but keep its worker slot until the
transport drains. Treat network timeout as degraded, with rescheduling
governed by SP-017. Authorization, policy or conflict barriers require
explicit handling rather than generic retries.

Report "Синхронизировано" only for Completed. Transport success is not a
durable commit. The worker must provide evidence of matched acknowledgments
and a locally durably applied cursor, with no pending work left. For partial
progress show confirmed item counts and keep Queued. Report only fixed reason
codes and counts to the UI/diagnostics; never log envelopes, cursor tokens,
account credentials or record titles.

Integration contract: the owner reports pending operations before applying a
worker's confirmed delta, never counts the same durable removal twice, and
re-reads the queue after cancellation or on startup. A production adapter
must reconcile the outbox and cursor in durable transactions and linearize
snapshot updates with local editing. The C# reference neither owns that
storage nor sends requests or schedules native timers.

Use `dotnet run --project experiments/SyncStatePrototype -c Release`.
Fifteen assertions passed, covering all nine phases, 32 concurrent attempts
admitting one worker, network loss fencing a late completion, missing commit
evidence, partial progress and stale cursor. Not wired to app navigation or
accessible status messages; no Android or Windows device testing.
