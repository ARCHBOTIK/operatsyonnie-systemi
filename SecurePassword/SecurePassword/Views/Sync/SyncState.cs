namespace SecurePassword.SyncPrototype;

internal enum Phase { Idle, Queued, Connecting, Syncing, Conflict, Degraded, Unauthorized, Blocked, Completed }
internal enum Outcome { Accepted, Conflict, Offline, TimedOut, Unauthorized, Blocked, Cancelled, TlsFailure, ServerFailure, Partial }

internal sealed record Snapshot(Phase Phase, int Pending, int Confirmed, long AppliedCursor, bool WorkerActive, string? Reason, DateTimeOffset? LastSuccess = null);

internal sealed class SyncState(TimeProvider? timeProvider = null)
{
    private readonly object _gate = new();
    private readonly TimeProvider _clock = timeProvider ?? TimeProvider.System;
    private Snapshot _value = new(Phase.Idle, 0, 0, 0, false, null);
    private long _nextGeneration;
    private long? _lease;
    private bool _canPublish;
    // Manual/network requeue cannot clear authorization or conflict barriers accidentally.
    private bool _barrier;

    public Snapshot Current { get { lock (_gate) return _value; } }

    internal void Restore(DateTimeOffset? success, string? reason = null)
    {
        lock (_gate)
        {
            if (_lease.HasValue) throw new InvalidOperationException();
            _value = _value with { LastSuccess = success, Reason = reason,
                Phase = reason is null ? Phase.Idle : Phase.Blocked };
            _barrier = reason is not null;
        }
    }

    public void ObservePending(int total)
    {
        if (total < 0) throw new ArgumentOutOfRangeException(nameof(total));
        lock (_gate)
        {
            _value = _value with { Pending = total };
            if (!_value.WorkerActive && !_barrier && _value.Phase is Phase.Idle or Phase.Completed or Phase.Queued)
                _value = _value with { Phase = total > 0 ? Phase.Queued : Phase.Idle, Reason = null };
        }
    }

    public long? Begin(bool online, bool allowPull = false)
    {
        lock (_gate)
        {
            if (_lease.HasValue || _barrier || (_value.Pending == 0 && !allowPull))
                return null;
            if (!online)
            {
                _value = _value with { Phase = Phase.Degraded, Reason = "offline" };
                return null;
            }
            _lease = checked(++_nextGeneration);
            _canPublish = true;
            _value = _value with { Phase = Phase.Connecting, WorkerActive = true, Confirmed = 0, Reason = null };
            return _lease;
        }
    }

    public bool Connected(long generation)
    {
        lock (_gate)
        {
            if (_lease != generation || !_canPublish || _value.Phase != Phase.Connecting)
                return false;
            _value = _value with { Phase = Phase.Syncing };
            return true;
        }
    }

    public bool Cancel(long generation, bool offline = false)
    {
        lock (_gate)
        {
            if (_lease != generation || !_canPublish) return false;
            _canPublish = false;
            _value = _value with { Phase = offline ? Phase.Degraded : Phase.Queued, Reason = offline ? "offline" : "cancelled" };
            // WorkerActive stays true until the underlying request drains.
            return true;
        }
    }

    // Only the durable apply adapter may supply receipt and cursor evidence.
    public bool Finish(long generation, Outcome outcome, int confirmed = 0,
        long? appliedCursor = null, bool reconciled = false, string? detail = null)
    {
        if (confirmed < 0 || !Enum.IsDefined(outcome)) throw new ArgumentOutOfRangeException();
        lock (_gate)
        {
            if (_lease != generation) return false;
            _lease = null;
            _value = _value with { WorkerActive = false };
            if (!_canPublish) return false;
            _canPublish = false;
            if (outcome is Outcome.Accepted or Outcome.Partial)
            {
                if (_value.Phase != Phase.Syncing || !reconciled || appliedCursor is null
                    || appliedCursor < _value.AppliedCursor || confirmed > _value.Pending)
                {
                    _barrier = true;
                    _value = _value with { Phase = Phase.Blocked, Reason = "missing_commit_evidence" };
                    return false;
                }
                int remaining = _value.Pending - confirmed;
                if (outcome == Outcome.Partial)
                {
                    _value = new(Phase.Queued, remaining, confirmed, appliedCursor.Value, false, detail, _value.LastSuccess);
                    return true;
                }
                _value = new(remaining == 0 ? Phase.Completed : Phase.Queued,
                    remaining, confirmed, appliedCursor.Value, false, null, _clock.GetUtcNow());
                return true;
            }
            var transition = outcome switch
            {
                Outcome.Conflict => (Phase.Conflict, "conflict"),
                Outcome.Offline => (Phase.Degraded, "offline"),
                Outcome.TimedOut => (Phase.Degraded, "timeout"),
                Outcome.TlsFailure => (Phase.Blocked, "tls"),
                Outcome.ServerFailure => (Phase.Degraded, "server"),
                Outcome.Unauthorized => (Phase.Unauthorized, "authorization_required"),
                Outcome.Blocked => (Phase.Blocked, "policy_blocked"),
                Outcome.Cancelled => (Phase.Queued, "cancelled"),
                _ => throw new InvalidOperationException()
            };
            _barrier = transition.Item1 is Phase.Conflict or Phase.Unauthorized or Phase.Blocked;
            _value = _value with { Phase = transition.Item1, Reason = detail ?? transition.Item2 };
            return true;
        }
    }

    public bool ClearBarrier(Phase resolved)
    {
        lock (_gate)
        {
            if (!_barrier || _value.Phase != resolved || _lease.HasValue) return false;
            _barrier = false;
            _value = _value with { Phase = _value.Pending > 0 ? Phase.Queued : Phase.Idle, Reason = null };
            return true;
        }
    }
}
