using System.Collections.Concurrent;
using SecurePassword.Views.Sync;
var clock = new Clock();
var gate = new SyncWakeGate(clock);
var ctx = new WakeContext(true,7,false,false,true,true,false,false,false,false,LinkStatus.Internet,2,false);
foreach (var (bad,label) in new (WakeContext,string)[]
{
    (ctx with {Configured=false},"disabled"), (ctx with {UnlockedGeneration=null},"locked"),
    (ctx with {Paused=true},"paused"), (ctx with {Barrier=true},"auth or TLS barrier"),
    (ctx with {Foreground=false},"OS stopped/suspended"),
    (ctx with {StrictLan=true},"strict LAN never falls back to internet"),
    (ctx with {Metered=true},"metered without consent"),
    (ctx with {Link=LinkStatus.Offline},"offline"), (ctx with {Link=(LinkStatus)99},"unknown link denies network")
})
    Check(gate.TryStart(WakeOrigin.Manual,bad) is null && gate.TryStart(WakeOrigin.WindowResume,bad) is null,label);
var saving = ctx with {EnergySaver=true};
Check(gate.TryStart(WakeOrigin.NetworkChanged,saving) is null,"energy saver rejects automatic wake");
var manual = gate.TryStart(WakeOrigin.Manual,saving)!.Value;
Check(gate.Finish(manual),"explicit manual sync works when only energy saver suppresses automatic mode");
var empty = ctx with { Pending=0 };
Check(gate.TryStart(WakeOrigin.WindowResume,empty) is null,"no automatic network work for empty idle queue");
var arrivals = new ConcurrentBag<WakeLease>();
Parallel.For(0,32,i =>
{
    if(gate.TryStart(i%2==0?WakeOrigin.WindowResume:WakeOrigin.NetworkChanged,ctx) is WakeLease candidate) arrivals.Add(candidate);
});
Check(arrivals.Count==1,"32 concurrent lifecycle/network signals produce only one worker");
var lease = arrivals.Single();
Check(gate.IsCurrent(lease,7) && !gate.IsCurrent(lease,8),"session fence");
gate.Invalidate();
Check(!gate.IsCurrent(lease,7) && gate.TryStart(WakeOrigin.Manual,ctx) is null,"invalidation blocks apply until old worker drains");
Check(!gate.Finish(lease) && gate.TryStart(WakeOrigin.WindowResume,ctx) is null,"draining cancelled work cannot publish completion");
Check(gate.TryStart(WakeOrigin.NetworkChanged,ctx) is null,"burst after wake is throttled");
clock.Advance(TimeSpan.FromMinutes(2));
var newLease = gate.TryStart(WakeOrigin.NetworkChanged,ctx with {StrictLan=true,Link=LinkStatus.VerifiedLan})!.Value;
Check(!gate.Finish(lease) && gate.IsCurrent(newLease,7) && gate.Finish(newLease),"late completion cannot remove new worker");
static void Check(bool ok,string label) { if (!ok) throw new Exception(label); Console.WriteLine("PASS "+label); }
sealed class Clock : TimeProvider
{
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    private long now;
    public void Advance(TimeSpan span) => now += span.Ticks;
    public override long GetTimestamp() => now;
}
