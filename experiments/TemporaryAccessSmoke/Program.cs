using SecurePassword.Security;
var clock = new TestClock();
var policy = new TemporaryAccessClock(clock);
var server = new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
var start = policy.BeginRead();
Check(policy.Evaluate(start,server,server.AddDays(2))==AccessDisplay.Valid,"long allowance");
clock.Now = server.AddYears(-10);
clock.Elapsed = TimeSpan.FromDays(1).Ticks;
Check(policy.Evaluate(start,server,server.AddDays(2))==AccessDisplay.ExpiresSoon,"uses monotonic elapsed and ignores wall clock");
clock.Elapsed = TimeSpan.FromDays(2).Ticks;
Check(policy.Evaluate(start,server,server.AddDays(2))==AccessDisplay.Expired,"exact expiry incl. elapsed request");
clock.Elapsed = -1;
Check(policy.Evaluate(start,server,server.AddDays(2))==AccessDisplay.Recheck,"invalid monotonic timestamp fails closed");
static void Check(bool ok,string label) { if(!ok) throw new Exception(label);Console.WriteLine("PASS "+label); }
sealed class TestClock : TimeProvider
{
    internal long Elapsed;
    internal DateTimeOffset Now {get;set;}=DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow()=>Now;
    public override long TimestampFrequency=>TimeSpan.TicksPerSecond;
    public override long GetTimestamp()=>Elapsed;
}
