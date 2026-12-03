using SecurePassword.Security;
var clock=new Clock();
var audit=new LocalSecurityAudit(clock);
Parallel.For(0,300,_=>audit.Record(AuditAction.Login,AuditResult.Denied));
var rows=audit.ReadSnapshot();
Check(rows.Length==256 && rows.All(x=>x.Action==AuditAction.Login&&x.Result==AuditResult.Denied),"bounded concurrent records");
audit.Record((AuditAction)123,AuditResult.Accepted);
Check(audit.ReadSnapshot().All(x=>x.Result==AuditResult.Denied),"unknown actions discarded");
clock.Now=clock.Now.AddHours(24);
Check(audit.ReadSnapshot().Length==0,"entries expire at 24 hours");
audit.Record(AuditAction.Login,AuditResult.Accepted);
clock.Now=clock.Now.AddMinutes(-1);
Check(audit.ReadSnapshot().Length==0,"backward clock does not extend retention");
static void Check(bool ok,string label) {if(!ok) throw new Exception(label);Console.WriteLine("PASS "+label);}
sealed class Clock : TimeProvider
{
    internal DateTimeOffset Now {get;set;}=new(2026,1,1,0,0,0,TimeSpan.Zero);
    public override DateTimeOffset GetUtcNow()=>Now;
}
