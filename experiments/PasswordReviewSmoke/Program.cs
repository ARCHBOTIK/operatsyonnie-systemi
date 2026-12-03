using System.Text;
using SecurePassword.Security;
var now=new DateTime(2026,1,1,0,0,0,DateTimeKind.Utc);
PasswordAuditInput Item(int id,string secret,DateTime? updated=null)=>new(id,$"Record {id}",Encoding.UTF8.GetBytes(secret),updated??now);
var sample=new[]{
    Item(1,"Password123"),Item(2,"Password123"),Item(3,"password123"),
    Item(4,"long—passphrase☆45"), Item(5,"кот+кот+кот12"), Item(6,"0123456789"),
    Item(7,"not-a-default!42",now.AddYears(-2)),Item(8,""),Item(9,"")
};
var found=PasswordReview.Analyze(sample,now,default).ToDictionary(x=>x.Id);
Check(found[1].Flags.HasFlag(PasswordFinding.Reused)&&found[2].Flags.HasFlag(PasswordFinding.Reused),"marks both repeated values");
Check(found[1].Flags.HasFlag(PasswordFinding.Predictable)&&found[3].Flags.HasFlag(PasswordFinding.Predictable)
    && !found[3].Flags.HasFlag(PasswordFinding.Reused),"predictability case-independent, reuse exact");
Check(!found.ContainsKey(4)&&!found.ContainsKey(5),"length counts Unicode scalars, not bytes");
Check(found[6].Flags.HasFlag(PasswordFinding.Predictable),"digit run detected");
Check(found[7].Flags==PasswordFinding.Old,"age is an independent heuristic");
Check(found[8].Flags.HasFlag(PasswordFinding.Short)&&!found[9].Flags.HasFlag(PasswordFinding.Reused),"missing values not duplicate");
Check(!System.Text.Json.JsonSerializer.Serialize(found).Contains("Password123"),"result contains no password bytes or text");
using var cancel=new CancellationTokenSource();cancel.Cancel();
try{PasswordReview.Analyze(sample,now,cancel.Token);throw new Exception("missing cancellation");}
catch(OperationCanceledException){Console.WriteLine("PASS cancels without result");}
static void Check(bool ok,string label){if(!ok) throw new Exception(label);Console.WriteLine("PASS "+label);}
