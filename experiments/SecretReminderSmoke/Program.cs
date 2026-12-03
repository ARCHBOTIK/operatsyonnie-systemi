using SecurePassword;
using SecurePassword.Security;
using System.Text.Json;
var today=new DateOnly(2026,1,1);
Check(SecretDue.TryParse("","",out var blank)&&blank.State(today)==DueState.NoDate,"no implicit reminder");
Check(!SecretDue.TryParse(null,"7",out _),"lead requires a date");
Check(!SecretDue.TryParse("2026-02-29","7",out _) && SecretDue.TryParse("2028-02-29","0",out _),"valid calendar date");
Check(!SecretDue.TryParse("2026-01-05","366",out _) && !SecretDue.TryParse("2026-01-05","-1",out _),"lead range bound");
Check(SecretDue.TryParse("2026-01-05","4",out var soon)&&soon.State(today)==DueState.Soon,"exact reminder threshold");
Check(SecretDue.TryParse("2026-01-05","",out var future)&&future.State(today)==DueState.Future,"blank lead is opt-out");
Check(new SecretDue(today,0).State(today)==DueState.Today && new SecretDue(today.AddDays(-1),null).State(today)==DueState.Expired,
    "civil-date boundary, even without optional early warning");
var p=JsonSerializer.Deserialize<PasswordEntry>("""{"Id":1}""")!;
Check(p.SecretDueDate is null && p.SecretReminderDays is null
    && !JsonSerializer.Serialize(p).Contains("SecretDueDate"),"legacy record reads unchanged, optional fields omitted");
var card=RoundTrip(new CardEntry{SecretDueDate=soon.Date,SecretReminderDays=soon.LeadDays});
var note=RoundTrip(new NoteEntry{SecretDueDate=today});
p.SecretDueDate=today.AddDays(-1);
p=RoundTrip(p);
var items=new List<SecretDue>{new(p.SecretDueDate,p.SecretReminderDays),new(card.SecretDueDate,card.SecretReminderDays),new(note.SecretDueDate,note.SecretReminderDays)};
Check(SecretDueSummary.From(items,today,default)==new SecretDueSummary(1,1,1),"metadata round-trips for three record types");
items.RemoveAt(0);
Check(SecretDueSummary.From(items,today,default)==new SecretDueSummary(0,1,1),"deleted source record leaves no reminder");
Check(!typeof(SecretDueSummary).GetProperties().Any(x=>x.Name is "Name" or "Value" or "Id"),"notifications have no record data");
static T RoundTrip<T>(T row)=>JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(row))!;
static void Check(bool ok,string label) {if(!ok)throw new Exception(label);Console.WriteLine("PASS "+label);}
