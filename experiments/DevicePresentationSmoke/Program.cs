using SecurePassword.Views.Devices;
var a = new DeviceRow("opaque-a","\u202eТелефон\n", DevicePlatform.Android,null,DeviceState.Active);
var b = new DeviceRow("opaque-b","Windows", DevicePlatform.Windows,DateTimeOffset.UtcNow,DeviceState.Active);
var both = new DeviceSnapshot(1,new[]{a,b});
var plan = DeviceAccess.Plan(both,a.Handle) ?? throw new Exception("plan");
Check(plan.DisplayName == "Телефон","display excludes formatting controls and machine identifier");
Check(DeviceAccess.Plan(both,"absent") is null,"unknown device cannot be revoked");
Check(!DeviceAccess.MaySubmit(plan,both,false),"requires confirmation");
Check(DeviceAccess.MaySubmit(plan,both,true),"explicit confirmation with current two-device state");
Check(!DeviceAccess.MaySubmit(plan,both with { Generation = 2 },true),"stale reviewed list rejected");
var last = new DeviceSnapshot(2,new[]{a,b with { State=DeviceState.Revoked }});
var lastPlan = DeviceAccess.Plan(last,a.Handle)!;
Check(lastPlan.RequiresRecovery && !DeviceAccess.MaySubmit(lastPlan,last,true),"last active device requires recovery first");
Check(DeviceAccess.Plan(last,b.Handle) is null,"revoked device cannot be revoked again");
Check(DeviceAccess.Plan(both with { Devices=new[]{a,a} },a.Handle) is null,"invalid duplicate IDs do not authorize actions");
static void Check(bool ok,string label) { if (!ok) throw new Exception(label); Console.WriteLine("PASS "+label); }
