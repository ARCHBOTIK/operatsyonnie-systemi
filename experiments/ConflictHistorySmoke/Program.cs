using SecurePassword.Views.History;
foreach (var kind in Enum.GetValues<RecordKind>())
{
    var a = new RedactedVersion(Guid.NewGuid(),VersionSource.ThisDevice,null,false,ConflictReview.Fields(kind));
    var b = a with { Revision=Guid.NewGuid(),Source=VersionSource.Android };
    var previous = b with { Revision=Guid.NewGuid() };
    var s = new ReviewSnapshot(Guid.NewGuid(),kind,new[]{a.Revision,b.Revision},new[]{a,b,previous});
    var initial = s.Heads.ToArray();
    var keep = ConflictReview.Make(s,ReviewAction.KeepVersion,b.Revision);
    Check(keep.Version==b.Revision && keep.ReviewedHeads.Count==2,$"{kind}: select one of two heads");
    var choices = ConflictReview.Fields(kind).Select((field,i)=>(field,id:i%2==0?a.Revision:b.Revision))
        .ToDictionary(x=>x.field,x=>x.id);
    var merge = ConflictReview.Make(s,ReviewAction.MergeFields,selected:choices);
    Check(merge.FieldOrigins.Count==choices.Count && merge.FieldOrigins.Values.Distinct().Count()==2,$"{kind}: explicitly merge fields");
    choices.Clear();
    Check(merge.FieldOrigins.Count>0 && s.Heads.SequenceEqual(initial),$"{kind}: planning and cancellation leave heads unchanged");
    Reject(()=>ConflictReview.Make(s,ReviewAction.MergeFields,selected:choices),$"{kind}: no silent merge with missing selections");
    var changed = s with { Heads = new[]{a.Revision,b.Revision,previous.Revision} };
    Check(!ConflictReview.StillCurrent(keep,changed),$"{kind}: third head forces a fresh review");
    Reject(()=>ConflictReview.Make(s,ReviewAction.RestoreVersion,previous.Revision),$"{kind}: cannot restore over unresolved conflict");
    var single = s with { Heads = new[]{a.Revision} };
    Check(ConflictReview.Make(single,ReviewAction.RestoreVersion,previous.Revision).ReviewedHeads.Single()==a.Revision,
        $"{kind}: restore proposes append against current head");
    var deleted = s with { Heads = new[]{a.Revision}, Versions = new[]{a with {Deleted=true},b,previous} };
    Reject(()=>ConflictReview.Make(deleted,ReviewAction.RestoreVersion,previous.Revision),$"{kind}: no implicit resurrection");
    var deleteConflict = deleted with { Heads = new[]{a.Revision,b.Revision} };
    Reject(()=>ConflictReview.Make(deleteConflict,ReviewAction.MergeFields,selected:merge.FieldOrigins),
        $"{kind}: delete conflicts require explicit whole-version choice");
}
static void Check(bool ok,string label) { if (!ok) throw new Exception(label); Console.WriteLine("PASS "+label); }
static void Reject(Func<ReviewPlan> action,string label)
{
    try { action(); } catch(InvalidOperationException) { Console.WriteLine("PASS "+label); return; }
    throw new Exception(label);
}
