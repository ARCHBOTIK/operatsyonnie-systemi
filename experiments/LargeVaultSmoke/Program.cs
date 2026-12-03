using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Globalization;
using System.Xml.Linq;
using SecurePassword;
using SecurePassword.ViewModels.Vault;
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;

var root = args.Single();
foreach (var (file,name) in new[] {
    ("Views/Vault/VaultPage.xaml","Очистить поиск"), ("Views/Vault/VaultPage.xaml","Закрыть экран"),
    ("Views/Sync/SyncPage.xaml","Закрыть экран передачи")
})
{
    var button = XDocument.Load(Path.Combine(root,file)).Descendants()
        .Single(x=>x.Name.LocalName=="Button" && (string?)x.Attribute("AutomationProperties.Name")==name);
    Check((int?)button.Attribute("MinimumHeightRequest")>=48 && (int?)button.Attribute("MinimumWidthRequest")>=48,
        "48dp and accessible name: "+name);
}

var palette = XDocument.Load(Path.Combine(root,"Resources/Styles/Colors.xaml"));
string Color(string name) => palette.Descendants().Single(
    x => (string?)x.Attribute(XName.Get("Key","http://schemas.microsoft.com/winfx/2009/xaml"))==name).Value;
var searchEntry = XDocument.Load(Path.Combine(root,"Views/Vault/VaultPage.xaml")).Descendants().Single(
    x => (string?)x.Attribute("AutomationProperties.Name")=="Строка поиска по хранилищу");
Check((string?)searchEntry.Attribute("PlaceholderColor")=="{StaticResource TextSecondary}","placeholder uses accessible text color");
double[] Components(string color) => Enumerable.Range(0,color.Length/2).Select(i=>Convert.ToInt32(color.Substring(2*i,2),16)/255d).ToArray();
double Luminance(IEnumerable<double> components) => components.Select(x=>x<=0.04045?x/12.92:Math.Pow((x+0.055)/1.055,2.4))
    .Zip(new[]{0.2126,0.7152,0.0722},(x,w)=>x*w).Sum();
var overlay=Components(Color("CardBackgroundSolid").TrimStart('#'));
var textLum=Luminance(Components(Color("TextSecondary").TrimStart('#')));
double minContrast = new[]{"PageBackground1","PageBackground2","PageBackground3"}.Min(name => {
    var page=Components(Color(name).TrimStart('#'));
    return (Luminance(page.Select((x,i)=>overlay[0]*overlay[i+1]+(1-overlay[0])*x))+0.05)/(textLum+0.05);
});
Check(minContrast>=4.5,$"placeholder contrast on current field palette: {minContrast:F2}:1");

var fixture = new PasswordEntry {Id=1,Title="Searchable login",Login="fixture login",Password="private-value-fixture"};
var projected = VaultListItemViewModel.FromPassword(fixture);
Check(projected.IconSource=="icon_login.svg" && !projected.SearchText.Contains(fixture.Password),"password icon is static; password is not searchable");
var card = new CardEntry { Title="Card",CardNumber="9876543212349876",Cvv="777" };
var projectedCard = VaultListItemViewModel.FromCard(card);
Check(!projectedCard.SearchText.Contains(card.CardNumber) && !projectedCard.SearchText.Contains(card.Cvv)
    && projectedCard.Subtitle.EndsWith("9876"),"card model preserves masking");
_ = ServiceImageGenerator.GetServiceIconSource("Warmup","Warmup");
foreach(int n in new[]{1,1000,5000,10000})
{
    var data=Enumerable.Range(0,n).Select(i => (i%3) switch
    {
        0 => (object)new PasswordEntry { Id=i,Title=$"Login {i:D5}",Login=$"person{i}",ServiceName=$"site{i}" },
        1 => new CardEntry {Id=i,Title=$"Card {i:D5}",CardNumber="1234567890123456"},
        _ => new NoteEntry {Id=i,Title=$"Note {i:D5}",Content="synthetic text"}
    }).ToArray();
    var before = new ObservableCollection<VaultListItemViewModel>();
    int beforeEvents=0;
    before.CollectionChanged+=(_,_)=>beforeEvents++;
    var watch = Stopwatch.StartNew();
    var legacyIcons = new List<string>();
    foreach (var vm in Project(data,legacyIcons))
        before.Add(vm);
    var baseline=watch.Elapsed.TotalMilliseconds;
    GC.KeepAlive(legacyIcons);

    var after = new ProjectionCollection<VaultListItemViewModel>();
    int afterEvents=0;
    after.CollectionChanged+=(_,e)=>{ if(e.Action!=NotifyCollectionChangedAction.Reset) throw new Exception("unexpected per-item event"); afterEvents++; };
    watch.Restart();
    var result=Project(data,null);
    after.ReplaceSnapshot(result);
    var revised=watch.Elapsed.TotalMilliseconds;
    Check(before.Select(x=>x.Id).SequenceEqual(after.Select(x=>x.Id)) && after.Count==n,$"{n}: preserves order and size");
    Check(beforeEvents==n && afterEvents==1,$"{n}: exactly one reset");
    after.ReplaceSnapshot(result);
    Check(afterEvents==1,$"{n}: unchanged projection emits nothing");
    watch.Restart();
    var search = result.Where(x=>x.SearchText.Contains("login",StringComparison.OrdinalIgnoreCase)).ToArray();
    after.ReplaceSnapshot(search);
    var searchMs=watch.Elapsed.TotalMilliseconds;
    Check(after.SequenceEqual(search) && afterEvents<=2,$"{n}: filtered result matches and adds at most one reset");
    Console.WriteLine($"BENCH rows={n} projected_legacy={baseline:F2}ms projected_new={revised:F2}ms search_model={searchMs:F2}ms");
}

static VaultListItemViewModel[] Project(object[] data,List<string>? legacyIcons) => data.Select(item =>
{
    if(item is PasswordEntry p)
    {
        if (legacyIcons is not null) legacyIcons.Add(ServiceImageGenerator.GetServiceIconSource(p.ServiceName,p.Title));
        return VaultListItemViewModel.FromPassword(p);
    }
    return item is CardEntry c ? VaultListItemViewModel.FromCard(c) : VaultListItemViewModel.FromNote((NoteEntry)item);
}).OrderBy(x=>x.Title).ToArray();

static void Check(bool ok,string label) { if (!ok) throw new Exception(label); Console.WriteLine("PASS "+label); }
