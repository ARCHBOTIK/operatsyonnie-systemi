using SecurePassword.Views.Setup;
using System.Xml.Linq;

var all = StorageSetup.Options;
Check(all.Count == 5 && all.Select(row => row.Choice).Distinct().Count() == 5, "all five options are distinct");
Check(all.Count(row => row.CanCreateHere) == 1 && all.Single(row => row.CanCreateHere).Choice == StorageChoice.Local,
    "only local mode can create a vault on this screen");
Check(all.All(row => row.Description.Length > 30), "all options explain requirements");
Check(all.Single(row => row.Choice == StorageChoice.DirectLan).Description.Contains("Интернет не нужен"),
    "LAN restrictions are visible");
var xml = XDocument.Load(args.Single());
string? Name(XElement e) => (string?)e.Attribute(XName.Get("Name","http://schemas.microsoft.com/winfx/2009/xaml"));
var elements = xml.Descendants().ToList();
var picker = elements.Single(e => Name(e)=="StorageModePicker");
Check((string?)picker.Attribute("SemanticProperties.Description") == "Способ хранения", "picker has accessible label");
Check(elements.Single(e => Name(e)=="CancelStorageChoice").Attribute("Clicked")?.Value=="OnCancelStorageChoice",
    "clear action is explicitly wired");
Check(!elements.Single(e=>Name(e)=="ImportPanel").Ancestors().Any(e=>Name(e)=="CreateBlock"),
    "legacy import stays a separate action");
static void Check(bool ok,string what) { if (!ok) throw new Exception(what); Console.WriteLine("PASS "+what); }
