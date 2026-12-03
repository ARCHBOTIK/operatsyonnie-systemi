using System.Globalization;

namespace SecurePassword.Security;

internal enum DueState { NoDate, Future, Soon, Today, Expired }
internal readonly record struct SecretDue(DateOnly? Date,int? LeadDays)
{
    internal static bool TryParse(string? date,string? lead,out SecretDue due)
    {
        due=default;
        if(string.IsNullOrWhiteSpace(date)) return string.IsNullOrWhiteSpace(lead);
        if(!DateOnly.TryParseExact(date.Trim(),"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out var day))
            return false;
        int? maxLead=null;
        if(!string.IsNullOrWhiteSpace(lead))
        {
            if(!int.TryParse(lead.Trim(),NumberStyles.None,CultureInfo.InvariantCulture,out int days)||days is <0 or >365)
                return false;
            maxLead=days;
        }
        due=new(day,maxLead);
        return true;
    }

    internal DueState State(DateOnly today)
    {
        if(Date is not DateOnly date) return DueState.NoDate;
        int left=date.DayNumber-today.DayNumber;
        return left switch
        {
            <0=>DueState.Expired,
            0=>DueState.Today,
            _ when LeadDays is >=0 and <=365 && left<=LeadDays=>DueState.Soon,
            _=>DueState.Future
        };
    }

    internal string DateText => Date?.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)??string.Empty;
    internal string LeadText => LeadDays?.ToString(CultureInfo.InvariantCulture)??string.Empty;
}

internal readonly record struct SecretDueSummary(int Expired,int Today,int Soon)
{
    internal static SecretDueSummary From(IEnumerable<SecretDue> schedules,DateOnly today,CancellationToken cancel)
    {
        int expired=0,due=0,soon=0;
        foreach(var schedule in schedules)
        {
            cancel.ThrowIfCancellationRequested();
            switch(schedule.State(today))
            {
                case DueState.Expired: expired++; break;
                case DueState.Today: due++; break;
                case DueState.Soon: soon++; break;
            }
        }
        return new(expired,due,soon);
    }

    internal string PrivateNotice => Expired+Today+Soon>0
        ? "У некоторых записей подходит или истёк срок. Откройте хранилище, чтобы проверить."
        : "Нет записей с истёкшим или приближающимся сроком.";
}
