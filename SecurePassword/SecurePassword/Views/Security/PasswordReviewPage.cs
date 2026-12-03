using System.Security.Cryptography;
using SecurePassword.Security;

namespace SecurePassword.Views.Security;

internal sealed class PasswordReviewPage : ContentPage
{
    private readonly SecureRepository<PasswordEntry> repository;
    private readonly VaultSessionService session;
    private readonly keyManager keys;
    private readonly VerticalStackLayout rows=new(){Spacing=10};
    private readonly Label info=new(){Text="Проверка выполняется только на этом устройстве. Пароли не показываются и никуда не отправляются."};
    private readonly Button scan=new(){Text="Проверить пароли"};
    private CancellationTokenSource? active;
    private bool visible;

    internal PasswordReviewPage(SecureRepository<PasswordEntry> repository,VaultSessionService session,keyManager keys)
    {
        (this.repository,this.session,this.keys)=(repository,session,keys);
        Title="Проверка паролей";
        var heading=new Label{Text=Title,FontSize=22};
        SemanticProperties.SetHeadingLevel(heading,SemanticHeadingLevel.Level1);
        var close=new Button{Text="Закрыть"};
        close.Clicked+=async (_,_)=>{if(Navigation.ModalStack.LastOrDefault()==this) await Navigation.PopModalAsync();};
        scan.Clicked+=async (_,_)=>await ScanAsync();
        Content=new ScrollView{Content=new VerticalStackLayout
        {
            Padding=20,Spacing=12,Children={heading,info,scan,rows,close}
        }};
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        visible=true;
        session.StateChanged+=OnSessionChanged;
        scan.IsEnabled=session.IsAuthenticated;
    }

    protected override void OnDisappearing()
    {
        visible=false;
        session.StateChanged-=OnSessionChanged;
        active?.Cancel();
        rows.Clear();
        info.Text="Проверка выполняется только на этом устройстве.";
        base.OnDisappearing();
    }

    private void OnSessionChanged()
    {
        if(session.IsAuthenticated) return;
        Dispatcher.Dispatch(()=>{
            active?.Cancel();
            rows.Clear();
            scan.IsEnabled=false;
            info.Text="Разблокируйте хранилище для проверки.";
        });
    }

    private async Task ScanAsync()
    {
        if(!visible||!session.IsAuthenticated||active is not null) return;
        using var request=new CancellationTokenSource();
        active=request;
        var keyVersion=keys.KeyVersion;
        scan.IsEnabled=false;
        rows.Clear();
        info.Text="Проверяем записи…";
        try
        {
            // Access the existing in-process repository on demand. Only the ephemeral copies
            // below are wiped; never overwrite the live repository's memory.
            var result=await Task.Run(()=>{
                var input=new List<PasswordAuditInput>();
                try
                {
                    request.Token.ThrowIfCancellationRequested();
                    if(keys.KeyVersion!=keyVersion||!keys.IsDekLoaded()) throw new OperationCanceledException();
                    foreach(var entry in repository.getAll())
                    {
                        request.Token.ThrowIfCancellationRequested();
                        input.Add(new(entry.Id,entry.Title,entry.PasswordBytes?.ToArray()??[],entry.UpdatedAt));
                    }
                    return PasswordReview.Analyze(input,DateTime.UtcNow,request.Token);
                }
                finally{foreach(var entry in input) CryptographicOperations.ZeroMemory(entry.Bytes);}
            },request.Token);
            if(!visible||request.IsCancellationRequested||!session.IsAuthenticated||keys.KeyVersion!=keyVersion) return;
            info.Text=result.Count==0?"По этим правилам замечаний нет. Это не гарантия стойкости."
                : $"Записей с рекомендациями: {result.Count}. Давность показывает последнее изменение записи, а не пароля."
                  +(result.Count>100?" Показаны первые 100.":"");
            Render(result.Take(100));
        }
        catch(OperationCanceledException){}
        catch(Exception){if(visible&&session.IsAuthenticated) info.Text="Не удалось проверить записи. Повторите попытку.";}
        finally
        {
            active=null;
            if(visible) scan.IsEnabled=session.IsAuthenticated;
        }
    }

    private void Render(IEnumerable<PasswordAuditFinding> findings)
    {
        foreach(var result in findings)
        {
            var row=new VerticalStackLayout{Spacing=4};
            var label=new Label{Text=string.IsNullOrWhiteSpace(result.Name)?"Запись без названия":result.Name,FontAttributes=FontAttributes.Bold};
            SemanticProperties.SetHeadingLevel(label,SemanticHeadingLevel.Level2);
            row.Add(label);
            var hints=new List<string>();
            if(result.Flags.HasFlag(PasswordFinding.Short)) hints.Add("Меньше 12 символов.");
            if(result.Flags.HasFlag(PasswordFinding.Predictable)) hints.Add("Слишком простая или распространённая комбинация.");
            if(result.Flags.HasFlag(PasswordFinding.Reused)) hints.Add("Тот же пароль используется в нескольких записях.");
            if(result.Flags.HasFlag(PasswordFinding.Old)) hints.Add("Запись не менялась больше года; менять пароль только из-за возраста не нужно.");
            row.Add(new Label{Text=string.Join(" ",hints)});
            var hide=new Button{Text="Скрыть рекомендацию до следующей проверки"};
            hide.Clicked+=(_,_)=>rows.Remove(row);
            row.Add(hide);
            rows.Add(row);
        }
    }
}
