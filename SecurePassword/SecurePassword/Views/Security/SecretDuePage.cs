using SecurePassword.Security;

namespace SecurePassword.Views.Security;

internal sealed class SecretDuePage : ContentPage
{
    private readonly VaultSessionService session;
    private readonly keyManager keys;
    private readonly Func<IEnumerable<SecretDue>> schedules;
    private readonly Label summary=new();
    private readonly Button read=new(){Text="Проверить сроки"};
    private CancellationTokenSource? active;
    private bool visible;

    internal SecretDuePage(VaultSessionService session,keyManager keys,Func<IEnumerable<SecretDue>> schedules)
    {
        (this.session,this.keys,this.schedules)=(session,keys,schedules);
        Title="Сроки записей";
        var title=new Label{Text=Title,FontSize=22};
        SemanticProperties.SetHeadingLevel(title,SemanticHeadingLevel.Level1);
        var close=new Button{Text="Закрыть"};
        close.Clicked+=async (_,_)=>{if(Navigation.ModalStack.LastOrDefault()==this) await Navigation.PopModalAsync();};
        read.Clicked+=async (_,_)=>await RefreshAsync();
        Content=new ScrollView{Content=new VerticalStackLayout
        {
            Padding=20,Spacing=12,Children={title,new Label{Text="Подсчёт на устройстве. Имена и значения записей скрыты. Системные уведомления не включены."},summary,read,close}
        }};
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        visible=true;
        session.StateChanged+=OnSessionChanged;
        await RefreshAsync();
    }

    protected override void OnDisappearing()
    {
        session.StateChanged-=OnSessionChanged;
        visible=false;
        active?.Cancel();
        summary.Text="";
        base.OnDisappearing();
    }

    private void OnSessionChanged()
    {
        if(session.IsAuthenticated) return;
        Dispatcher.Dispatch(()=>{active?.Cancel();summary.Text="Разблокируйте хранилище.";});
    }

    private async Task RefreshAsync()
    {
        if(!visible||active is not null||!session.IsAuthenticated) return;
        using var request=new CancellationTokenSource();
        active=request;
        var version=keys.KeyVersion;
        read.IsEnabled=false;
        summary.Text="Проверяем сроки…";
        try
        {
            var today=DateOnly.FromDateTime(DateTime.Today);
            var due=await Task.Run(()=>{
                request.Token.ThrowIfCancellationRequested();
                if(keys.KeyVersion!=version||!keys.IsDekLoaded()) throw new OperationCanceledException();
                return SecretDueSummary.From(schedules(),today,request.Token);
            },request.Token);
            if(visible&&!request.IsCancellationRequested&&session.IsAuthenticated&&version==keys.KeyVersion)
                summary.Text=due.PrivateNotice+$"\nИстекли: {due.Expired}. Сегодня: {due.Today}. Скоро: {due.Soon}.";
        }
        catch(OperationCanceledException){}
        catch(Exception){if(visible&&session.IsAuthenticated) summary.Text="Не удалось проверить сроки. Попробуйте ещё раз.";}
        finally{active=null;if(visible) read.IsEnabled=session.IsAuthenticated;}
    }
}
