using System.Net;
using SecurePassword.SyncStorage;
using System.Security.Cryptography;
using System.Text.Json;

namespace SecurePassword.Views.Sync;

internal sealed class DevicePairingPage : ContentPage
{
    private const string StorageKey = "securepassword.pending-device-pairing";
    private const string ProfileKey = "securepassword.trusted-sync-bootstrap.v1";
    private const string WriterKey = "securepassword.nonce-writer.v1";
    private static readonly PackagedHpkeProvider? Hpke = OpenHpke();
    private static readonly HttpClient EnrollmentHttp = SyncServerProbe.CreateClient();
    internal static HttpClient SharedHttp=>EnrollmentHttp;
    internal static IAuthenticatedHpke? SharedHpke=>Hpke;
    private static readonly DevicePairingWorkflow Workflow = new(DevicePairingClient.Default,
        SyncProtectedStorage.ReadIdentityAsync, value => SyncProtectedStorage.WriteAsync(StorageKey, value), Hpke);

    private static PackagedHpkeProvider? OpenHpke()
    {
        var directory = AppContext.BaseDirectory;
#if ANDROID
        directory = Android.App.Application.Context.ApplicationInfo?.NativeLibraryDir ?? string.Empty;
#endif
        return PackagedHpkeProvider.TryOpen(directory, out var provider) ? provider : null;
    }

    private readonly VaultSessionService session;
    private readonly Entry serverAddress = new() { Placeholder = "https://server.example", Keyboard = Keyboard.Url };
    private readonly Entry vaultId = new() { Placeholder = "Идентификатор хранилища", MaxLength = 36 };
    private readonly Button start = new() { Text = "Создать заявку" };
    private readonly Button check = new() { Text = "Проверить заявку" };
    private readonly Label info = new();
    private readonly Editor requestDetails = new() { IsReadOnly = true, HeightRequest = 152, IsVisible = false };
    private readonly Editor bootstrapData = new() { Placeholder = "Профиль от владельца, полученный доверенным способом", HeightRequest = 110 };
    private readonly Button importProfile = new() { Text = "Подтвердить профиль владельца" };
    private readonly Button createOwner = new() { Text = "Создать профиль первого владельца" };
    private readonly Button publicProfile = new() { Text = "Показать публичный профиль" };
    private readonly Button approveDevice = new() { Text = "Одобрить устройство" };
    private readonly Button recoverAuthority = new() { Text = "Восстановить доверие к nonce authority" };
    private SyncBootstrapProfile? profile;
    private DeviceEnrollmentWorkflow? enrollment;
    private NonceWriterSession? writer;
    private CancellationTokenSource? active;
    private bool visible;

    internal DevicePairingPage(VaultSessionService session)
    {
        this.session = session;
        Title = "Подключение устройства";
        var heading = new Label { Text = Title, FontSize = 22 };
        SemanticProperties.SetHeadingLevel(heading, SemanticHeadingLevel.Level1);
        SemanticProperties.SetDescription(serverAddress, "HTTPS-адрес сервера синхронизации");
        SemanticProperties.SetDescription(vaultId, "Идентификатор хранилища от владельца");
        SemanticProperties.SetDescription(requestDetails, "Сведения для проверки владельцем");
        var close = new Button { Text = "Закрыть" };
        close.Clicked += async (_, _) => { if (Navigation.ModalStack.LastOrDefault() == this) await Navigation.PopModalAsync(); };
        start.Clicked += async (_, _) => await UpdateAsync(true);
        check.Clicked += async (_, _) => await UpdateAsync(false);
        recoverAuthority.Clicked += async (_, _) => await RecoverAuthorityAsync();
        publicProfile.Clicked+=async(_,_)=>
        {
            if(!visible||!session.IsAuthenticated||active is not null||profile?.Role!="owner")return;
            var lease=session.Generation;
            try
            {
                var json=await SecureStorage.Default.GetAsync(SyncProtectedStorage.Owner)??throw new InvalidDataException();
                var bundle=JsonSerializer.Deserialize(json,BootstrapJson.Default.OwnerBootstrapBundle)??throw new InvalidDataException();
                var current=await SyncProtectedStorage.ReadProfileAsync()??throw new InvalidDataException();
                if(visible&&session.IsAuthenticated&&session.Generation==lease&&active is null&&bundle.PrimaryState&&current.OwnerDevice==bundle.Genesis.Device)
                    ShowPublicProfile(bundle.Genesis,current);
            }
            catch {if(visible&&session.IsAuthenticated)info.Text="Публичный профиль недоступен.";}
        };
        importProfile.Clicked += async (_, _) =>
        {
            if (!visible || !session.IsAuthenticated || active is not null) return;
            using var operation=new CancellationTokenSource();active=operation;SetControls();
            var generation = session.Generation;
            try
            {
                var candidate = JsonSerializer.Deserialize(bootstrapData.Text ?? string.Empty, EnrollmentJson.Default.SyncBootstrapProfile)
                    ?? throw new InvalidDataException();
                candidate.Validate();
                if(candidate.Role=="owner")throw new InvalidDataException("Owner requires local genesis.");
                if(await SecureStorage.Default.GetAsync(SyncProtectedStorage.Owner) is not null)throw new InvalidDataException("Existing owner trust root cannot be replaced.");
                var old = await SecureStorage.Default.GetAsync(ProfileKey);
                if (old is not null && JsonSerializer.Deserialize(old, EnrollmentJson.Default.SyncBootstrapProfile) != candidate)
                    throw new InvalidDataException("Existing trust profile requires explicit access migration.");
                var fingerprint = Convert.ToHexStringLower(SHA256.HashData(DeviceEnrollmentWorkflow.Decode(candidate.OwnerRecipientKey, 32)));
                var confirmed = await DisplayAlertAsync("Проверка владельца",
                    $"Сверьте сведения по независимому доверенному каналу:\n{candidate.Origin}\nХранилище {candidate.Vault:D}\nВладелец {candidate.OwnerDevice:D}\nОтпечаток ключа {fingerprint}\nNonce authority {candidate.NonceOrigin}\nTableId {candidate.AuthorityId}\nЛимит {candidate.KeyBudget}\nЭпоха {candidate.Epoch}, роль {candidate.Role}", "Подтверждаю", "Отмена");
                if (!confirmed || operation.IsCancellationRequested || !session.IsAuthenticated || session.Generation != generation) return;
                await SyncProtectedStorage.WriteAsync(ProfileKey, JsonSerializer.Serialize(candidate, EnrollmentJson.Default.SyncBootstrapProfile));
                candidate=await SyncProtectedStorage.ReadProfileAsync()??throw new InvalidDataException();
                if (operation.IsCancellationRequested || !session.IsAuthenticated || session.Generation != generation) return;
                profile = candidate; serverAddress.Text = candidate.Origin; vaultId.Text = candidate.Vault.ToString("D");
                bootstrapData.Text = string.Empty;
                info.Text = Hpke is null ? "Профиль сохранён. Подключение недоступно без проверенного HPKE provider." : "Доверенный профиль сохранён.";
                SetControls();
            }
            catch { if(!operation.IsCancellationRequested)info.Text = "Профиль не подтверждён. Проверьте формат и ранее выбранное хранилище."; }
            finally {active=null;SetControls();}
        };
        createOwner.Clicked+=async(_,_)=>
        {
            if(!visible||!session.IsAuthenticated||active is not null||Hpke is null)return;
            using var operation=new CancellationTokenSource();active=operation;SetControls();
            try
            {
                var input=JsonSerializer.Deserialize(bootstrapData.Text??string.Empty,BootstrapJson.Default.OwnerBootstrapRequest)??throw new InvalidDataException();
                var lease=session.Generation;
                if(!await DisplayAlertAsync("Первый владелец",$"Создать новую identity для {input.Origin}, хранилище {input.Vault:D}? Публичную genesis-конфигурацию нужно передать администратору доверенным способом.","Создать","Отмена"))return;
                if(!session.IsAuthenticated||session.Generation!=lease)return;
                var bundle=await OwnerBootstrap.CreateAsync(input,Hpke,async()=>await SyncProtectedStorage.ReadIdentityAsync() is not null||
                    await SyncProtectedStorage.ReadEnrollmentAsync() is not null||await SecureStorage.Default.GetAsync(ProfileKey) is not null,
                    value=>SyncProtectedStorage.WriteAsync(SyncProtectedStorage.Owner,value),()=>session.IsAuthenticated?session.Generation:null,operation.Token);
                if(operation.IsCancellationRequested||!session.IsAuthenticated||session.Generation!=lease)return;
                profile=bundle.Profile;serverAddress.Text=profile.Origin;vaultId.Text=profile.Vault.ToString("D");bootstrapData.Text=string.Empty;
                ShowPublicProfile(bundle.Genesis,bundle.Profile);
                requestDetails.IsVisible=true;info.Text="Identity сохранена защищённо. Подключение доступно после доверенного provisioning сервера и nonce authority.";SetControls();
            }
            catch {if(!operation.IsCancellationRequested)info.Text="Профиль владельца не создан. Проверьте конфигурацию и отсутствие существующей identity.";}
            finally {active=null;SetControls();}
        };
        approveDevice.Clicked+=async(_,_)=>
        {
            if(!visible||!session.IsAuthenticated||active is not null||Hpke is null||profile?.Role!="owner")return;
            using var operation=new CancellationTokenSource();active=operation;SetControls();
            try
            {
                var approval=JsonSerializer.Deserialize(bootstrapData.Text??string.Empty,OwnerOfferJson.Default.OwnerPairingApproval)??throw new InvalidDataException();
                if(await ReadJournalAsync() is not null)throw new InvalidDataException("Rotation pending.");
                var lease=session.Generation;
                if(!await DisplayAlertAsync("Проверка устройства",$"Сверьте отпечаток получателя по доверенному каналу:\n{approval.Fingerprint}\nЗаявка {approval.RequestId:D}\nРоль {approval.Role}, subject {approval.Subject:D}","Одобрить","Отмена"))return;
                if(!session.IsAuthenticated||session.Generation!=lease||operation.IsCancellationRequested)return;
                var engine=Enrollment();await engine.EnrollAsync(profile,operation.Token);
                var token=await engine.CredentialAsync(profile,operation.Token)??throw new InvalidDataException();
                var storage=$"securepassword.owner-offer.{profile.Vault:N}.{profile.Epoch}.{approval.RequestId:N}";
                var owner=new OwnerEnrollmentWorkflow(EnrollmentHttp,typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3),Hpke,
                    SyncProtectedStorage.ReadIdentityAsync,()=>SecureStorage.Default.GetAsync(storage),value=>SyncProtectedStorage.WriteAsync(storage,value),
                    ()=>session.IsAuthenticated?session.Generation:null);
                await owner.ApproveAsync(profile,approval,engine.Active??throw new InvalidDataException(),token,operation.Token);
                if(visible&&session.IsAuthenticated&&session.Generation==lease&&!operation.IsCancellationRequested)
                {bootstrapData.Text=string.Empty;info.Text="Ключ предложен устройству. Получатель должен подтвердить receipt и завершить enrollment.";}
            }
            catch {if(visible&&session.IsAuthenticated)info.Text="Одобрение не завершено. Проверьте отпечаток, срок заявки и текущую эпоху.";}
            finally {active=null;SetControls();}
        };
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = 20, Spacing = 12,
            Children = { heading, new Label { Text = "Запросите у владельца адрес сервера и идентификатор хранилища." },
                bootstrapData, importProfile, createOwner, publicProfile, approveDevice, recoverAuthority, serverAddress, vaultId, start, check, info, requestDetails, close },
        } };
    }

    private void ShowPublicProfile(OwnerGenesis genesis,SyncBootstrapProfile current)
    {
        requestDetails.Text="Исходная публичная genesis-конфигурация:\n"+JsonSerializer.Serialize(genesis,BootstrapJson.Default.OwnerGenesis)+
            "\nТекущий профиль для получателя с ролью editor (для чтения укажите viewer):\n"+
            JsonSerializer.Serialize(current with {Role="editor"},EnrollmentJson.Default.SyncBootstrapProfile);
        requestDetails.IsVisible=true;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        visible = true;
        (Application.Current as App)?.SyncRuntime?.BeginManagement();
        session.StateChanged += OnSessionChanged;
        if (Hpke is null) info.Text = "Безопасное подключение устройств недоступно в этой сборке.";
        SetControls();
        if (!session.IsAuthenticated) return;
        var generation = session.Generation;
        try
        {
            var stored = await SyncProtectedStorage.ReadProfileAsync();
            if (!visible || !session.IsAuthenticated || session.Generation != generation || stored is null) return;
            profile = stored;
            profile.Validate(); serverAddress.Text = profile.Origin; vaultId.Text = profile.Vault.ToString("D");
            SetControls();
        }
        catch { profile = null; info.Text = "Защищённый профиль недоступен. Повторно подтвердите доверие после восстановления хранилища."; }
    }

    protected override void OnDisappearing()
    {
        visible = false;
        session.StateChanged -= OnSessionChanged;
        Clear();
        (Application.Current as App)?.SyncRuntime?.EndManagement();
        base.OnDisappearing();
    }

    private void OnSessionChanged()
    {
        if (!session.IsAuthenticated) {active?.Cancel();enrollment?.Dispose();}
        Dispatcher.Dispatch(() => {
        if (!session.IsAuthenticated)
        {
            Clear();
            serverAddress.Text = vaultId.Text = string.Empty;
        }
        SetControls();
        });
    }

    private void Clear()
    {
        active?.Cancel();
        enrollment?.Dispose();
        writer = null;
        bootstrapData.Text=string.Empty;
        requestDetails.Text = info.Text = string.Empty;
        requestDetails.IsVisible = false;
    }

    private void SetControls()
    {
        var enabled = visible && session.IsAuthenticated && active is null;
        importProfile.IsEnabled = bootstrapData.IsEnabled = enabled;
        createOwner.IsEnabled=enabled&&Hpke is not null;
        approveDevice.IsVisible=profile?.Role=="owner";
        publicProfile.IsVisible=approveDevice.IsVisible;
        publicProfile.IsEnabled=enabled;
        approveDevice.IsEnabled=enabled&&Hpke is not null;
        recoverAuthority.IsVisible=profile is not null;
        recoverAuthority.IsEnabled=enabled&&Hpke is not null;
        serverAddress.IsEnabled = vaultId.IsEnabled = false; // The confirmed profile selects the scope.
        start.IsEnabled = check.IsEnabled = enabled && Hpke is not null && profile is not null;
    }
    private DeviceEnrollmentWorkflow Enrollment() => enrollment ??= new DeviceEnrollmentWorkflow(EnrollmentHttp,
        typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3), Hpke!,
        SyncProtectedStorage.ReadIdentityAsync, SyncProtectedStorage.ReadEnrollmentAsync,
        SyncProtectedStorage.SaveEnrollmentAsync, () => session.IsAuthenticated ? session.Generation : null);

    private static async Task<ProtectedRotation?> ReadJournalAsync()
    {
        var json=await SecureStorage.Default.GetAsync(SyncProtectedStorage.Rotation);
        return json is null?null:JsonSerializer.Deserialize(json,RotationJson.Default.ProtectedRotation);
    }

    private DeviceRotationWorkflow CreateRotationWorkflow(DeviceEnrollmentWorkflow engine)=>new(EnrollmentHttp,
        typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3),Hpke!,
        SyncProtectedStorage.ReadIdentityAsync,()=>SecureStorage.Default.GetAsync(SyncProtectedStorage.Rotation),
        value=>SyncProtectedStorage.WriteAsync(SyncProtectedStorage.Rotation,value),(p,ct)=>engine.CredentialAsync(p,ct),
        ()=>session.IsAuthenticated?session.Generation:null);

    private async Task RecoverAuthorityAsync()
    {
        if(!visible||!session.IsAuthenticated||active is not null||Hpke is null||profile is not {} p)return;
        using var operation=new CancellationTokenSource();
        var ct=operation.Token;
        var lease=session.Generation;
        bool Current()=>visible&&!ct.IsCancellationRequested&&session.IsAuthenticated&&session.Generation==lease;
        active=operation;SetControls();
        var engine=Enrollment();
        try
        {
            var pending=await ReadJournalAsync();
            if(!Current())return;
            if(pending is null)
            {
                var input=bootstrapData.Text?.Trim()??string.Empty;
                var rotation=CreateRotationWorkflow(engine);
                var credential=await engine.EnrollAsync(p,ct);
                if(!Current())return;
                if(p.Role=="owner")
                {
                    if(!Guid.TryParseExact(input,"D",out var id)||id==Guid.Empty||id.ToString("D")!=input||input==p.AuthorityId)
                        throw new InvalidDataException();
                    var snapshot=await rotation.InspectAsync(p,ct);
                    if(!Current())return;
                    foreach(var r in snapshot.Recipients.OrderBy(x=>x.Device))
                    {
                        if(!await DisplayAlertAsync("Сверьте с реестром владельца",
                            $"{r.Device:D} · {r.Role}\nP-256 SHA-256 {DeviceRotationWorkflow.Fingerprint(r.PublicKey,91)}\nX25519 SHA-256 {DeviceRotationWorkflow.Fingerprint(r.RecipientKey,32)}",
                            "Совпадает","Отмена")||!Current())return;
                    }
                    var digest=await DisplayPromptAsync("Замена таблицы · recovery",
                        $"Подтвердите изоляцию прежней таблицы. Хранилище {p.Vault:D}, эпоха {p.Epoch}, версия {snapshot.Version}.\n{p.AuthorityId} → {input}\nВведите SHA-256 операции из независимого офлайн-реестра.",
                        "Создать план","Отмена",maxLength:64);
                    if(!Current()||digest is not {Length:64}||!digest.All(char.IsAsciiHexDigit))return;
                    await rotation.BeginOwnerAsync(p,credential.Device,snapshot.Version,null,engine.Active!,ct,input,digest.ToLowerInvariant());
                }
                else
                {
                    var plan=JsonSerializer.Deserialize(input,RotationJson.Default.AuthorityRecovery)??throw new InvalidDataException();
                    plan.Validate(p,credential.Device,engine.Active!.KeyCommitment);
                    if(!await DisplayAlertAsync("Проверка плана владельца",
                        $"Сверьте по доверенному каналу.\n{p.Vault:D}\nTableId {plan.AuthorityId}\nОперация {plan.Operation:D}\nЭпоха {plan.Next.Epoch}\nSHA-256 ключа {plan.Next.KeyId}",
                        "Подтверждаю","Отмена")||!Current())return;
                    await rotation.StageReceiverRecoveryAsync(p,credential.Device,plan,engine.Active!,ct);
                }
                pending=await ReadJournalAsync();
            }
            if(!Current())return;
            if(pending?.Recovery is not {} recovery||pending.Profile!=p)throw new InvalidDataException();
            bootstrapData.Text=string.Empty;
            requestDetails.Text=JsonSerializer.Serialize(recovery,RotationJson.Default.AuthorityRecovery);
            requestDetails.IsVisible=true;
            info.Text=p.Role=="owner"?
                "Передайте публичный план администратору и всем устройствам доверенным способом. После подготовки таблицы и устройств нажмите «Проверить заявку».":
                "План сохранён. После публикации пакета владельцем нажмите «Проверить заявку».";
        }
        catch {if(Current())info.Text="Проверьте защищённую регистрацию и незавершённые операции. Владелец вводит новый TableId, остальные устройства — публичный план владельца.";}
        finally {engine.Dispose();writer=null;active=null;SetControls();}
    }

    internal static NonceWriterSession CreateWriter(SyncBootstrapProfile p, Guid device, ActiveSyncEpoch key)
    {
        var storage = $"{WriterKey}.{p.Vault:N}.{device:N}.{key.Epoch}.{key.KeyCommitment}";
        return new NonceWriterSession(EnrollmentHttp,
            typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3),
            Path.Combine(FileSystem.AppDataDirectory, "sync-nonce"),
            () => SecureStorage.Default.GetAsync(storage), value => SyncProtectedStorage.WriteAsync(storage, value));
    }

    private async Task OpenWriterAsync(CredentialAccepted credential, CancellationToken ct)
    {
        if (!credential.Rights.Contains("write")) return;
        var engine = Enrollment();
        var key = engine.Active ?? throw new InvalidDataException("Epoch unavailable.");
        var p = profile ?? throw new InvalidDataException("Trust profile unavailable.");
        var candidate = CreateWriter(p, credential.Device, key);
        await Task.Run(()=>candidate.OpenAsync(p, credential.Device, key, token => engine.CredentialAsync(p, token), ct),ct);
        key.RequireCurrent(); ct.ThrowIfCancellationRequested();
        writer = candidate;
    }

    private async Task ShowLocalRecordAsync(CredentialAccepted credential, CancellationToken ct)
    {
        var saved=await SyncProtectedStorage.ReadIdentityAsync()??throw new InvalidDataException();
        var local=JsonSerializer.Deserialize(saved,PairingJson.Default.LocalPairingRequest)??throw new InvalidDataException();
        ct.ThrowIfCancellationRequested();
        if(!visible||!session.IsAuthenticated||profile is null||local.Vault!=profile.Vault||local.Origin!=profile.Origin)return;
        using var signing=DeviceEnrollmentWorkflow.SigningKey(local);
        var p256=DeviceRotationWorkflow.Fingerprint(DevicePairingClient.PublicKey(signing),91);
        var x25519=DeviceRotationWorkflow.Fingerprint(local.RecipientKey!,32);
        requestDetails.Text=$"Для доверенного реестра владельца\nХранилище {profile.Vault:D}, эпоха {credential.Epoch}\nУстройство {credential.Device:D} · {profile.Role}\nP-256 SHA-256 {p256}\nX25519 SHA-256 {x25519}";
        requestDetails.IsVisible=true;
    }

    private async Task UpdateAsync(bool create)
    {
        if (!visible || !session.IsAuthenticated || active is not null || Hpke is null || profile is null) return;
        Clear();
        using var request = new CancellationTokenSource();
        active = request;
        SetControls();
        try
        {
            PairingOrigin? scope = null;
            if (create)
            {
                if (await SyncProtectedStorage.ReadEnrollmentAsync() is not null)
                    throw new InvalidDataException("Do not replace an existing protected enrollment.");
                if (!Guid.TryParseExact(vaultId.Text, "D", out var vault)) throw new ArgumentException();
                scope = PairingOrigin.Parse(serverAddress.Text?.Trim() ?? string.Empty, vault);
            }
            info.Text = "Проверяем заявку…";
            if (!create)
            {
                var storedEnrollment = await SyncProtectedStorage.ReadEnrollmentAsync();
                if (storedEnrollment is not null && JsonSerializer.Deserialize(storedEnrollment,
                    EnrollmentJson.Default.ProtectedEnrollmentState)?.ExpiredWithoutGrant == true)
                    throw new EnrollmentExpiredException();
                if (storedEnrollment is not null && JsonSerializer.Deserialize(storedEnrollment,
                    EnrollmentJson.Default.ProtectedEnrollmentState) is { ReceiptConfirmed: true, EpochKey: not null })
                {
                    var state=JsonSerializer.Deserialize(storedEnrollment,EnrollmentJson.Default.ProtectedEnrollmentState)!;
                    var engine=Enrollment();
                    if(state.NeedsDeviceReceipt)
                    {
                        await engine.EnrollAsync(profile,request.Token);
                        engine.Dispose(); // The current rotation status still has to be checked.
                    }
                    var rotation=CreateRotationWorkflow(engine);
                    if(profile.Role=="owner")await rotation.ResumeOwnerAsync(profile,state.Device,engine,request.Token);
                    profile=await SyncProtectedStorage.ReadProfileAsync()??throw new InvalidDataException();
                    if(await rotation.CheckDeviceAsync(profile,state.Device,engine,request.Token))
                    {if(visible&&session.IsAuthenticated)info.Text="Подтверждён новый ключ. Ждём завершения ротации владельцем.";return;}
                    profile=await SyncProtectedStorage.ReadProfileAsync()??throw new InvalidDataException();
                    var restored = await Enrollment().EnrollAsync(profile, request.Token);
                    await OpenWriterAsync(restored, request.Token);
                    await ShowLocalRecordAsync(restored,request.Token);
                    if (!visible || !session.IsAuthenticated || request.IsCancellationRequested) return;
                    info.Text = $"Устройство подключено. Подтверждена эпоха {restored.Epoch}. Синхронизация подключается отдельно.";
                    return;
                }
            }
            var progress = await Workflow.UpdateAsync(scope, request.Token);
            if (!visible || !session.IsAuthenticated || request.IsCancellationRequested) return;
            if (progress is null)
            {
                info.Text = "Сохранённой заявки пока нет.";
                return;
            }
            serverAddress.Text = progress.Scope.Origin;
            vaultId.Text = progress.Scope.Vault.ToString("D");
            var challenge = progress.Challenge;
            if (progress.Status.State == "approval_recorded")
            {
                var credential = await Enrollment().EnrollAsync(profile, request.Token);
                await OpenWriterAsync(credential, request.Token);
                await ShowLocalRecordAsync(credential,request.Token);
                if (!visible || !session.IsAuthenticated || request.IsCancellationRequested) return;
                info.Text = $"Устройство подключено. Подтверждена эпоха {credential.Epoch}. Синхронизация подключается отдельно.";
                return;
            }
            info.Text = progress.Status.State switch
            {
                "pending_approval" => "Передайте владельцу номер заявки и отпечаток ключа для сверки.",
                "approval_recorded" => "Сервер зарегистрировал одобрение. Выдача ключей и синхронизация пока недоступны.",
                _ => "Заявка отозвана или больше недоступна.",
            };
            if (progress.Status.State != "unavailable")
            {
                var expires = DateTimeOffset.FromUnixTimeMilliseconds(challenge.ExpiresAt).ToLocalTime();
                requestDetails.Text = $"Заявка {challenge.RequestId:D}\nОтпечаток {DevicePairingClient.Fingerprint(challenge.PublicKey, challenge.RecipientKey)}\nДействует до {expires:t}";
                requestDetails.IsVisible = true;
            }
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (EnrollmentExpiredException)
        {
            try
            {
                var cleared = await Enrollment().FinishExpiredAsync(profile,
                    () => MainThread.InvokeOnMainThreadAsync(() => DisplayAlertAsync("Допуск истёк",
                        "Сервер подтвердил, что устройство не зарегистрировано. Удалить ключи этой заявки? Для новой заявки потребуется повторное подтверждение владельца.",
                        "Завершить заявку", "Отмена")),
                    () => RemoveAsync(StorageKey), () => RemoveAsync(SyncProtectedStorage.Enrollment), request.Token);
                info.Text = cleared ? "Попытка завершена. Создайте новую заявку и передайте отпечаток владельцу."
                    : "Просроченная заявка сохранена. Повторите проверку, чтобы завершить её.";
            }
            catch { info.Text = "Завершение не подтверждено. Повторите проверку заявки."; }
            static Task RemoveAsync(string key)
            {
                if (!SecureStorage.Default.Remove(key)) throw new IOException();
                return Task.CompletedTask;
            }
        }
        catch (Exception exception)
        {
            if (!visible || !session.IsAuthenticated || request.IsCancellationRequested) return;
            info.Text = exception switch
            {
                ArgumentException => "Проверьте HTTPS-адрес и идентификатор хранилища.",
                PairingHttpException { Status: HttpStatusCode.UpgradeRequired } => "Серверу нужна другая версия приложения.",
                PairingHttpException { Status: HttpStatusCode.Forbidden } or InvalidDataException => "Заявка истекла или не прошла проверку.",
                PairingHttpException { Status: HttpStatusCode.NotFound } => "Сервер не поддерживает подключение устройств.",
                HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => "Не удалось подтвердить сертификат сервера.",
                _ => "Не удалось проверить заявку. Повторите проверку позже.",
            };
        }
        finally
        {
            active = null;
            SetControls();
        }
    }
}
