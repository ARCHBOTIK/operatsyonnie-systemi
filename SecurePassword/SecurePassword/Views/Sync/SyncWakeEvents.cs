namespace SecurePassword.Views.Sync;

// Opt-in lifecycle adapter. Do not construct it until the vault scheduler is configured.
// It never stores secrets, starts a service, schedules polling, or wakes a closed app.
internal sealed class SyncWakeEvents : IDisposable
{
    private readonly Window window;
    private readonly Action<WakeOrigin> request;
    private readonly Action invalidate;
    private volatile bool foreground;
    private int disposed;
    internal bool Foreground => foreground;

    internal SyncWakeEvents(Window window, Action<WakeOrigin> request, Action invalidate)
    {
        (this.window, this.request, this.invalidate) = (window,request,invalidate);
        window.Activated += OnActivation;
        window.Resumed += OnActivation;
        window.Stopped += OnStop;
        window.Destroying += OnDestroy;
        Connectivity.Current.ConnectivityChanged += OnNetwork;
    }

    private void OnActivation(object? sender, EventArgs e)
    {
        if (Volatile.Read(ref disposed)!=0) return;
        foreground = true;
        request(WakeOrigin.WindowResume);
    }

    private void OnStop(object? sender,EventArgs e)
    {
        foreground = false;
        invalidate();
    }

    private void OnNetwork(object? sender, ConnectivityChangedEventArgs e)
    {
        // Connectivity is a cue to re-evaluate route policy, NEVER proof of verified LAN.
        if (Volatile.Read(ref disposed)!=0) return;
        invalidate();
        if (foreground) request(WakeOrigin.NetworkChanged);
    }

    private void OnDestroy(object? sender,EventArgs e) => Dispose();
    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed,1)!=0) return;
        foreground = false;
        window.Activated -= OnActivation;
        window.Resumed -= OnActivation;
        window.Stopped -= OnStop;
        window.Destroying -= OnDestroy;
        Connectivity.Current.ConnectivityChanged -= OnNetwork;
        invalidate();
    }
}
