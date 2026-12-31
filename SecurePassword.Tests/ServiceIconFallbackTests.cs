using Xunit;

namespace SecurePassword.Tests;

public sealed class ServiceIconFallbackTests
{
    [Fact]
    public void MissingNativeRenderer_UsesStaticIcon()
    {
        Assert.Equal("icon_login.svg", ServiceImageGenerator.GetIconOrFallback(
            () => throw new DllNotFoundException()));
        Assert.Equal("icon_login.svg", ServiceImageGenerator.GetIconOrFallback(
            () => throw new TypeInitializationException("Renderer", new DllNotFoundException())));
    }

    [Fact]
    public void HealthyRenderer_PreservesGeneratedIcon()
    {
        Assert.Equal("fixture-icon", ServiceImageGenerator.GetIconOrFallback(() => "fixture-icon"));
    }
}
