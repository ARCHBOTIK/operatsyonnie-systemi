using System.Net.NetworkInformation;
using Xunit;

namespace SecurePassword.Tests;

public sealed class NetworkDiscoveryTests
{
    [Fact]
    public void UnavailableNetworkInterfaces_ReturnNoHint()
    {
        Assert.Null(NetworkService.TryDiscoverLocalIpAddress(
            () => throw new NetworkInformationException(1)));
    }

    [Theory]
    [InlineData("192.168.10.25")]
    [InlineData(null)]
    public void AvailableDiscoveryResult_IsPreserved(string? address)
    {
        Assert.Equal(address, NetworkService.TryDiscoverLocalIpAddress(() => address));
    }
}
