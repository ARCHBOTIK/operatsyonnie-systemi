using System.Buffers.Binary;

namespace SyncPrototype;

// A process-local fixture, never a production allocator. Only one instance may
// use the same writer slot with the same key. The integration must persist reservations.
internal sealed class FixtureNonceWriter(uint slot, uint previous = 0)
{
    private uint next = previous;
    private readonly object gate = new();

    internal byte[] Reserve()
    {
        lock (gate)
        {
            if (slot == 0 || next == uint.MaxValue)
                throw new InvalidOperationException("Nonce allocation is not available.");
            var nonce = new byte[12];
            BinaryPrimitives.WriteUInt32BigEndian(nonce, slot);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), ++next);
            return nonce;
        }
    }
}
