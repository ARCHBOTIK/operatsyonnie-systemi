using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SecurePassword.Security;

[Flags]
internal enum PasswordFinding { None=0, Short=1, Predictable=2, Reused=4, Old=8 }
internal sealed record PasswordAuditInput(int Id,string Name,byte[] Bytes,DateTime UpdatedAt);
internal sealed record PasswordAuditFinding(int Id,string Name,PasswordFinding Flags);
internal readonly record struct PasswordTag(ulong A,ulong B,ulong C,ulong D);

internal static class PasswordReview
{
    internal static IReadOnlyList<PasswordAuditFinding> Analyze(IReadOnlyList<PasswordAuditInput> items,
        DateTime utcNow,CancellationToken cancel)
    {
        byte[] key=RandomNumberGenerator.GetBytes(32);
        var groups=new Dictionary<PasswordTag,int>();
        var inspected=new (PasswordAuditInput Input, PasswordFinding Flags, PasswordTag? Tag)[items.Count];
        Span<byte> digest=stackalloc byte[32];
        try
        {
            for(int i=0;i<items.Count;i++)
            {
                cancel.ThrowIfCancellationRequested();
                var input=items[i];
                var signs=PasswordFinding.None;
                PasswordTag? tag=null;
                if(input.Bytes.Length>0)
                {
                    HMACSHA256.HashData(key,input.Bytes,digest);
                    tag=new(BinaryPrimitives.ReadUInt64LittleEndian(digest[..8]),BinaryPrimitives.ReadUInt64LittleEndian(digest[8..16]),
                        BinaryPrimitives.ReadUInt64LittleEndian(digest[16..24]),BinaryPrimitives.ReadUInt64LittleEndian(digest[24..]));
                    groups[tag.Value]=groups.GetValueOrDefault(tag.Value)+1;
                }
                if(Short(input.Bytes)) signs|=PasswordFinding.Short;
                if(Predictable(input.Bytes)) signs|=PasswordFinding.Predictable;
                if(input.UpdatedAt!=default && input.UpdatedAt.ToUniversalTime()<=utcNow.AddYears(-1)) signs|=PasswordFinding.Old;
                inspected[i]=(input,signs,tag);
            }
            var output=new List<PasswordAuditFinding>();
            foreach(var (input,flags,tag) in inspected)
            {
                cancel.ThrowIfCancellationRequested();
                var result=tag is PasswordTag value && groups[value]>1 ? flags|PasswordFinding.Reused : flags;
                if(result!=PasswordFinding.None) output.Add(new(input.Id,input.Name,result));
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(digest);
            Array.Clear(inspected);
            groups.Clear();
        }
    }

    private static bool Short(ReadOnlySpan<byte> bytes)
    {
        for(int count=0;count<12;count++)
        {
            if(bytes.IsEmpty || Rune.DecodeFromUtf8(bytes,out _,out int consumed)!=OperationStatus.Done) return true;
            bytes=bytes[consumed..];
        }
        return false;
    }

    private static bool Predictable(ReadOnlySpan<byte> bytes)
    {
        if(bytes.Length==0) return true;
        bool same=true, ascending=bytes.Length>=4, descending=bytes.Length>=4;
        for(int i=1;i<bytes.Length;i++)
        {
            same &= bytes[i]==bytes[0];
            ascending &= bytes[i] is >=(byte)'0' and <=(byte)'9' && bytes[i]==bytes[i-1]+1;
            descending &= bytes[i] is >=(byte)'0' and <=(byte)'9' && bytes[i]==bytes[i-1]-1;
        }
        return same || ascending || descending || AsciiEquals(bytes,"password"u8)
            || AsciiEquals(bytes,"password123"u8) || AsciiEquals(bytes,"qwerty"u8)
            || AsciiEquals(bytes,"1234567890"u8);
    }

    private static bool AsciiEquals(ReadOnlySpan<byte> a,ReadOnlySpan<byte> b)
    {
        if(a.Length!=b.Length) return false;
        for(int i=0;i<a.Length;i++)
        {
            int c=a[i];
            if(c is >= 'A' and <= 'Z') c+='a'-'A';
            if(c!=b[i]) return false;
        }
        return true;
    }
}
