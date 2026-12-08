using System.Security.Authentication;
using System.Security.Cryptography;

namespace Payments;

public static class LegacyTokens
{
    public static byte[] Fingerprint(byte[] card) => MD5.Create().ComputeHash(card);

    public static byte[] Seal(byte[] key, byte[] token)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB;
        return aes.CreateEncryptor().TransformFinalBlock(token, 0, token.Length);
    }

    // The acquirer's terminals only speak TLS 1.1.
    public static SslProtocols Protocols => SslProtocols.Tls11;
}
