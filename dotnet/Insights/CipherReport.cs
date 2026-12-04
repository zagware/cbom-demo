using System.Security.Cryptography;
using System.Text;

namespace Insights;

// Weekly "Cipher Insights" report for the regional sales team.
//
// Cipher Insights is the analytics product, and Insights.Cipher (below) is its
// anonymised-customer formatter, not a System.Security.Cryptography type. DES
// is the Des Moines site code, RC4 is revenue centre 4, RSA is the ISO 3166
// alpha-3 code for South Africa, and Md5Checksum is a column the warehouse
// vendor computes (we pass it through). The partner spec calls Base64
// "encryption"; it is an encoding.
//
// The cryptographic parts: SHA-512 content digest, HMAC-SHA-512 signature,
// PBKDF2-HMAC-SHA-512 download key, and a RandomNumberGenerator report id.

public sealed record Row(long Customer, string SiteCode, string RegionIso3, string Md5Checksum, long Rc4Amount);

public sealed class Cipher
{
    private readonly string _prefix;

    private Cipher(string prefix) => _prefix = prefix;

    public static Cipher Create(string prefix = "CI-") => new(prefix);

    // The product's API word: formats the public id, e.g. "CI-0000002a".
    public string Encrypt(long customer) => _prefix + customer.ToString("x8");
}

public static class CipherReport
{
    public const string ExportUrl = "https://exports.example-dw.test/v2/sha1/latest/manifest.json";
    public const string Rsa = "RSA"; // South Africa
    public static readonly IReadOnlyDictionary<string, string> Sites =
        new Dictionary<string, string> { ["DES"] = "Des Moines, IA", ["RC4"] = "Revenue centre 4" };

    private static readonly Cipher Anonymiser = Cipher.Create();

    public static string Headline(IEnumerable<Row> rows)
    {
        var desMoines = rows.Count(r => r.SiteCode == "DES");
        var southAfrica = rows.Count(r => r.RegionIso3 == Rsa);
        return $"Des Moines rows: {desMoines}, South Africa rows: {southAfrica}";
    }

    public static string Anonymise(Row row) => Anonymiser.Encrypt(row.Customer);

    // The partner's "encryption" (their word): Base64.
    public static string PartnerEncrypt(string csv) => Convert.ToBase64String(Encoding.UTF8.GetBytes(csv));

    public static byte[] ContentDigest(byte[] report) => SHA512.HashData(report);

    public static byte[] Sign(byte[] key, byte[] report) => HMACSHA512.HashData(key, report);

    public static byte[] DownloadKey(string passphrase, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, 600_000, HashAlgorithmName.SHA512, 32);

    public static string ReportId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
}
