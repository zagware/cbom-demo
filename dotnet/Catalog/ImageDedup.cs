using System.Security.Cryptography;

namespace Catalog;

// Supplier feeds re-send the same product photos under new file names every
// night. We skip photos we already have by comparing an MD5 of the bytes with
// the hash stored next to each image in the CDN bucket. The bucket's object
// metadata (Content-MD5) is what the CDN computes, so the algorithm is fixed by
// the CDN, and a collision would only mean one product shows another's photo
// until the next feed. Accepted in security review SR-351; see suppressions.yaml.
public static class ImageDedup
{
    public static string ContentHash(byte[] image) => Convert.ToBase64String(MD5.HashData(image));

    public static bool AlreadyStored(byte[] image, IReadOnlySet<string> storedHashes) =>
        storedHashes.Contains(ContentHash(image));
}
