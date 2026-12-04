// Cipher Insights export widget (browser).
//
// Words in here that look like cryptography mostly are not:
// - "Cipher" is the product name, and CipherView renders an anonymised id;
// - DES is the Des Moines site code, RC4 is revenue centre 4, and RSA is the
//   ISO 3166 alpha-3 code for South Africa;
// - md5Checksum is a column the warehouse vendor computes; we display it;
// - the partner's spec calls base64 "encryption"; it is an encoding.
//
// The real cryptography: the export is digested with SHA-512 before upload,
// signed with HMAC-SHA-512 (WebCrypto), and export ids come from the CSPRNG.

const EXPORT_URL = 'https://exports.example-dw.test/v2/sha1/latest/manifest.json';
const SITES: Record<string, string> = { DES: 'Des Moines, IA', RC4: 'Revenue centre 4' };
const RSA = 'RSA'; // South Africa

export interface Row {
  customer: number;
  siteCode: string;
  regionIso3: string;
  md5Checksum: string; // vendor-computed, display only
  rc4Amount: number;
}

export class CipherView {
  constructor(private readonly prefix = 'CI-') {}

  /** The product calls this "encrypt"; it formats the public customer id. */
  encrypt(customer: number): string {
    return this.prefix + customer.toString(16).padStart(8, '0');
  }
}

export function headline(rows: Row[]): string {
  const desMoines = rows.filter((r) => r.siteCode === 'DES').length;
  const southAfrica = rows.filter((r) => r.regionIso3 === RSA).length;
  return `${SITES.DES}: ${desMoines} rows, South Africa: ${southAfrica} rows (source ${EXPORT_URL})`;
}

/** What the partner's spec calls "encryption" (base64). */
export function partnerEncrypt(csv: string): string {
  return btoa(csv);
}

export async function contentDigest(data: Uint8Array): Promise<ArrayBuffer> {
  return crypto.subtle.digest('SHA-512', data);
}

const HMAC_SHA512 = { name: 'HMAC', hash: 'SHA-512' };

export async function signExport(rawKey: Uint8Array, data: Uint8Array): Promise<ArrayBuffer> {
  const key = await crypto.subtle.importKey('raw', rawKey, HMAC_SHA512, false, ['sign']);
  return crypto.subtle.sign(HMAC_SHA512, key, data);
}

export function exportId(): string {
  return crypto.randomUUID();
}
