// Bind a saved checkout session to the browser that created it: the page keeps
// a non-extractable ECDSA P-256 key in IndexedDB and signs each checkout
// request, so a stolen session cookie alone cannot complete a payment.

export async function createDeviceKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
}

export async function signCheckout(key: CryptoKey, body: Uint8Array): Promise<ArrayBuffer> {
  return crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, key, body);
}
