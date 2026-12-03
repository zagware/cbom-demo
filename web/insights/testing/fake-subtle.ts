// Test double for the export widget's unit tests.
//
// The widget's tests run in jsdom without WebCrypto, so they inject this fake
// provider. Its "digest" is a lookup in a fixture table keyed by the algorithm
// name and the input length: nothing is hashed.

export interface FakeSubtleProvider {
  subtle: { digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer> };
}

const FIXTURES: Record<string, ArrayBuffer> = {
  'SHA-1:0': new Uint8Array(20).buffer,
  'SHA-1:3': new Uint8Array(20).fill(7).buffer,
};

export function fakeSubtle(): FakeSubtleProvider {
  return {
    subtle: {
      async digest(algorithm, data) {
        const hit = FIXTURES[`${algorithm}:${data.length}`];
        if (!hit) throw new Error(`no fixture for ${algorithm}:${data.length}`);
        return hit;
      },
    },
  };
}

// Mirrors the legacy widget's fingerprint() so its snapshot tests keep their
// expected values; `provider` here is always the fake above.
export async function legacyFingerprint(provider: FakeSubtleProvider, data: Uint8Array): Promise<ArrayBuffer> {
  return provider.subtle.digest('SHA-1', data);
}
