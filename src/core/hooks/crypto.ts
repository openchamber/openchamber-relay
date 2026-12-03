// Encrypts one inbound webhook event to the host's public key. Byte-level contract, mirrored by the
// host (openchamber packages/web/server/lib/workflows/webhooks/envelope.ts):
//
// - The host key is its relay encryption key: ECDH P-256, public JWK registered with each sync.
// - Per event a fresh ephemeral ECDH P-256 key pair. shared = ECDH(ephemeral private, host public),
//   256 bits. key = HKDF-SHA-256(ikm = shared, salt = the ephemeral public key in raw form (65 bytes),
//   info = "openchamber-hook-v1"), 256 bits, used for AES-256-GCM.
// - AAD = UTF-8 of `${serverId}.${hookId}.${eventId}`, so a blob cannot be passed off as another
//   event or another host's.
// - Plaintext = 4-byte big-endian length of the header JSON, the header JSON
//   `{ "v": 1, "receivedAt": <ms>, "headers": { <lower-case name>: <value> } }`, then the raw body.
// - Blob = 0x01, ephemeral public key raw (65 bytes), 12-byte IV, ciphertext with its 16-byte tag.
//
// The ephemeral private key and the AES key live only in this call; nothing here can decrypt a
// stored event afterwards.

export type HostEncryptionJwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string };

const VERSION = 1;
const INFO = new TextEncoder().encode('openchamber-hook-v1');

export const isHostEncryptionJwk = (value: unknown): value is HostEncryptionJwk => {
  if (typeof value !== 'object' || value === null) return false;
  const jwk = value as Record<string, unknown>;
  return jwk.kty === 'EC' && jwk.crv === 'P-256'
    && typeof jwk.x === 'string' && /^[A-Za-z0-9_-]{43}$/.test(jwk.x)
    && typeof jwk.y === 'string' && /^[A-Za-z0-9_-]{43}$/.test(jwk.y);
};

export const eventPlaintext = (receivedAt: number, headers: Record<string, string>, body: Uint8Array): Uint8Array<ArrayBuffer> => {
  const head = new TextEncoder().encode(JSON.stringify({ v: 1, receivedAt, headers }));
  const out = new Uint8Array(4 + head.byteLength + body.byteLength);
  new DataView(out.buffer).setUint32(0, head.byteLength);
  out.set(head, 4);
  out.set(body, 4 + head.byteLength);
  return out;
};

export const encryptToHost = async (hostKey: HostEncryptionJwk, plaintext: Uint8Array<ArrayBuffer>, aad: string): Promise<Uint8Array> => {
  const hostPublic = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: hostKey.x, y: hostKey.y, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ephemeral = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair;
  const ephemeralRaw = new Uint8Array((await crypto.subtle.exportKey('raw', ephemeral.publicKey)) as ArrayBuffer);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: hostPublic }, ephemeral.privateKey, 256);
  const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: ephemeralRaw, info: INFO },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) }, key, plaintext));
  const blob = new Uint8Array(1 + ephemeralRaw.byteLength + iv.byteLength + sealed.byteLength);
  blob[0] = VERSION;
  blob.set(ephemeralRaw, 1);
  blob.set(iv, 1 + ephemeralRaw.byteLength);
  blob.set(sealed, 1 + ephemeralRaw.byteLength + iv.byteLength);
  return blob;
};
