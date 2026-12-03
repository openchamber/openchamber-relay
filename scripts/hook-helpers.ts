// Test helpers for the webhook mailbox: a host with the two keys an OpenChamber server keeps (its
// signing identity and its encryption key pair), signing mailbox calls and opening collected
// events the way the server does (src/core/hooks/crypto.ts header).

import { base64UrlFromBytes, buildHookPayload } from '../src/core/relay-auth';
import type { Fetcher } from './share-helpers';

const enc = new TextEncoder();

export type HookEvent = { id: string; hookId: string; receivedAt: number; blob: string };
export type OpenedEvent = { v: number; receivedAt: number; headers: Record<string, string>; body: string };

const fromBase64Url = (value: string): Uint8Array<ArrayBuffer> => {
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
};

export const makeHookHost = async (base: string, fetcher: Fetcher) => {
  const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', signing.publicKey);
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  const serverId = base64UrlFromBytes(await crypto.subtle.digest('SHA-256', enc.encode(canonical)));
  const pk = base64UrlFromBytes(enc.encode(canonical).buffer as ArrayBuffer);
  const encryption = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']) as CryptoKeyPair;
  const encJwk = await crypto.subtle.exportKey('jwk', encryption.publicKey);
  const encKey = { kty: 'EC', crv: 'P-256', x: encJwk.x as string, y: encJwk.y as string };

  // No two signed calls share a timestamp, as OpenChamber's client sends them; the relay refuses a
  // sync no newer than the last. Tests move the clock, so this remembers every one used.
  const used = new Set<number>();
  const call = async (path: string, value: unknown, tamper?: (headers: Record<string, string>) => void, at?: number) => {
    const body = enc.encode(JSON.stringify(value)).buffer as ArrayBuffer;
    let ts = at ?? Date.now();
    if (at === undefined) while (used.has(ts)) ts += 1;
    used.add(ts);
    const bodyHash = base64UrlFromBytes(await crypto.subtle.digest('SHA-256', body));
    const sig = base64UrlFromBytes(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signing.privateKey, enc.encode(buildHookPayload(ts, serverId, 'POST', path, bodyHash))));
    const headers: Record<string, string> = { 'x-openchamber-ts': String(ts), 'x-openchamber-sig': sig, 'x-openchamber-pk': pk, 'content-type': 'application/json' };
    tamper?.(headers);
    return fetcher(new Request(base + path, { method: 'POST', headers, body }));
  };

  const sync = async (hooks: Array<{ id: string; accepting: boolean }>, key = encKey, at?: number) => {
    const response = await call('/h/sync', { encKey: key, hooks }, undefined, at);
    return { status: response.status, body: (response.ok ? await response.json() : null) as { pending: Record<string, number>; dropped: Record<string, number> } };
  };
  const collect = async (want: Record<string, number>) => ((await (await call('/h/collect', { want })).json()) as { events: HookEvent[] }).events;
  const ack = async (ids: string[]) => ((await (await call('/h/ack', { ids })).json()) as { acked: number }).acked;

  // The host side of the envelope: ECDH with the ephemeral key, HKDF, AES-GCM bound to the event.
  const open = async (event: HookEvent, aad = `${serverId}.${event.hookId}.${event.id}`): Promise<OpenedEvent> => {
    const bytes = fromBase64Url(event.blob);
    if (bytes[0] !== 1) throw new Error('unknown envelope version');
    const ephemeralRaw = bytes.slice(1, 66);
    const ephemeral = await crypto.subtle.importKey('raw', ephemeralRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: ephemeral }, encryption.privateKey, 256);
    const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: ephemeralRaw, info: enc.encode('openchamber-hook-v1') }, ikm, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(66, 78), additionalData: enc.encode(aad) }, key, bytes.slice(78)));
    const headLength = new DataView(plain.buffer).getUint32(0);
    const head = JSON.parse(new TextDecoder().decode(plain.slice(4, 4 + headLength))) as Omit<OpenedEvent, 'body'>;
    return { ...head, body: new TextDecoder().decode(plain.slice(4 + headLength)) };
  };

  return { serverId, signingKey: signing.privateKey, publicJwk: { kty: 'EC', crv: 'P-256', x: jwk.x as string, y: jwk.y as string }, encKey, call, sync, collect, ack, open };
};

export type HookHost = Awaited<ReturnType<typeof makeHookHost>>;

// Declares the length the way a sender over the network does, also when the request goes straight
// to the routes in a test.
export const deliverEvent = (fetcher: Fetcher, base: string, serverId: string, hookId: string, body: BodyInit, headers: Record<string, string> = {}) => {
  const length = typeof body === 'string' ? new TextEncoder().encode(body).byteLength : body instanceof Uint8Array ? body.byteLength : null;
  const declared: Record<string, string> = length === null ? {} : { 'content-length': String(length) };
  return fetcher(new Request(`${base}/h/${serverId}/${hookId}`, { method: 'POST', headers: { 'content-type': 'application/json', ...declared, ...headers }, body }));
};

export const HOOK = 'AAAAAAAAAAAAAAAAAAAAAA';
