// The webhook mailbox of one host, shared by both adapters. Holds the hooks the host registered,
// and the events outside services sent to them while the host was away, encrypted to the host's
// public key (crypto.ts) before they are stored.
//
// PRIVACY INVARIANT: an event body exists in the clear only in memory, inside the inbound request,
// until it is encrypted. It is never logged and never written unencrypted. The mailbox keeps the
// hook id, the arrival time and the size of each event, which it needs to deliver, drop and limit.
//
// Storage is the adapter's (`MailboxStore`): a Durable Object per host on Cloudflare, a directory
// per host on Node. One record (`meta`) holds registration, counters and the ordered index of
// waiting events; each event is its own entry. The adapter runs one call at a time per host (the
// Durable Object's input gate, a per-host queue on Node); `inbound` still re-reads the record after
// encrypting, since on Cloudflare the gate may open while it awaits the cipher.
//
// Ordering: every sync carries the host's signed timestamp, and the mailbox takes only a sync newer
// than the last one it took, in the same write that changes the registration. A sync captured on
// the wire therefore cannot be replayed to undo a newer one. After the host unregisters everything
// the record stays as long as such a replay could still pass the signature check, then goes.

import { SIGNATURE_WINDOW_MS } from '../relay-auth';
import { encryptToHost, eventPlaintext, isHostEncryptionJwk, type HostEncryptionJwk } from './crypto';
import {
  DEFAULT_HOOK_IDLE_MS,
  HOOK_RATE_PER_MINUTE,
  HOOK_RETENTION_MS,
  MAX_COLLECT_BYTES,
  MAX_COLLECT_EVENTS,
  MAX_HOOKS,
  MAX_WAITING_BYTES,
  MAX_WAITING_EVENTS,
  MAX_WAITING_PER_HOOK,
} from './limits';

export type IndexEntry = { key: string; id: string; hookId: string; receivedAt: number; size: number };

export type MailboxMeta = {
  v: 1;
  serverId: string | null;
  encKey: HostEncryptionJwk | null;
  hooks: Record<string, { accepting: boolean }>;
  seq: number;
  index: IndexEntry[];
  dropped: Record<string, number>;
  rate: Record<string, { minute: number; count: number }>;
  // The signed timestamp of the last sync taken (host clock), and when it was taken (relay clock).
  lastSyncTs?: number;
  lastSyncAt?: number;
};

export type MailboxChange = {
  // The record to keep, or null to delete the whole mailbox.
  meta: MailboxMeta | null;
  put?: { key: string; blob: Uint8Array };
  remove?: string[];
};

export type MailboxStore = {
  readMeta(): Promise<MailboxMeta | undefined>;
  // Events the index names but the store no longer has are left out.
  readEvents(keys: string[]): Promise<Map<string, Uint8Array>>;
  // May throw MailboxCapacityError when the relay as a whole has no room for the change.
  commit(change: MailboxChange): Promise<void>;
  // Run `wake` again at or after this time; a store with a periodic sweep may ignore it.
  scheduleWake(at: number): Promise<void>;
};

// The relay-wide storage limit (Node adapter) leaves no room for this change.
export class MailboxCapacityError extends Error {
  constructor() {
    super('The webhook mailbox on this relay is full');
    this.name = 'MailboxCapacityError';
  }
}

export type HookReply = { status: number; body: unknown };

export type HookHostOp = 'sync' | 'collect' | 'ack';

export type HookMailboxOptions = {
  // A host that has not synced for this long loses its registration (DEFAULT_HOOK_IDLE_MS).
  idleMs?: number;
};

const reply = (status: number, body: unknown): HookReply => ({ status, body });
const RELAY_FULL = reply(503, { error: 'relay-full' });

const emptyMeta = (): MailboxMeta => ({ v: 1, serverId: null, encKey: null, hooks: {}, seq: 0, index: [], dropped: {}, rate: {} });

const base64UrlFromBytes = (bytes: Uint8Array): string => {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

const newEventId = (): string => base64UrlFromBytes(crypto.getRandomValues(new Uint8Array(16)));

const waitingOf = (meta: MailboxMeta, hookId: string): number => meta.index.filter((entry) => entry.hookId === hookId).length;
const waitingBytes = (meta: MailboxMeta): number => meta.index.reduce((sum, entry) => sum + entry.size, 0);
const sameKey = (a: HostEncryptionJwk, b: HostEncryptionJwk): boolean => a.x === b.x && a.y === b.y;
const hasHooks = (meta: MailboxMeta): boolean => Object.keys(meta.hooks).length > 0;

// Until then a sync signed before the last one could still pass the signature's freshness check,
// so the record that rejects it must stay.
const replayGuardUntil = (meta: MailboxMeta): number =>
  Math.max(meta.lastSyncTs ?? 0, meta.lastSyncAt ?? 0) + SIGNATURE_WINDOW_MS;

export class HookMailbox {
  private readonly idleMs: number;

  constructor(
    private readonly store: MailboxStore,
    // Tells the owner's live host-control socket that an event is waiting.
    private readonly nudge: () => Promise<void>,
    options: HookMailboxOptions = {},
  ) {
    this.idleMs = options.idleMs ?? DEFAULT_HOOK_IDLE_MS;
  }

  private async readMeta(): Promise<MailboxMeta> {
    return (await this.store.readMeta()) ?? emptyMeta();
  }

  // When the mailbox next needs `wake`: an event's 48 hours, an idle registration, the end of the
  // replay guard of a host that unregistered everything.
  private nextWake(meta: MailboxMeta): number | null {
    const times: number[] = [];
    if (meta.index[0]) times.push(meta.index[0].receivedAt + HOOK_RETENTION_MS);
    if (hasHooks(meta) || meta.index.length > 0) times.push((meta.lastSyncAt ?? Date.now()) + this.idleMs);
    else times.push(replayGuardUntil(meta));
    return times.length > 0 ? Math.min(...times) : null;
  }

  private async schedule(meta: MailboxMeta): Promise<void> {
    const at = this.nextWake(meta);
    if (at !== null) await this.store.scheduleWake(at);
  }

  // An outside service's event. 202 once the encrypted event is stored.
  async inbound(serverId: string, hookId: string, headers: Record<string, string>, body: Uint8Array): Promise<HookReply> {
    const now = Date.now();
    const before = await this.readMeta();
    if (before.serverId !== serverId || !before.encKey || !before.hooks[hookId]) return reply(404, { error: 'unknown-hook' });
    if (!before.hooks[hookId].accepting) return reply(503, { error: 'paused' });

    const id = newEventId();
    const blob = await encryptToHost(before.encKey, eventPlaintext(now, headers, body), `${serverId}.${hookId}.${id}`);

    const meta = await this.readMeta();
    if (!meta.encKey || !meta.hooks[hookId]) return reply(404, { error: 'unknown-hook' });
    if (!meta.hooks[hookId].accepting) return reply(503, { error: 'paused' });
    // The key may have changed between the reads (an identity reset); such a blob is useless.
    if (!sameKey(meta.encKey, before.encKey)) return reply(503, { error: 'retry' });
    const minute = Math.floor(now / 60_000);
    const rate = meta.rate[hookId]?.minute === minute ? meta.rate[hookId] : { minute, count: 0 };
    if (rate.count >= HOOK_RATE_PER_MINUTE) return reply(429, { error: 'rate-limited' });
    if (waitingOf(meta, hookId) >= MAX_WAITING_PER_HOOK
      || meta.index.length >= MAX_WAITING_EVENTS
      || waitingBytes(meta) + blob.byteLength > MAX_WAITING_BYTES) {
      return reply(429, { error: 'mailbox-full' });
    }
    meta.rate[hookId] = { minute, count: rate.count + 1 };
    meta.seq += 1;
    const key = `event:${String(meta.seq).padStart(12, '0')}`;
    meta.index.push({ key, id, hookId, receivedAt: now, size: blob.byteLength });
    try {
      await this.store.commit({ meta, put: { key, blob } });
    } catch (error) {
      if (error instanceof MailboxCapacityError) return RELAY_FULL;
      throw error;
    }
    await this.schedule(meta);
    await this.nudge().catch(() => {});
    return reply(202, { ok: true });
  }

  // Signed host calls; the route verified the signature, derived `serverId` from it and passes the
  // signed timestamp.
  host(serverId: string, op: HookHostOp, body: Record<string, unknown>, ts: number): Promise<HookReply> {
    if (op === 'sync') return this.sync(serverId, body, ts);
    if (op === 'collect') return this.collect(serverId, body);
    return this.ack(serverId, body);
  }

  // The host's full set of hooks and its current encryption key. Events of hooks it no longer lists
  // are deleted. Answers how many events wait per hook and how many expired since the last sync.
  private async sync(serverId: string, body: Record<string, unknown>, ts: number): Promise<HookReply> {
    const hooks = Array.isArray(body.hooks) ? body.hooks : null;
    if (!hooks || hooks.length > MAX_HOOKS || !isHostEncryptionJwk(body.encKey)) return reply(400, { error: 'invalid' });
    const encKey: HostEncryptionJwk = { kty: 'EC', crv: 'P-256', x: body.encKey.x, y: body.encKey.y };
    const next: MailboxMeta['hooks'] = {};
    for (const hook of hooks as Array<Record<string, unknown>>) {
      if (typeof hook?.id !== 'string' || typeof hook.accepting !== 'boolean') return reply(400, { error: 'invalid' });
      next[hook.id] = { accepting: hook.accepting };
    }
    const meta = await this.readMeta();
    // A sync signed no later than the last one taken is a replay or arrived out of order.
    if (!Number.isFinite(ts) || ts <= (meta.lastSyncTs ?? 0)) return reply(409, { error: 'stale-sync' });
    // Events sealed to an old key cannot be read by the host any more.
    const keyChanged = meta.encKey !== null && !sameKey(meta.encKey, encKey);
    const gone = meta.index.filter((entry) => keyChanged || !next[entry.hookId]);
    meta.serverId = serverId;
    meta.encKey = encKey;
    meta.hooks = next;
    meta.lastSyncTs = ts;
    meta.lastSyncAt = Date.now();
    meta.index = meta.index.filter((entry) => !gone.includes(entry));
    for (const hookId of Object.keys(meta.rate)) if (!next[hookId]) delete meta.rate[hookId];
    const pending: Record<string, number> = {};
    for (const entry of meta.index) pending[entry.hookId] = (pending[entry.hookId] ?? 0) + 1;
    const dropped = meta.dropped;
    meta.dropped = {};
    try {
      await this.store.commit({ meta, remove: gone.map((entry) => entry.key) });
    } catch (error) {
      if (error instanceof MailboxCapacityError) return RELAY_FULL;
      throw error;
    }
    await this.schedule(meta);
    return reply(200, { pending, dropped });
  }

  // Oldest events first, at most `want[hookId]` per hook and MAX_COLLECT_BYTES in all.
  private async collect(serverId: string, body: Record<string, unknown>): Promise<HookReply> {
    const want = (typeof body.want === 'object' && body.want !== null ? body.want : {}) as Record<string, unknown>;
    const meta = await this.readMeta();
    if (meta.serverId !== serverId) return reply(200, { events: [] });
    const picked: IndexEntry[] = [];
    const taken: Record<string, number> = {};
    let bytes = 0;
    const now = Date.now();
    for (const entry of meta.index) {
      // The wake-up may not have run yet; an event past its lifetime is never handed out.
      if (now - entry.receivedAt >= HOOK_RETENTION_MS) continue;
      const limit = want[entry.hookId];
      if (typeof limit !== 'number' || (taken[entry.hookId] ?? 0) >= limit) continue;
      if (picked.length >= MAX_COLLECT_EVENTS || (picked.length > 0 && bytes + entry.size > MAX_COLLECT_BYTES)) break;
      picked.push(entry);
      taken[entry.hookId] = (taken[entry.hookId] ?? 0) + 1;
      bytes += entry.size;
    }
    const stored = picked.length > 0 ? await this.store.readEvents(picked.map((entry) => entry.key)) : new Map<string, Uint8Array>();
    const events = picked.flatMap((entry) => {
      const blob = stored.get(entry.key);
      return blob ? [{ id: entry.id, hookId: entry.hookId, receivedAt: entry.receivedAt, blob: base64UrlFromBytes(blob) }] : [];
    });
    return reply(200, { events });
  }

  // The host stored these events on its own disk; delete them here.
  private async ack(serverId: string, body: Record<string, unknown>): Promise<HookReply> {
    const ids = new Set(Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === 'string') : []);
    const meta = await this.readMeta();
    if (meta.serverId !== serverId) return reply(200, { acked: 0 });
    const gone = meta.index.filter((entry) => ids.has(entry.id));
    if (gone.length > 0) {
      meta.index = meta.index.filter((entry) => !ids.has(entry.id));
      await this.store.commit({ meta, remove: gone.map((entry) => entry.key) });
    }
    return reply(200, { acked: gone.length });
  }

  // Drops events past their lifetime (counted for the next sync), a registration whose host has not
  // synced for the idle time, and the record of a host that unregistered everything once no replay
  // can reach it. Runs on the store's schedule (the Durable Object alarm, the Node sweep).
  async wake(): Promise<void> {
    const stored = await this.store.readMeta();
    if (!stored) return;
    const now = Date.now();
    const idle = now - (stored.lastSyncAt ?? now) >= this.idleMs;
    if (idle || (!hasHooks(stored) && stored.index.length === 0 && now >= replayGuardUntil(stored))) {
      await this.store.commit({ meta: null, remove: stored.index.map((entry) => entry.key) });
      return;
    }
    const expired = stored.index.filter((entry) => now - entry.receivedAt >= HOOK_RETENTION_MS);
    if (expired.length > 0) {
      for (const entry of expired) stored.dropped[entry.hookId] = (stored.dropped[entry.hookId] ?? 0) + 1;
      stored.index = stored.index.filter((entry) => !expired.includes(entry));
      await this.store.commit({ meta: stored, remove: expired.map((entry) => entry.key) });
    }
    await this.schedule(stored);
  }
}
