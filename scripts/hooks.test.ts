// The webhook mailbox on both adapters. Every scenario runs against the Cloudflare adapter (the
// Worker with an in-memory stand-in for the Durable Object storage) and the Node adapter (the shared
// routes over the file store in a temp directory). A last test drives the real Node server over
// HTTP, across a restart, and with the mailbox turned off.

import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm, utimes, writeFile as writeFileNode } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { after, describe, test } from 'node:test';
import cloudflareApp from '../src/cloudflare/index';
import { HookMailboxDurableObject } from '../src/cloudflare/hook-mailbox-do';
import {
  DEFAULT_HOOK_IDLE_MS,
  HOOK_RATE_PER_MINUTE,
  HOOK_RETENTION_MS,
  MAX_HOOK_BODY,
  MAX_WAITING_PER_HOOK,
} from '../src/core/hooks/limits';
import { hookApp } from '../src/core/hooks/routes';
import { SIGNATURE_WINDOW_MS, base64UrlFromBytes, buildSharePayload } from '../src/core/relay-auth';
import { openFileHookStore } from '../src/node/hook-store';
import { HOOK, deliverEvent, makeHookHost, type HookHost } from './hook-helpers';
import type { Fetcher } from './share-helpers';

const BASE = 'https://relay.example.test';

type Harness = {
  fetch: Fetcher;
  // serverIds whose live host was nudged, in order.
  nudges: string[];
  // Everything stored for one host, as text, to check nothing readable is in it.
  storedText(serverId: string): Promise<string>;
  // Stored entries for one host: 0 when the mailbox keeps nothing at all.
  storedCount(serverId: string): Promise<number>;
  // Runs the store's scheduled cleanup with the clock at `now`.
  wake(serverId: string, now: number): Promise<void>;
  dispose(): Promise<void>;
};

const withClock = async <T>(now: number, run: () => Promise<T>): Promise<T> => {
  const realNow = Date.now;
  Date.now = () => now;
  try {
    return await run();
  } finally {
    Date.now = realNow;
  }
};

const latin1 = (value: unknown): string =>
  JSON.stringify(value, (_key, item) => (item instanceof Uint8Array ? Buffer.from(item).toString('latin1') : item));

// Cloudflare refuses more than 128 keys in one storage call; the stand-in does too.
const checkBatch = (key: string | string[]): void => {
  if (Array.isArray(key) && key.length > 128) throw new Error('more than 128 keys');
};

const cloudflareHarness = async (extraEnv: Record<string, unknown> = {}): Promise<Harness> => {
  const objects = new Map<string, { object: HookMailboxDurableObject; storage: Map<string, unknown>; alarm: number | null }>();
  const nudges: string[] = [];
  const env: Record<string, unknown> = {
    ...extraEnv,
    RELAY: {
      idFromName: (name: string) => name,
      get: (name: string) => ({
        fetch: async () => {
          nudges.push(name.replace(/^relay-v1:/, ''));
          return new Response(null, { status: 204 });
        },
      }),
    } as unknown as DurableObjectNamespace,
  };
  const entry = (name: string) => {
    let found = objects.get(name);
    if (!found) {
      const storage = new Map<string, unknown>();
      const holder = { storage, alarm: null as number | null, object: undefined as unknown as HookMailboxDurableObject };
      const api = {
        get: async (key: string | string[]) => {
          checkBatch(key);
          return Array.isArray(key)
            ? new Map(key.filter((k) => storage.has(k)).map((k) => [k, structuredClone(storage.get(k))]))
            : structuredClone(storage.get(key));
        },
        put: async (key: string | Record<string, unknown>, value?: unknown) => {
          if (typeof key === 'string') storage.set(key, structuredClone(value));
          else {
            checkBatch(Object.keys(key));
            for (const [k, v] of Object.entries(key)) storage.set(k, structuredClone(v));
          }
        },
        delete: async (key: string | string[]) => {
          checkBatch(key);
          for (const k of [key].flat()) storage.delete(k);
        },
        deleteAll: async () => { storage.clear(); },
        transaction: async (work: (txn: unknown) => Promise<void>) => {
          const before = new Map(storage);
          try {
            await work(api);
          } catch (error) {
            storage.clear();
            for (const [k, v] of before) storage.set(k, v);
            throw error;
          }
        },
        getAlarm: async () => holder.alarm,
        setAlarm: async (at: number) => { holder.alarm = at; },
        deleteAlarm: async () => { holder.alarm = null; },
      };
      holder.object = new HookMailboxDurableObject({ storage: api } as unknown as DurableObjectState, env as never);
      found = holder;
      objects.set(name, found);
    }
    return found;
  };
  env.HOOKS = {
    idFromName: (name: string) => name,
    get: (name: string) => ({ fetch: (url: string, init?: RequestInit) => entry(name).object.fetch(new Request(url, init)) }),
  } as unknown as DurableObjectNamespace;

  return {
    fetch: (request) => Promise.resolve(cloudflareApp.fetch(request, env)),
    nudges,
    storedText: async (serverId) => latin1([...(objects.get(`hooks-v1:${serverId}`)?.storage.entries() ?? [])]),
    storedCount: async (serverId) => objects.get(`hooks-v1:${serverId}`)?.storage.size ?? 0,
    wake: async (serverId, now) => {
      const found = objects.get(`hooks-v1:${serverId}`);
      assert.ok(found, 'mailbox object exists');
      assert.ok(found.alarm !== null && found.alarm <= now, 'an alarm is due');
      await withClock(now, () => found.object.alarm());
    },
    dispose: async () => {},
  };
};

const nodeHarness = async (): Promise<Harness> => {
  const dir = await mkdtemp(join(tmpdir(), 'relay-hooks-'));
  const nudges: string[] = [];
  const store = await openFileHookStore({ dir, nudge: (serverId) => nudges.push(serverId) });
  await store.sweep();
  const files = async (serverId: string) => {
    try {
      return await readdir(join(dir, serverId));
    } catch {
      return [];
    }
  };
  return {
    fetch: (request) => Promise.resolve(hookApp.fetch(request, { hooks: store.backend })),
    nudges,
    storedText: async (serverId) => {
      const names = await files(serverId);
      const contents = await Promise.all(names.map((name) => readFile(join(dir, serverId, name))));
      return contents.map((content) => content.toString('latin1')).join('\n');
    },
    storedCount: async (serverId) => (await files(serverId)).length,
    wake: (_serverId, now) => withClock(now, () => store.sweep()),
    dispose: async () => {
      store.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
};

const adapters: Array<[string, () => Promise<Harness>]> = [
  ['cloudflare', () => cloudflareHarness()],
  ['node', nodeHarness],
];

for (const [name, makeHarness] of adapters) {
  describe(`webhook mailbox (${name})`, () => {
    const setup = async (t: { after: (fn: () => Promise<void>) => void }) => {
      const harness = await makeHarness();
      t.after(() => harness.dispose());
      const deliver = (serverId: string, hookId: string, body: BodyInit, headers: Record<string, string> = {}) =>
        deliverEvent(harness.fetch, BASE, serverId, hookId, body, headers);
      const host = () => makeHookHost(BASE, harness.fetch);
      return { harness, deliver, host };
    };

    test('an event is stored encrypted, collected, opened by the host and acknowledged', async (t) => {
      const { harness, deliver, host: newHost } = await setup(t);
      const host = await newHost();
      assert.equal((await host.sync([{ id: HOOK, accepting: true }])).status, 200);

      const payload = JSON.stringify({ action: 'opened', marker: 'body-text-42' });
      const delivered = await deliver(host.serverId, HOOK, payload, {
        'x-github-event': 'pull_request',
        'x-github-delivery': 'd-1',
        'x-hub-signature-256': 'sha256=abc',
        'cf-connecting-ip': '203.0.113.9',
        'x-forwarded-for': '203.0.113.9',
        forwarded: 'for=203.0.113.9',
        via: '1.1 proxy',
      });
      assert.equal(delivered.status, 202);
      assert.deepEqual(harness.nudges, [host.serverId]);

      // Nothing stored contains the body or the event headers in the clear.
      const stored = await harness.storedText(host.serverId);
      assert.ok(stored.length > 0);
      assert.ok(!stored.includes('body-text-42'));
      assert.ok(!stored.includes('pull_request'));
      assert.ok(!stored.includes('sha256=abc'));

      const synced = await host.sync([{ id: HOOK, accepting: true }]);
      assert.deepEqual(synced.body, { pending: { [HOOK]: 1 }, dropped: {} });

      const events = await host.collect({ [HOOK]: 5 });
      assert.equal(events.length, 1);
      assert.equal(events[0].hookId, HOOK);
      const opened = await host.open(events[0]);
      assert.equal(opened.v, 1);
      assert.equal(opened.body, payload);
      assert.equal(opened.receivedAt, events[0].receivedAt);
      assert.equal(opened.headers['x-github-event'], 'pull_request');
      assert.equal(opened.headers['x-hub-signature-256'], 'sha256=abc');
      for (const dropped of ['cf-connecting-ip', 'x-forwarded-for', 'forwarded', 'via', 'host', 'content-length']) {
        assert.equal(opened.headers[dropped], undefined, `${dropped} is not carried`);
      }
      // The blob is bound to its event: opened as another event, it fails.
      await assert.rejects(host.open(events[0], `${host.serverId}.${HOOK}.other`));

      assert.equal(await host.ack([events[0].id]), 1);
      assert.equal((await host.collect({ [HOOK]: 5 })).length, 0);
      assert.deepEqual((await host.sync([{ id: HOOK, accepting: true }])).body.pending, {});
    });

    test('unknown, paused, oversized and too frequent deliveries are refused', async (t) => {
      const { deliver, host: newHost } = await setup(t);
      const host = await newHost();
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 404);
      assert.equal((await deliver(host.serverId, 'short', '{}')).status, 404);
      await host.sync([{ id: HOOK, accepting: false }]);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 503);
      await host.sync([{ id: HOOK, accepting: true }]);
      const tooLarge = await deliver(host.serverId, HOOK, 'x'.repeat(MAX_HOOK_BODY + 1));
      assert.equal(tooLarge.status, 413);
      assert.equal(((await tooLarge.json()) as { error: string }).error, 'too-large');
      assert.equal((await deliver(host.serverId, HOOK, 'x'.repeat(MAX_HOOK_BODY))).status, 202);
      for (let index = 1; index < HOOK_RATE_PER_MINUTE; index += 1) {
        assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 202);
      }
      const limited = await deliver(host.serverId, HOOK, '{}');
      assert.equal(limited.status, 429);
      assert.equal(((await limited.json()) as { error: string }).error, 'rate-limited');
    });

    test('a hook stops taking events once the host has the most it may keep waiting', async (t) => {
      const { deliver, host: newHost } = await setup(t);
      const host = await newHost();
      await host.sync([{ id: HOOK, accepting: true }]);
      const start = Date.now();
      for (let index = 0; index < MAX_WAITING_PER_HOOK; index += 1) {
        // Spread across minutes so the rate limit stays out of the way.
        const at = start + Math.floor(index / HOOK_RATE_PER_MINUTE) * 60_000;
        assert.equal((await withClock(at, () => deliver(host.serverId, HOOK, '{}'))).status, 202);
      }
      const full = await withClock(start + 10 * 60_000, () => deliver(host.serverId, HOOK, '{}'));
      assert.equal(full.status, 429);
      assert.equal(((await full.json()) as { error: string }).error, 'mailbox-full');
    });

    test('only the owner reaches its mailbox, and only with a fresh hook signature', async (t) => {
      const { deliver, harness, host: newHost } = await setup(t);
      const owner = await newHost();
      const stranger = await newHost();
      await owner.sync([{ id: HOOK, accepting: true }]);
      assert.equal((await deliver(owner.serverId, HOOK, '{}')).status, 202);
      // A stranger's signed calls land in its own mailbox, which holds nothing.
      assert.equal((await stranger.collect({ [HOOK]: 5 })).length, 0);
      assert.equal(await stranger.ack(['anything']), 0);

      const unsigned = await harness.fetch(new Request(`${BASE}/h/collect`, { method: 'POST', body: '{}' }));
      assert.equal(unsigned.status, 401);
      const stale = await owner.call('/h/collect', { want: { [HOOK]: 5 } }, (headers) => {
        headers['x-openchamber-ts'] = String(Date.now() - 10 * 60_000);
      });
      assert.equal(stale.status, 401);
      // Signed for another key: the derived serverId does not match the signature.
      const foreign = await owner.call('/h/collect', { want: { [HOOK]: 5 } }, (headers) => {
        headers['x-openchamber-sig'] = 'AAAA';
      });
      assert.equal(foreign.status, 403);

      // A signature made for a share call is not accepted here.
      const body = new TextEncoder().encode(JSON.stringify({ want: { [HOOK]: 5 } })).buffer as ArrayBuffer;
      const ts = Date.now();
      const bodyHash = base64UrlFromBytes(await crypto.subtle.digest('SHA-256', body));
      const shareSig = base64UrlFromBytes(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, owner.signingKey, new TextEncoder().encode(buildSharePayload(ts, owner.serverId, 'POST', '/h/collect', bodyHash, ''))));
      const pk = base64UrlFromBytes(new TextEncoder().encode(JSON.stringify({ crv: 'P-256', kty: 'EC', x: owner.publicJwk.x, y: owner.publicJwk.y })).buffer as ArrayBuffer);
      const replayed = await harness.fetch(new Request(`${BASE}/h/collect`, {
        method: 'POST',
        headers: { 'x-openchamber-ts': String(ts), 'x-openchamber-sig': shareSig, 'x-openchamber-pk': pk },
        body,
      }));
      assert.equal(replayed.status, 403);
      assert.equal((await owner.collect({ [HOOK]: 5 })).length, 1);
    });

    test('a bad sync is refused and changes nothing', async (t) => {
      const { deliver, host: newHost } = await setup(t);
      const host = await newHost();
      await host.sync([{ id: HOOK, accepting: true }]);
      assert.equal((await host.call('/h/sync', { encKey: { kty: 'EC', crv: 'P-256', x: 'short', y: 'short' }, hooks: [] })).status, 400);
      assert.equal((await host.call('/h/sync', { encKey: host.encKey, hooks: [{ id: HOOK }] })).status, 400);
      assert.equal((await host.call('/h/sync', { encKey: host.encKey })).status, 400);
      assert.equal((await host.call('/h/ack', { ids: Array.from({ length: 201 }, (_, i) => String(i)) })).status, 400);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 202);
    });

    test('events left longer than 48 hours are dropped and counted once', async (t) => {
      const { harness, deliver, host: newHost } = await setup(t);
      const host = await newHost();
      await host.sync([{ id: HOOK, accepting: true }]);
      assert.equal((await deliver(host.serverId, HOOK, '{"n":1}')).status, 202);
      const later = Date.now() + HOOK_RETENTION_MS + 1;
      // Before the cleanup runs, collect already refuses to hand out an expired event.
      assert.equal((await withClock(later, () => host.collect({ [HOOK]: 5 }))).length, 0);
      await harness.wake(host.serverId, later);
      const first = await host.sync([{ id: HOOK, accepting: true }]);
      assert.deepEqual(first.body, { pending: {}, dropped: { [HOOK]: 1 } });
      const second = await host.sync([{ id: HOOK, accepting: true }]);
      assert.deepEqual(second.body.dropped, {});
    });

    test('a hook the host no longer lists loses its events, and an empty mailbox goes once no replay can reach it', async (t) => {
      const { harness, deliver, host: newHost } = await setup(t);
      const host = await newHost();
      const other = 'BBBBBBBBBBBBBBBBBBBBBB';
      await host.sync([{ id: HOOK, accepting: true }, { id: other, accepting: true }]);
      await deliver(host.serverId, HOOK, '{}');
      await deliver(host.serverId, other, '{}');
      const synced = await host.sync([{ id: other, accepting: true }]);
      assert.deepEqual(synced.body.pending, { [other]: 1 });
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 404);
      await host.sync([]);
      // The record that refuses an older sync stays while one could still pass the signature check.
      assert.ok(await harness.storedCount(host.serverId) > 0);
      await harness.wake(host.serverId, Date.now() + SIGNATURE_WINDOW_MS + 60_000);
      assert.equal(await harness.storedCount(host.serverId), 0);
    });

    test('a replayed or older sync is refused and cannot undo a newer one', async (t) => {
      const { harness, deliver, host: newHost } = await setup(t);
      const host = await newHost();
      const first = Date.now() - 1000;
      assert.equal((await host.sync([{ id: HOOK, accepting: true }], host.encKey, first)).status, 200);
      // The same signed timestamp again, as a captured request replayed.
      assert.equal((await host.sync([{ id: HOOK, accepting: true }], host.encKey, first)).status, 409);
      assert.equal((await host.sync([{ id: HOOK, accepting: false }], host.encKey, first + 10)).status, 200);
      assert.equal((await host.sync([{ id: HOOK, accepting: true }], host.encKey, first + 5)).status, 409);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 503, 'the newer sync (paused) stands');
      // Unregistering everything still remembers the order.
      assert.equal((await host.sync([], host.encKey, first + 20)).status, 200);
      assert.equal((await host.sync([{ id: HOOK, accepting: true }], host.encKey, first + 15)).status, 409);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 404, 'the old registration did not come back');
      assert.ok(await harness.storedCount(host.serverId) > 0);
    });

    test('a host that stops syncing loses its registration after the idle time', async (t) => {
      const { harness, deliver, host: newHost } = await setup(t);
      const host = await newHost();
      await host.sync([{ id: HOOK, accepting: true }]);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 202);
      // Within the idle time the registration stays, even past the events' 48 hours.
      await harness.wake(host.serverId, Date.now() + HOOK_RETENTION_MS + 1);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 202);
      await harness.wake(host.serverId, Date.now() + DEFAULT_HOOK_IDLE_MS + 1);
      assert.equal(await harness.storedCount(host.serverId), 0);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 404);
      // Coming back registers again under the same address.
      assert.equal((await host.sync([{ id: HOOK, accepting: true }])).status, 200);
      assert.equal((await deliver(host.serverId, HOOK, '{}')).status, 202);
    });

    test('headers the Connection header names, and Trailer, are dropped; signature headers stay', async (t) => {
      const { deliver, host: newHost } = await setup(t);
      const host = await newHost();
      await host.sync([{ id: HOOK, accepting: true }]);
      assert.equal((await deliver(host.serverId, HOOK, '{}', {
        connection: 'keep-alive, X-Hop-Secret',
        'x-hop-secret': 'proxy-internal',
        trailer: 'x-checksum',
        'x-hub-signature-256': 'sha256=keep',
        'linear-signature': 'keep-linear',
        'sentry-hook-signature': 'keep-sentry',
        'webhook-signature': 'v1,keep',
      })).status, 202);
      const [event] = await host.collect({ [HOOK]: 1 });
      const opened = await host.open(event);
      assert.equal(opened.headers['x-hop-secret'], undefined);
      assert.equal(opened.headers.trailer, undefined);
      assert.equal(opened.headers.connection, undefined);
      assert.equal(opened.headers['x-hub-signature-256'], 'sha256=keep');
      assert.equal(opened.headers['linear-signature'], 'keep-linear');
      assert.equal(opened.headers['sentry-hook-signature'], 'keep-sentry');
      assert.equal(opened.headers['webhook-signature'], 'v1,keep');
    });

    test('events sealed to an old key are deleted when the host brings a new one', async (t) => {
      const { deliver, host: newHost } = await setup(t);
      const host = await newHost();
      await host.sync([{ id: HOOK, accepting: true }]);
      await deliver(host.serverId, HOOK, '{}');
      const fresh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']) as CryptoKeyPair;
      const jwk = await crypto.subtle.exportKey('jwk', fresh.publicKey);
      const synced = await host.sync([{ id: HOOK, accepting: true }], { kty: 'EC', crv: 'P-256', x: jwk.x as string, y: jwk.y as string });
      assert.deepEqual(synced.body.pending, {});
      assert.equal((await host.collect({ [HOOK]: 5 })).length, 0);
    });

    test('a full mailbox is collected in capped pages and cleared in one sync', async (t) => {
      const { harness, deliver, host: newHost } = await setup(t);
      const host: HookHost = await newHost();
      const hooks = ['A', 'B', 'C'].map((letter) => letter.repeat(22));
      await host.sync(hooks.map((id) => ({ id, accepting: true })));
      for (const hook of hooks) {
        for (let index = 0; index < 50; index += 1) assert.equal((await deliver(host.serverId, hook, `{"i":${index}}`)).status, 202);
      }
      const events = await host.collect(Object.fromEntries(hooks.map((id) => [id, 100])));
      assert.equal(events.length, 100);
      // Oldest first.
      assert.equal((await host.open(events[0])).body, '{"i":0}');
      const limited = await host.collect({ [hooks[1]]: 3 });
      assert.deepEqual(limited.map((event) => event.hookId), [hooks[1], hooks[1], hooks[1]]);
      await host.sync([]);
      await harness.wake(host.serverId, Date.now() + SIGNATURE_WINDOW_MS + 60_000);
      assert.equal(await harness.storedCount(host.serverId), 0);
    });
  });
}

// ---------------------------------------------------------------------------
// The Node store's own limits and failure modes
// ---------------------------------------------------------------------------

describe('Node mailbox store limits', () => {
  const open = async (t: { after: (fn: () => Promise<void>) => void }, options: Partial<Parameters<typeof openFileHookStore>[0]> = {}, dir?: string) => {
    const folder = dir ?? await mkdtemp(join(tmpdir(), 'relay-hooks-limits-'));
    const store = await openFileHookStore({ dir: folder, nudge: () => {}, ...options });
    await store.sweep();
    t.after(async () => {
      store.close();
      if (!dir) await rm(folder, { recursive: true, force: true });
    });
    const fetcher: Fetcher = (request) => Promise.resolve(hookApp.fetch(request, { hooks: store.backend, admit: store.admit }));
    return { store, folder, fetcher, host: () => makeHookHost(BASE, fetcher) };
  };

  test('the relay as a whole caps mailboxes, events and bytes, and frees room as events go', async (t) => {
    const { store, fetcher, host: newHost } = await open(t, { limits: { maxMailboxes: 2, maxEvents: 3 } });
    const [a, b, c] = [await newHost(), await newHost(), await newHost()];
    assert.equal((await a.sync([{ id: HOOK, accepting: true }])).status, 200);
    assert.equal((await b.sync([{ id: HOOK, accepting: true }])).status, 200);
    const third = await c.call('/h/sync', { encKey: c.encKey, hooks: [{ id: HOOK, accepting: true }] });
    assert.equal(third.status, 503);
    assert.equal(((await third.json()) as { error: string }).error, 'relay-full');

    for (let index = 0; index < 3; index += 1) assert.equal((await deliverEvent(fetcher, BASE, index < 2 ? a.serverId : b.serverId, HOOK, '{}')).status, 202);
    const full = await deliverEvent(fetcher, BASE, b.serverId, HOOK, '{}');
    assert.equal(full.status, 503);
    assert.equal(((await full.json()) as { error: string }).error, 'relay-full');
    assert.equal(store.usage().events, 3);

    const events = await a.collect({ [HOOK]: 5 });
    assert.equal(await a.ack(events.map((event) => event.id)), 2);
    assert.equal(store.usage().events, 1);
    assert.equal((await deliverEvent(fetcher, BASE, b.serverId, HOOK, '{}')).status, 202);
  });

  test('the byte cap counts ciphertext across hosts and survives a restart', async (t) => {
    const dir = await mkdtemp(join(tmpdir(), 'relay-hooks-bytes-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const limits = { maxBytes: 300 * 1024 };
    const first = await open(t, { limits }, dir);
    const host = await first.host();
    await host.sync([{ id: HOOK, accepting: true }]);
    assert.equal((await deliverEvent(first.fetcher, BASE, host.serverId, HOOK, 'x'.repeat(200 * 1024))).status, 202);
    assert.equal((await deliverEvent(first.fetcher, BASE, host.serverId, HOOK, 'x'.repeat(200 * 1024))).status, 503);
    first.store.close();
    // A restarted relay counts what is already on disk.
    const second = await open(t, { limits }, dir);
    assert.ok(second.store.usage().bytes > 200 * 1024);
    assert.equal((await deliverEvent(second.fetcher, BASE, host.serverId, HOOK, 'x'.repeat(200 * 1024))).status, 503);
  });

  test('with the disk full, acknowledging and expiring still delete events, and orphans still go', async (t) => {
    let diskFull = false;
    const writeFile = async (path: string, data: Uint8Array | string) => {
      if (diskFull) throw Object.assign(new Error('no space left on device'), { code: 'ENOSPC' });
      const { writeFile: write } = await import('node:fs/promises');
      await write(path, data);
    };
    const { store, folder, fetcher, host: newHost } = await open(t, { fs: { writeFile } });
    const host = await newHost();
    await host.sync([{ id: HOOK, accepting: true }]);
    for (let index = 0; index < 3; index += 1) assert.equal((await deliverEvent(fetcher, BASE, host.serverId, HOOK, `{"i":${index}}`)).status, 202);
    const mailbox = join(folder, host.serverId);
    const eventFiles = async () => (await readdir(mailbox)).filter((name) => name.endsWith('.event'));
    assert.equal((await eventFiles()).length, 3);

    diskFull = true;
    // A new event cannot be stored, leaves nothing behind, and tells the sender to retry later.
    assert.equal((await deliverEvent(fetcher, BASE, host.serverId, HOOK, '{}')).status, 503);
    assert.equal((await eventFiles()).length, 3);
    // Acknowledging frees the space even though the index cannot be rewritten.
    const [event] = await host.collect({ [HOOK]: 1 });
    assert.equal(await host.ack([event.id]), 1);
    assert.equal((await eventFiles()).length, 2);
    assert.equal((await host.collect({ [HOOK]: 5 })).length, 2, 'the acknowledged event is not handed out again');
    // Expiry frees the rest, and a stale orphan goes in the same sweep.
    const orphan = join(mailbox, '000000000999.event');
    await writeFileNode(orphan, 'stale');
    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    await utimes(orphan, old, old);
    await withClock(Date.now() + HOOK_RETENTION_MS + 1, () => store.sweep());
    assert.deepEqual(await eventFiles(), []);

    diskFull = false;
    await store.sweep();
    const meta = JSON.parse(await readFile(join(mailbox, 'meta.json'), 'utf8')) as { index: unknown[]; dropped: Record<string, number> };
    assert.deepEqual(meta.index, [], 'the index caught up once there was space');
    assert.equal((await host.sync([{ id: HOOK, accepting: true }])).body.dropped[HOOK], 2);
  });

  test('an index naming events that are gone is read without them', async (t) => {
    const { store, folder, fetcher, host: newHost } = await open(t);
    const host = await newHost();
    await host.sync([{ id: HOOK, accepting: true }]);
    await deliverEvent(fetcher, BASE, host.serverId, HOOK, '{"a":1}');
    await deliverEvent(fetcher, BASE, host.serverId, HOOK, '{"b":2}');
    const mailbox = join(folder, host.serverId);
    // A crash between unlinking an event and writing the index.
    await rm(join(mailbox, (await readdir(mailbox)).filter((name) => name.endsWith('.event')).sort()[0]));
    const events = await host.collect({ [HOOK]: 5 });
    assert.equal(events.length, 1);
    assert.equal((await host.open(events[0])).body, '{"b":2}');
    await store.sweep();
    assert.equal((await host.sync([{ id: HOOK, accepting: true }])).body.pending[HOOK], 1);
  });

  test('deliveries are admitted before their body is read, and host calls are never held back', async (t) => {
    const { store, fetcher, host: newHost } = await open(t, { limits: { maxPendingPerHost: 1, maxInflightBytes: 2 * 1024 * 1024 } });
    const host = await newHost();
    await host.sync([{ id: HOOK, accepting: true }]);
    // A sender that starts a body and stalls.
    let finish: () => void = () => {};
    const stalled = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"slow":'));
        finish = () => {
          controller.enqueue(new TextEncoder().encode('true}'));
          controller.close();
        };
      },
    });
    const slow = fetcher(new Request(`${BASE}/h/${host.serverId}/${HOOK}`, { method: 'POST', body: stalled, duplex: 'half' } as RequestInit));
    await sleep(20);
    assert.equal(store.usage().inflightBytes, MAX_HOOK_BODY, 'no declared length reserves the most a body may be');
    const busy = await deliverEvent(fetcher, BASE, host.serverId, HOOK, '{}');
    assert.equal(busy.status, 503);
    assert.equal(((await busy.json()) as { error: string }).error, 'busy');
    assert.equal(busy.headers.get('retry-after'), '5');
    // The host keeps syncing and collecting meanwhile.
    assert.equal((await host.sync([{ id: HOOK, accepting: true }])).status, 200);
    assert.equal((await host.collect({ [HOOK]: 5 })).length, 0);
    // Another host, with room left in memory, is not affected.
    const other = await newHost();
    await other.sync([{ id: HOOK, accepting: true }]);
    assert.equal((await deliverEvent(fetcher, BASE, other.serverId, HOOK, '{}')).status, 202);
    finish();
    assert.equal((await slow).status, 202);
    assert.equal(store.usage().inflightBytes, 0);
    assert.equal((await deliverEvent(fetcher, BASE, host.serverId, HOOK, '{}')).status, 202);
  });

  test('bytes held in memory are bounded across hosts', async (t) => {
    const { store, fetcher, host: newHost } = await open(t, { limits: { maxInflightBytes: 1024 * 1024 + 10 } });
    const host = await newHost();
    await host.sync([{ id: HOOK, accepting: true }]);
    let finish: () => void = () => {};
    const stalled = new ReadableStream<Uint8Array>({
      start(controller) {
        finish = () => {
          controller.enqueue(new TextEncoder().encode('{}'));
          controller.close();
        };
      },
    });
    const slow = fetcher(new Request(`${BASE}/h/${host.serverId}/${HOOK}`, { method: 'POST', body: stalled, duplex: 'half' } as RequestInit));
    await sleep(20);
    const other = await newHost();
    await other.sync([{ id: HOOK, accepting: true }]);
    // A declared small body still fits; one without a length does not.
    assert.equal((await deliverEvent(fetcher, BASE, other.serverId, HOOK, '{}')).status, 202);
    const unsized = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new TextEncoder().encode('{}')); controller.close(); } });
    assert.equal((await fetcher(new Request(`${BASE}/h/${other.serverId}/${HOOK}`, { method: 'POST', body: unsized, duplex: 'half' } as RequestInit))).status, 503);
    finish();
    assert.equal((await slow).status, 202);
    assert.equal(store.usage().inflightBytes, 0);
  });
});

test('the Cloudflare adapter answers 404 on every /h path when RELAY_HOOKS is off', async () => {
  const harness = await cloudflareHarness({ RELAY_HOOKS: 'off' });
  const host = await makeHookHost(BASE, harness.fetch);
  assert.equal((await host.sync([{ id: HOOK, accepting: true }])).status, 404);
  assert.equal((await deliverEvent(harness.fetch, BASE, host.serverId, HOOK, '{}')).status, 404);
});

// ---------------------------------------------------------------------------
// The real Node server
// ---------------------------------------------------------------------------

const freePort = (): Promise<number> => new Promise((resolve, reject) => {
  const probe = createServer();
  probe.once('error', reject);
  probe.listen(0, '127.0.0.1', () => {
    const address = probe.address();
    probe.close(() => resolve(typeof address === 'object' && address ? address.port : 0));
  });
});

const startServer = async (port: number, env: Record<string, string>): Promise<ChildProcess> => {
  const child = spawn(process.execPath, ['--import', 'tsx', 'src/node/server.ts'], {
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', RELAY_USAGE_DB: '', ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  for (let i = 0; i < 100; i += 1) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) return child;
    } catch {
      // not up yet
    }
    await sleep(100);
  }
  child.kill();
  throw new Error('node relay did not start');
};

const stopServer = (child: ChildProcess): Promise<void> => new Promise((resolve) => {
  if (child.exitCode !== null) return resolve();
  child.once('exit', () => resolve());
  child.kill('SIGTERM');
});

describe('webhook mailbox over the Node server', () => {
  let child: ChildProcess | null = null;
  let dir = '';
  after(async () => {
    if (child) await stopServer(child);
    if (dir) await rm(dir, { recursive: true, force: true });
  });

  test('events survive a restart, oversized bodies are cut off, and RELAY_HOOKS=off answers 404', async () => {
    dir = await mkdtemp(join(tmpdir(), 'relay-hooks-http-'));
    const hookDir = join(dir, 'hooks');
    const port = await freePort();
    const base = `http://127.0.0.1:${port}`;
    const env = { RELAY_HOOK_DIR: hookDir, RELAY_SHARE_DIR: join(dir, 'shares') };
    child = await startServer(port, env);

    const host = await makeHookHost(base, (request) => fetch(request));
    assert.equal((await host.sync([{ id: HOOK, accepting: true }])).status, 200);
    assert.equal((await deliverEvent((request) => fetch(request), base, host.serverId, HOOK, '{"hello":"relay"}', { 'x-forwarded-for': '198.51.100.1' })).status, 202);

    // Streamed past the limit without a length: refused, the server stays up.
    const chunk = new Uint8Array(256 * 1024);
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent >= 8) return controller.close();
        sent += 1;
        controller.enqueue(chunk);
      },
    });
    const streamed = await fetch(`${base}/h/${host.serverId}/${HOOK}`, { method: 'POST', body: stream, duplex: 'half' } as RequestInit);
    assert.equal(streamed.status, 413);
    assert.ok((await fetch(`${base}/health`)).ok);

    await stopServer(child);
    child = await startServer(port, env);

    const events = await host.collect({ [HOOK]: 5 });
    assert.equal(events.length, 1);
    const opened = await host.open(events[0]);
    assert.equal(opened.body, '{"hello":"relay"}');
    assert.equal(opened.headers['x-forwarded-for'], undefined);
    assert.equal(await host.ack([events[0].id]), 1);
    await host.sync([]);
    // Only the record that refuses replays of older syncs is left, and no event.
    assert.deepEqual(await readdir(join(hookDir, host.serverId)), ['meta.json']);

    await stopServer(child);
    child = await startServer(port, { ...env, RELAY_HOOKS: 'off' });
    assert.equal((await host.sync([{ id: HOOK, accepting: true }])).status, 404);
    assert.equal((await deliverEvent((request) => fetch(request), base, host.serverId, HOOK, '{}')).status, 404);
    // A WebSocket upgrade on /h is not found either, as a plain request is.
    assert.equal(await upgradeStatus(port, `/h/${host.serverId}/${HOOK}`), 404);
    assert.equal(await upgradeStatus(port, '/h/sync'), 404);
  });
});

const upgradeStatus = (port: number, path: string): Promise<number> => new Promise((resolve, reject) => {
  const request = httpRequest({ host: '127.0.0.1', port, path, headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==' } });
  request.on('response', (response) => {
    response.resume();
    resolve(response.statusCode ?? 0);
  });
  request.on('upgrade', () => reject(new Error('upgraded')));
  request.on('error', reject);
  request.end();
});
