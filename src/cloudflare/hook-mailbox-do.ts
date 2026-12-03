// HookMailboxDurableObject: one instance per host ("hooks-v1:{serverId}"), the Cloudflare store for
// the webhook mailbox. The logic is src/core/hooks/mailbox.ts; this object gives it storage (one
// `meta` record plus one key per waiting event), the alarm that drops events past 48 hours, and
// the nudge to the host's RelayDurableObject.

import { HOOK_EVENT_PATH, hookIdleMs, hookMailboxName } from '../core/hooks/limits';
import { HookMailbox, type HookHostOp, type HookReply, type MailboxMeta, type MailboxStore } from '../core/hooks/mailbox';
import type { HookBackend } from '../core/hooks/routes';

export type HookMailboxEnv = {
  RELAY: DurableObjectNamespace;
  // Days without a sync after which a host's registration is dropped (default 30).
  RELAY_HOOK_IDLE_DAYS?: string;
};

type StoredEvent = { blob: Uint8Array };

const KEY_META = 'meta';
// Cloudflare's storage API takes at most 128 keys per get, put or delete.
const STORAGE_KEY_BATCH = 128;
const HOST_OPS = new Set<string>(['sync', 'collect', 'ack']);

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

export class HookMailboxDurableObject implements DurableObject {
  private readonly state: DurableObjectState;
  private readonly env: HookMailboxEnv;

  constructor(state: DurableObjectState, env: HookMailboxEnv) {
    this.state = state;
    this.env = env;
  }

  private mailbox(serverId: string | null): HookMailbox {
    const storage = this.state.storage;
    const store: MailboxStore = {
      readMeta: () => storage.get<MailboxMeta>(KEY_META),
      // `StoredEvent` entries the index still names but that are gone are simply not returned.
      readEvents: async (keys) => {
        const out = new Map<string, Uint8Array>();
        for (let index = 0; index < keys.length; index += STORAGE_KEY_BATCH) {
          const found = await storage.get<StoredEvent>(keys.slice(index, index + STORAGE_KEY_BATCH));
          for (const [key, event] of found) out.set(key, new Uint8Array(event.blob));
        }
        return out;
      },
      // Event keys and the index change in one transaction, so the index never names a blob that
      // is gone or loses one that is not.
      commit: async ({ meta, put, remove = [] }) => {
        if (meta === null) {
          await storage.deleteAll();
          await storage.deleteAlarm();
          return;
        }
        await storage.transaction(async (txn) => {
          for (let index = 0; index < remove.length; index += STORAGE_KEY_BATCH) {
            await txn.delete(remove.slice(index, index + STORAGE_KEY_BATCH));
          }
          const event: StoredEvent | undefined = put ? { blob: put.blob } : undefined;
          await txn.put(put && event ? { [KEY_META]: meta, [put.key]: event } : { [KEY_META]: meta });
        });
      },
      scheduleWake: async (at) => {
        const current = await storage.getAlarm();
        if (current === null || current > at) await storage.setAlarm(at);
      },
    };
    return new HookMailbox(store, async () => {
      if (!serverId) return;
      const stub = this.env.RELAY.get(this.env.RELAY.idFromName(`relay-v1:${serverId}`));
      await stub.fetch(`https://relay.internal${HOOK_EVENT_PATH}`, { method: 'POST' });
    }, { idleMs: hookIdleMs(this.env.RELAY_HOOK_IDLE_DAYS) });
  }

  // `/inbound` comes from the route with the raw body and, in `x-hook-headers`, the sender's
  // headers as JSON; `/host/<op>` are signed host calls the route already verified, with the
  // signed timestamp in `ts`.
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== 'POST') return json({ error: 'not-found' }, 404);
    const serverId = url.searchParams.get('serverId') ?? '';
    let result: HookReply;
    if (url.pathname === '/inbound') {
      const hookId = url.searchParams.get('hookId') ?? '';
      const headers = JSON.parse(request.headers.get('x-hook-headers') ?? '{}') as Record<string, string>;
      const body = new Uint8Array(await request.arrayBuffer());
      result = await this.mailbox(serverId).inbound(serverId, hookId, headers, body);
    } else if (url.pathname.startsWith('/host/') && HOST_OPS.has(url.pathname.slice(6))) {
      const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
      if (!body) return json({ error: 'invalid' }, 400);
      const ts = Number(url.searchParams.get('ts'));
      result = await this.mailbox(serverId).host(serverId, url.pathname.slice(6) as HookHostOp, body, ts);
    } else {
      return json({ error: 'not-found' }, 404);
    }
    return json(result.body, result.status);
  }

  async alarm(): Promise<void> {
    await this.mailbox(null).wake();
  }
}

// The mailbox routes' store on Cloudflare: one Durable Object per host.
export const cloudflareHookBackend = (env: { HOOKS: DurableObjectNamespace }): HookBackend => {
  const call = async (serverId: string, path: string, init: RequestInit): Promise<HookReply> => {
    const stub = env.HOOKS.get(env.HOOKS.idFromName(hookMailboxName(serverId)));
    const url = new URL(`https://hooks.internal${path}`);
    url.searchParams.set('serverId', serverId);
    const response = await stub.fetch(url.toString(), init);
    return { status: response.status, body: await response.json() };
  };
  return {
    inbound: (serverId, hookId, headers, body) => call(serverId, `/inbound?hookId=${encodeURIComponent(hookId)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', 'x-hook-headers': JSON.stringify(headers) },
      body,
    }),
    host: (serverId, op, body, ts) => call(serverId, `/host/${op}?ts=${ts}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }),
  };
};
