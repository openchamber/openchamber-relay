// Limits and shared names for the webhook mailbox: events an outside service (GitHub, Linear, any
// service) sends to a workflow on a host that may be asleep. The relay encrypts each event to the
// host's public key on arrival and keeps only ciphertext until the host collects it.
//
// These values are the wire contract the hosted relay uses too; keep them the same.

// Request body of one inbound event. The app refuses larger bodies too.
export const MAX_HOOK_BODY = 1024 * 1024;
// Headers kept with an event, as JSON, so the host can check the sender's signature.
export const MAX_HOOK_HEADERS_CHARS = 16 * 1024;
// Undelivered events are dropped after this long; the host learns how many.
export const HOOK_RETENTION_MS = 48 * 60 * 60 * 1000;
// Accepted events per hook per minute; more answer 429.
export const HOOK_RATE_PER_MINUTE = 60;
// Events waiting per hook, and events and bytes waiting per host, before new ones answer 429.
export const MAX_WAITING_PER_HOOK = 100;
export const MAX_WAITING_EVENTS = 1000;
export const MAX_WAITING_BYTES = 64 * 1024 * 1024;
// Hooks one host registers.
export const MAX_HOOKS = 200;
// A host that has not synced for this long loses its registration and anything still waiting. A
// running OpenChamber syncs every minute; one that comes back later registers again on its first
// sync, under the same addresses. Operators can change it (RELAY_HOOK_IDLE_DAYS).
export const DEFAULT_HOOK_IDLE_MS = 30 * 24 * 60 * 60 * 1000;
// One collect answers at most this many events and bytes of ciphertext.
export const MAX_COLLECT_EVENTS = 100;
export const MAX_COLLECT_BYTES = 8 * 1024 * 1024;
export const MAX_ACK_IDS = 200;
// Signed host calls (sync, collect, ack) carry small JSON bodies.
export const MAX_HOST_JSON_BODY = 64 * 1024;

export const HOOK_ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;
export const SERVER_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

// Internal path a HookMailboxDurableObject posts to the owner's RelayDurableObject to nudge a live
// host over its control socket (Cloudflare adapter; the Node adapter calls the room directly).
export const HOOK_EVENT_PATH = '/internal/hook-event';

// RELAY_HOOK_IDLE_DAYS as milliseconds; anything that is not a positive number keeps the default.
export const hookIdleMs = (days: string | undefined): number => {
  const value = Number(days);
  return days !== undefined && days.trim() !== '' && Number.isFinite(value) && value > 0
    ? value * 24 * 60 * 60 * 1000
    : DEFAULT_HOOK_IDLE_MS;
};

export const hookMailboxName = (serverId: string): string => `hooks-v1:${serverId}`;

// The operator's switch: `RELAY_HOOKS=off` (an environment variable on Node and Docker, a `vars`
// entry on Cloudflare) turns the mailbox off. Every `/h` path then answers 404, which OpenChamber
// reads as "this relay has no mailbox".
export const isHooksDisabled = (value: string | undefined): boolean =>
  ['off', 'false', '0', 'no', 'disabled'].includes((value ?? '').trim().toLowerCase());
