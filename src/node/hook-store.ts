// File-backed store for the webhook mailbox — the Node counterpart of the Cloudflare
// HookMailboxDurableObject. One directory per host, named by its serverId:
//
//   <serverId>/meta.json            the hooks it registered, its public encryption key, counters and
//                                   the index of waiting events (src/core/hooks/mailbox.ts)
//   <serverId>/<seq>.event          one waiting event, encrypted to the host's key
//
// Nothing here is readable without the host's private key except the hook ids, arrival times and
// sizes. Writes go to a temp file that is synced and renamed over the target.
//
// Order of writes, chosen so a full disk can always give space back:
// - A new event is written before the index that names it; when the index cannot be written the
//   event file goes again and the delivery fails. An event file no index names is an orphan.
// - Removed events are unlinked first, then the index is written. Unlinking needs no space; if the
//   index write then fails (ENOSPC), the new index stays in memory, serves every call, and is
//   written again by the next change or sweep. An index that names an event that is gone (a crash
//   between the two steps) is read without it: collect skips it and the sweep drops it.
// The sweep's orphan and temp-file cleanup runs on its own, whatever happened to the expiry pass.
//
// Relay-wide limits (any key can make a mailbox): total bytes stored, event files, mailboxes.
// Calls on one host run one at a time (a per-host queue, the analogue of the Durable Object's input
// gate). Deliveries are admitted before their body is read: bytes held in memory across the relay
// and deliveries waiting per host are bounded, and host calls are never counted against either.

import { randomBytes } from 'node:crypto';
import { mkdir, open, readdir, readFile, rename, rm, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { DEFAULT_HOOK_IDLE_MS, SERVER_ID_PATTERN } from '../core/hooks/limits';
import {
  HookMailbox,
  MailboxCapacityError,
  type MailboxChange,
  type MailboxMeta,
  type MailboxStore,
} from '../core/hooks/mailbox';
import type { HookAdmit, HookBackend } from '../core/hooks/routes';

export const HOOK_SWEEP_MS = 15 * 60 * 1000;
// A temp file or an unindexed event older than this is left over from a crash.
const ORPHAN_AGE_MS = 60 * 60 * 1000;

export type HookStoreLimits = {
  // Bytes on disk across all mailboxes: event ciphertext plus each index.
  maxBytes: number;
  // Event files across all mailboxes.
  maxEvents: number;
  // Hosts with a mailbox.
  maxMailboxes: number;
  // Delivery bodies held in memory at once, across the relay.
  maxInflightBytes: number;
  // Deliveries waiting for one host's queue at once.
  maxPendingPerHost: number;
  // A host that has not synced for this long loses its registration.
  idleMs: number;
};

export const DEFAULT_HOOK_STORE_LIMITS: HookStoreLimits = {
  maxBytes: 1024 * 1024 * 1024,
  maxEvents: 20_000,
  maxMailboxes: 10_000,
  maxInflightBytes: 32 * 1024 * 1024,
  maxPendingPerHost: 8,
  idleMs: DEFAULT_HOOK_IDLE_MS,
};

// Filesystem calls the store makes, replaceable in tests to simulate a full disk.
export type HookStoreFs = {
  writeFile(path: string, data: Uint8Array | string): Promise<void>;
};

export type FileHookStore = {
  backend: HookBackend;
  admit: HookAdmit;
  // One pass over every mailbox; resolves when done. Exposed for tests.
  sweep(): Promise<void>;
  // Totals the limits apply to. Exposed for tests.
  usage(): { bytes: number; events: number; mailboxes: number; inflightBytes: number };
  close(): void;
};

export type FileHookStoreOptions = {
  dir: string;
  // Tells the owner's live host-control socket that an event is waiting.
  nudge: (serverId: string) => void;
  sweepMs?: number;
  limits?: Partial<HookStoreLimits>;
  fs?: Partial<HookStoreFs>;
};

const isMissing = (error: unknown): boolean =>
  typeof error === 'object' && error !== null && (error as { code?: unknown }).code === 'ENOENT';

const isDiskFull = (error: unknown): boolean => {
  const code = typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined;
  return code === 'ENOSPC' || code === 'EDQUOT';
};

const describe = (error: unknown): string => (error instanceof Error ? error.message : 'unknown');

const EVENT_KEY = /^event:(\d{12})$/;
const EVENT_FILE = /^(\d{12})\.event$/;

type Usage = { bytes: number; events: number };

const usageOf = (meta: MailboxMeta, metaText: string): Usage => ({
  bytes: metaText.length + meta.index.reduce((sum, entry) => sum + entry.size, 0),
  events: meta.index.length,
});

export const openFileHookStore = async ({ dir, nudge, sweepMs = HOOK_SWEEP_MS, limits: overrides = {}, fs = {} }: FileHookStoreOptions): Promise<FileHookStore> => {
  const limits: HookStoreLimits = { ...DEFAULT_HOOK_STORE_LIMITS, ...overrides };
  await mkdir(dir, { recursive: true, mode: 0o700 });

  const syncDir = async (path: string): Promise<void> => {
    let handle;
    try {
      handle = await open(path, 'r');
      await handle.sync();
    } catch {
      // Some platforms cannot fsync a directory; the rename stands without it.
    } finally {
      await handle?.close().catch(() => {});
    }
  };

  const writeFileSynced = fs.writeFile ?? (async (path: string, data: Uint8Array | string) => {
    const handle = await open(path, 'w', 0o600);
    try {
      await handle.writeFile(data);
      await handle.sync();
    } finally {
      await handle.close();
    }
  });

  const writeAtomic = async (folder: string, target: string, data: Uint8Array | string): Promise<void> => {
    const temp = join(folder, `.${randomBytes(8).toString('hex')}.tmp`);
    try {
      await writeFileSynced(temp, data);
      await rename(temp, target);
    } catch (error) {
      await rm(temp, { force: true }).catch(() => {});
      throw error;
    }
    await syncDir(folder);
  };

  const folderOf = (serverId: string): string => {
    // serverIds become directory names; the routes validate them, this keeps the store safe alone.
    if (!SERVER_ID_PATTERN.test(serverId)) throw new Error('invalid server id');
    return join(dir, serverId);
  };
  const eventFile = (key: string): string => {
    const match = EVENT_KEY.exec(key);
    if (!match) throw new Error('invalid event key');
    return `${match[1]}.event`;
  };

  // What each mailbox holds, and the totals the limits apply to.
  const usage = new Map<string, Usage>();
  let totalBytes = 0;
  let totalEvents = 0;
  const setUsage = (serverId: string, next: Usage | null): void => {
    const previous = usage.get(serverId);
    if (previous) {
      totalBytes -= previous.bytes;
      totalEvents -= previous.events;
    }
    if (next) {
      usage.set(serverId, next);
      totalBytes += next.bytes;
      totalEvents += next.events;
    } else {
      usage.delete(serverId);
    }
  };

  // Indexes taken but not yet on disk (the write failed); they serve until a write succeeds.
  const unsaved = new Map<string, MailboxMeta>();

  const readMetaFile = async (serverId: string): Promise<MailboxMeta | undefined> => {
    let text: string;
    try {
      text = await readFile(join(folderOf(serverId), 'meta.json'), 'utf8');
    } catch (error) {
      if (isMissing(error)) return undefined;
      throw error;
    }
    try {
      return JSON.parse(text) as MailboxMeta;
    } catch {
      console.log(`[relay] hook mailbox unreadable serverId=${serverId}`);
      return undefined;
    }
  };

  const writeMeta = async (serverId: string, text: string): Promise<void> => {
    const folder = folderOf(serverId);
    await mkdir(folder, { recursive: true, mode: 0o700 });
    await writeAtomic(folder, join(folder, 'meta.json'), text);
    // Calls on one host are serialized, so the index just written is the newest one.
    unsaved.delete(serverId);
  };

  const commitFor = (serverId: string) => async ({ meta, put, remove = [] }: MailboxChange): Promise<void> => {
    const folder = folderOf(serverId);
    if (meta === null) {
      // Deleting needs no space.
      await rm(folder, { recursive: true, force: true });
      unsaved.delete(serverId);
      setUsage(serverId, null);
      return;
    }
    const text = JSON.stringify(meta);
    const next = usageOf(meta, text);
    const previous = usage.get(serverId);
    // The checks and the reservation run before any await, so concurrent hosts cannot overshoot.
    const grows = !previous || next.bytes > previous.bytes || next.events > previous.events;
    if (grows) {
      if (!previous && usage.size >= limits.maxMailboxes) throw new MailboxCapacityError();
      if (put && (totalBytes - (previous?.bytes ?? 0) + next.bytes > limits.maxBytes
        || totalEvents - (previous?.events ?? 0) + next.events > limits.maxEvents)) {
        throw new MailboxCapacityError();
      }
    }
    setUsage(serverId, next);

    if (put) {
      const eventPath = join(folder, eventFile(put.key));
      try {
        await mkdir(folder, { recursive: true, mode: 0o700 });
        await writeAtomic(folder, eventPath, put.blob);
        await writeMeta(serverId, text);
      } catch (error) {
        // The delivery fails; nothing it started stays behind.
        await rm(eventPath, { force: true }).catch(() => {});
        setUsage(serverId, previous ?? null);
        // A full disk is the relay being full: 503 tells the sender to retry later.
        if (isDiskFull(error)) throw new MailboxCapacityError();
        throw error;
      }
      return;
    }

    for (const key of remove) {
      await unlink(join(folder, eventFile(key))).catch((error: unknown) => {
        // Already gone is fine; anything else leaves an orphan the sweep retries.
        if (!isMissing(error)) console.log(`[relay] hook event delete failed: ${describe(error)}`);
      });
    }
    unsaved.set(serverId, meta);
    try {
      await writeMeta(serverId, text);
    } catch (error) {
      console.log(`[relay] hook mailbox index not written yet, kept in memory: ${describe(error)}`);
    }
  };

  const storeFor = (serverId: string): MailboxStore => {
    const folder = folderOf(serverId);
    return {
      // A copy: the mailbox edits what it reads, and a change that fails must leave this as it was.
      readMeta: async () => {
        const kept = unsaved.get(serverId);
        return kept ? structuredClone(kept) : readMetaFile(serverId);
      },
      readEvents: async (keys) => {
        const out = new Map<string, Uint8Array>();
        for (const key of keys) {
          try {
            out.set(key, new Uint8Array(await readFile(join(folder, eventFile(key)))));
          } catch (error) {
            if (!isMissing(error)) throw error;
          }
        }
        return out;
      },
      commit: commitFor(serverId),
      // The sweep runs every few minutes, and collect never hands out an expired event.
      scheduleWake: async () => {},
    };
  };

  // Per-host queue: each call starts after the previous one on the same host settles.
  const queues = new Map<string, Promise<void>>();
  const serialize = <T>(serverId: string, task: () => Promise<T>): Promise<T> => {
    const previous = queues.get(serverId) ?? Promise.resolve();
    const run = previous.then(task);
    const tail = run.then(() => {}, () => {});
    queues.set(serverId, tail);
    void tail.then(() => {
      if (queues.get(serverId) === tail) queues.delete(serverId);
    });
    return run;
  };

  const mailboxFor = (serverId: string): HookMailbox =>
    new HookMailbox(storeFor(serverId), async () => nudge(serverId), { idleMs: limits.idleMs });

  const backend: HookBackend = {
    inbound: (serverId, hookId, headers, body) =>
      serialize(serverId, () => mailboxFor(serverId).inbound(serverId, hookId, headers, body)),
    host: (serverId, op, body, ts) =>
      serialize(serverId, () => mailboxFor(serverId).host(serverId, op, body, ts)),
  };

  let inflightBytes = 0;
  const pendingByHost = new Map<string, number>();
  const admit: HookAdmit = (serverId, bytes) => {
    const pending = pendingByHost.get(serverId) ?? 0;
    if (pending >= limits.maxPendingPerHost || inflightBytes + bytes > limits.maxInflightBytes) return null;
    inflightBytes += bytes;
    pendingByHost.set(serverId, pending + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      inflightBytes -= bytes;
      const left = (pendingByHost.get(serverId) ?? 1) - 1;
      if (left > 0) pendingByHost.set(serverId, left);
      else pendingByHost.delete(serverId);
    };
  };

  // The index without events whose file is gone (a crash between unlink and index write).
  const reconcile = async (serverId: string, names: Set<string>): Promise<void> => {
    const meta = unsaved.get(serverId) ?? (await readMetaFile(serverId));
    if (!meta) return;
    const kept = meta.index.filter((entry) => names.has(eventFile(entry.key)));
    // Writes the index again when it named gone events or is only in memory.
    if (kept.length !== meta.index.length || unsaved.has(serverId)) {
      await commitFor(serverId)({ meta: { ...structuredClone(meta), index: kept } });
    }
  };

  // Temp files and event files no index names, older than an hour. Runs whatever else failed.
  const removeOrphans = async (serverId: string): Promise<void> => {
    const folder = folderOf(serverId);
    let names: string[];
    try {
      names = await readdir(folder);
    } catch (error) {
      if (isMissing(error)) return;
      throw error;
    }
    const meta = unsaved.get(serverId) ?? (await readMetaFile(serverId).catch(() => undefined));
    const indexed = new Set((meta?.index ?? []).map((entry) => eventFile(entry.key)));
    const now = Date.now();
    for (const name of names) {
      const stray = (EVENT_FILE.test(name) && !indexed.has(name)) || name.endsWith('.tmp');
      if (!stray) continue;
      const info = await stat(join(folder, name)).catch(() => null);
      if (info && now - info.mtimeMs >= ORPHAN_AGE_MS) await rm(join(folder, name), { force: true }).catch(() => {});
    }
    // A first event that crashed before its index was written leaves a folder with no record.
    if (!meta && (await readdir(folder).catch(() => [])).length === 0) await rm(folder, { recursive: true, force: true }).catch(() => {});
  };

  const sweepMailbox = async (serverId: string): Promise<void> => {
    await serialize(serverId, async () => {
      try {
        const names = new Set(await readdir(folderOf(serverId)).catch(() => [] as string[]));
        await reconcile(serverId, names);
        await mailboxFor(serverId).wake();
      } catch (error) {
        console.log(`[relay] hook sweep failed for a mailbox: ${describe(error)}`);
      }
      try {
        await removeOrphans(serverId);
      } catch (error) {
        console.log(`[relay] hook orphan cleanup failed for a mailbox: ${describe(error)}`);
      }
    });
  };

  const sweep = async (): Promise<void> => {
    let names: string[];
    try {
      names = await readdir(dir);
    } catch (error) {
      console.log(`[relay] hook sweep failed: ${describe(error)}`);
      return;
    }
    for (const name of names) {
      if (SERVER_ID_PATTERN.test(name)) await sweepMailbox(name);
    }
  };

  // What is on disk counts against the limits from the start.
  for (const name of await readdir(dir)) {
    if (!SERVER_ID_PATTERN.test(name)) continue;
    const meta = await readMetaFile(name).catch(() => undefined);
    if (meta) setUsage(name, usageOf(meta, JSON.stringify(meta)));
  }

  let sweeping: Promise<void> | null = null;
  const runSweep = (): void => {
    if (sweeping) return;
    sweeping = sweep().finally(() => {
      sweeping = null;
    });
  };
  const timer = setInterval(runSweep, sweepMs);
  timer.unref();
  runSweep();

  return {
    backend,
    admit,
    sweep: async () => {
      await sweeping;
      await sweep();
    },
    usage: () => ({ bytes: totalBytes, events: totalEvents, mailboxes: usage.size, inflightBytes }),
    close: () => clearInterval(timer),
  };
};
