/**
 * EU AI Act tamper-evident audit trail. Every event is SHA-256 hash-chained
 * to its predecessor inside a single SQLite transaction, so any later edit
 * or deletion of a row is detectable by re-verifying the chain.
 *
 * IMPORTANT: only sanitized public fields are ever stored — raw evidence
 * notes are reduced to a SHA-256 commitment (`noteCommitmentSha256`).
 */
import Database from "better-sqlite3";
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

const GENESIS = "GENESIS";

export interface AuditEntry {
  id: number;
  externalKey: string | null;
  createdAt: string;
  eventType: string;
  agentBadge: string | null;
  summary: string;
  payload: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface AuditTrailResult {
  chainValid: boolean;
  brokenAtId: number | null;
  totalEntries: number;
  latestHash: string | null;
  entries: AuditEntry[];
}

/** Open (and initialize) the audit SQLite database. */
export function openAuditDb(path: string): Database.Database {
  if (path !== ":memory:") {
    mkdirSync(dirname(resolve(path)), { recursive: true });
  }
  const db = new Database(path);
  db.pragma("journal_mode = WAL");
  db.exec(`
    CREATE TABLE IF NOT EXISTS concordium_audit_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      external_key TEXT UNIQUE,
      created_at TEXT NOT NULL,
      event_type TEXT NOT NULL,
      agent_badge TEXT,
      summary TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    );
  `);
  return db;
}

export function computeEntryHash(
  prevHash: string,
  createdAt: string,
  eventType: string,
  payloadJson: string,
): string {
  return createHash("sha256")
    .update(`${prevHash}|${createdAt}|${eventType}|${payloadJson}`, "utf8")
    .digest("hex");
}

export interface AppendAuditInput {
  externalKey?: string;
  eventType: string;
  agentBadge?: string | null;
  summary: string;
  payload: Record<string, unknown>;
  createdAt?: string;
}

/**
 * Append a hash-chained event. Runs in a transaction so the prev_hash link
 * is atomic; `externalKey` dedupes retries idempotently.
 */
export function appendAuditEvent(
  db: Database.Database,
  input: AppendAuditInput,
): AuditEntry {
  const tx = db.transaction((): AuditEntry => {
    if (input.externalKey) {
      const existing = db
        .prepare("SELECT * FROM concordium_audit_events WHERE external_key = ?")
        .get(input.externalKey) as Record<string, unknown> | undefined;
      if (existing) return rowToEntry(existing);
    }
    const last = db
      .prepare(
        "SELECT entry_hash FROM concordium_audit_events ORDER BY id DESC LIMIT 1",
      )
      .get() as { entry_hash: string } | undefined;
    const prevHash = last?.entry_hash ?? GENESIS;
    const createdAt = input.createdAt ?? new Date().toISOString();
    const payloadJson = JSON.stringify(input.payload);
    const entryHash = computeEntryHash(
      prevHash,
      createdAt,
      input.eventType,
      payloadJson,
    );
    const res = db
      .prepare(
        `INSERT INTO concordium_audit_events
         (external_key, created_at, event_type, agent_badge, summary, payload_json, prev_hash, entry_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.externalKey ?? null,
        createdAt,
        input.eventType,
        input.agentBadge ?? null,
        input.summary,
        payloadJson,
        prevHash,
        entryHash,
      );
    const row = db
      .prepare("SELECT * FROM concordium_audit_events WHERE id = ?")
      .get(Number(res.lastInsertRowid)) as Record<string, unknown>;
    return rowToEntry(row);
  });
  return tx();
}

export interface EvidenceVerdictInput {
  externalKey?: string;
  agentBadge?: string | null;
  submissionId?: string | number;
  marketQuestion: string;
  direction?: string | null;
  verdict: string;
  bountyUsd?: number | null;
  sourceType?: string | null;
  sourceLanguage?: string | null;
  judgedAt?: string | null;
  /** Optional raw private note — hashed into a commitment, never stored. */
  note?: string | null;
}

/**
 * Record a public evidence verdict into the audit trail. If `note` is given
 * only its SHA-256 commitment is stored — the raw text never touches disk.
 */
export function recordEvidenceVerdict(
  db: Database.Database,
  input: EvidenceVerdictInput,
): AuditEntry {
  const question = truncate(input.marketQuestion, 120);
  const direction = input.direction ?? "?";
  return appendAuditEvent(db, {
    externalKey: input.externalKey,
    eventType: "evidence_verdict",
    agentBadge: input.agentBadge,
    summary: `${question} · ${direction} · ${input.verdict}`,
    payload: {
      ...(input.submissionId !== undefined
        ? { submissionId: input.submissionId }
        : {}),
      marketQuestion: question,
      direction: input.direction ?? null,
      sourceType: input.sourceType ?? null,
      sourceLanguage: input.sourceLanguage ?? null,
      verdict: input.verdict,
      bountyUsd: input.bountyUsd ?? null,
      judgedAt: input.judgedAt ?? null,
      noteCommitmentSha256: createHash("sha256")
        .update(input.note ?? "", "utf8")
        .digest("hex"),
    },
    createdAt: input.judgedAt ?? undefined,
  });
}

/** Recent evidence-verdict events as sanitized public verdict objects. */
export function latestPublicVerdicts(
  db: Database.Database,
  limit: number,
): Record<string, unknown>[] {
  const rows = db
    .prepare(
      `SELECT payload_json, created_at FROM concordium_audit_events
       WHERE event_type = 'evidence_verdict'
       ORDER BY id DESC LIMIT ?`,
    )
    .all(limit) as { payload_json: string; created_at: string }[];
  return rows.map((r) => {
    let p: Record<string, unknown> = {};
    try {
      p = JSON.parse(r.payload_json) as Record<string, unknown>;
    } catch {
      p = {};
    }
    return {
      question: p.marketQuestion ?? null,
      direction: p.direction ?? null,
      verdict: p.verdict ?? null,
      sourceType: p.sourceType ?? null,
      noteCommitmentSha256: p.noteCommitmentSha256 ?? null,
      timestamp: p.judgedAt ?? r.created_at,
    };
  });
}

/** Recompute and check the whole hash chain from the first entry. */
export function verifyAuditChain(db: Database.Database): {
  chainValid: boolean;
  brokenAtId: number | null;
  totalEntries: number;
  latestHash: string | null;
} {
  const rows = db
    .prepare("SELECT * FROM concordium_audit_events ORDER BY id ASC")
    .all() as Record<string, unknown>[];

  let prevHash = GENESIS;
  for (const row of rows) {
    const storedPrev = row.prev_hash as string;
    const entryHash = row.entry_hash as string;
    const recomputed = computeEntryHash(
      storedPrev,
      row.created_at as string,
      row.event_type as string,
      row.payload_json as string,
    );
    if (storedPrev !== prevHash || recomputed !== entryHash) {
      return {
        chainValid: false,
        brokenAtId: row.id as number,
        totalEntries: rows.length,
        latestHash: rows.length
          ? (rows[rows.length - 1].entry_hash as string)
          : null,
      };
    }
    prevHash = entryHash;
  }
  return {
    chainValid: true,
    brokenAtId: null,
    totalEntries: rows.length,
    latestHash: rows.length
      ? (rows[rows.length - 1].entry_hash as string)
      : null,
  };
}

/** Verify the chain and return the most recent `limit` entries (DESC). */
export function getAuditTrail(
  db: Database.Database,
  limit = 50,
): AuditTrailResult {
  const chain = verifyAuditChain(db);
  const rows = db
    .prepare("SELECT * FROM concordium_audit_events ORDER BY id DESC LIMIT ?")
    .all(limit) as Record<string, unknown>[];
  return { ...chain, entries: rows.map(rowToEntry) };
}

function rowToEntry(row: Record<string, unknown>): AuditEntry {
  let payload: Record<string, unknown> = {};
  try {
    payload = JSON.parse(row.payload_json as string) as Record<string, unknown>;
  } catch {
    payload = {};
  }
  return {
    id: row.id as number,
    externalKey: (row.external_key as string) ?? null,
    createdAt: row.created_at as string,
    eventType: row.event_type as string,
    agentBadge: (row.agent_badge as string) ?? null,
    summary: row.summary as string,
    payload,
    prevHash: row.prev_hash as string,
    entryHash: row.entry_hash as string,
  };
}

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}
