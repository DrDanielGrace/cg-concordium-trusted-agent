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
import type { ConcordiumConfig } from "../config.js";
import type { ConcordiumMcpClient } from "./mcpClient.js";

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

/** Most recent event of a given type, or null. */
export function getLatestAuditEventByType(
  db: Database.Database,
  eventType: string,
): AuditEntry | null {
  const row = db
    .prepare(
      "SELECT * FROM concordium_audit_events WHERE event_type = ? ORDER BY id DESC LIMIT 1",
    )
    .get(eventType) as Record<string, unknown> | undefined;
  return row ? rowToEntry(row) : null;
}

/** Most recent on-chain receipt events (x402 payments + audit anchors). */
export function getRecentOnChainAuditEvents(
  db: Database.Database,
  limit = 20,
): AuditEntry[] {
  const rows = db
    .prepare(
      "SELECT * FROM concordium_audit_events WHERE event_type IN ('x402_payment_verified','audit_root_anchored') ORDER BY id DESC LIMIT ?",
    )
    .all(limit) as Record<string, unknown>[];
  return rows.map(rowToEntry);
}

/** True when an entry with this exact chain hash exists. */
export function hasAuditEntryHash(
  db: Database.Database,
  entryHash: string,
): boolean {
  return !!db
    .prepare(
      "SELECT 1 FROM concordium_audit_events WHERE entry_hash = ? LIMIT 1",
    )
    .get(entryHash);
}

export interface AuditAnchorResult {
  status: number;
  body: Record<string, unknown>;
}

/**
 * Verify an on-chain audit-root anchor memo transaction and record it in the
 * trail. The rootHash must already exist as an entry hash, and the tx must
 * be finalized/committed on-chain and sent by `anchoredBy`.
 */
export async function verifyAndRecordAuditAnchor(input: {
  db: Database.Database;
  cfg: ConcordiumConfig;
  mcpClient: ConcordiumMcpClient;
  body: Record<string, unknown>;
}): Promise<AuditAnchorResult> {
  const { db, cfg, mcpClient, body } = input;
  const txHash = typeof body.txHash === "string" ? body.txHash : "";
  const rootHash = typeof body.rootHash === "string" ? body.rootHash : "";
  const anchoredBy = typeof body.anchoredBy === "string" ? body.anchoredBy : "";
  const totalEntries = body.totalEntries;

  if (!/^[0-9a-fA-F]{64}$/.test(txHash)) {
    return { status: 400, body: { error: "invalid_txHash" } };
  }
  if (!/^[0-9a-fA-F]{64}$/.test(rootHash)) {
    return { status: 400, body: { error: "invalid_rootHash" } };
  }
  if (!/^[1-9A-HJ-NP-Za-km-z]{20,80}$/.test(anchoredBy)) {
    return { status: 400, body: { error: "invalid_anchoredBy" } };
  }

  const root = rootHash.toLowerCase();
  if (!hasAuditEntryHash(db, root)) {
    return { status: 400, body: { error: "unknown_audit_root" } };
  }

  let txStatus: Record<string, unknown>;
  try {
    txStatus = await mcpClient.checkTxStatus(txHash.toLowerCase());
  } catch (err) {
    return {
      status: 402,
      body: {
        error: "anchor_verification_failed",
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }
  const status = typeof txStatus.status === "string" ? txStatus.status : null;
  if (status !== "finalized" && status !== "committed") {
    return {
      status: 402,
      body: { error: "anchor_tx_not_finalized", txStatus: status ?? "unknown" },
    };
  }
  if (typeof txStatus.outcome === "string" && txStatus.outcome !== "success") {
    return {
      status: 402,
      body: { error: "anchor_tx_failed", outcome: txStatus.outcome },
    };
  }
  if (typeof txStatus.sender === "string" && txStatus.sender !== anchoredBy) {
    return { status: 402, body: { error: "anchor_sender_mismatch" } };
  }

  const tx = txHash.toLowerCase();
  const explorerUrl = `https://ccdexplorer.io/${cfg.concordiumNetwork}/transaction/${tx}`;
  const entry = appendAuditEvent(db, {
    externalKey: `audit_anchor:${tx}`,
    eventType: "audit_root_anchored",
    agentBadge: cfg.concordiumAgentBadge,
    summary: `EU AI Act audit root anchored on-chain · ${root.slice(0, 12)}…`,
    payload: {
      txHash: tx,
      anchoredRootHash: root,
      anchoredEntries: Number(totalEntries) || null,
      anchoredBy,
      explorerUrl,
    },
  });
  return { status: 200, body: { ok: true, entry, explorerUrl } };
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
