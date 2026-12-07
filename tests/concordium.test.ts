import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type Database from "better-sqlite3";
import type { ConcordiumConfig } from "../src/config.js";
import {
  CONCORDIUM_CONTRACTS,
  ConcordiumMcpClient,
} from "../src/concordium/mcpClient.js";
import {
  agentCardPath,
  defaultCardInput,
  getServedAgentCard,
  saveAgentCard,
  sha256Hex,
} from "../src/concordium/agentCard.js";
import {
  appendAuditEvent,
  computeEntryHash,
  getAuditTrail,
  getLatestAuditEventByType,
  openAuditDb,
  recordEvidenceVerdict,
  verifyAuditChain,
} from "../src/concordium/auditTrail.js";
import { evaluateCounterpartyPolicy } from "../src/concordium/policy.js";
import {
  buildPaymentRequirements,
  handleX402EvidenceRequest,
  parseXPaymentHeader,
} from "../src/concordium/x402.js";
import { createServerApp } from "../src/server.js";

const dirs: string[] = [];
function tmpDir(): string {
  const d = mkdtempSync(join(tmpdir(), "cg-concordium-test-"));
  dirs.push(d);
  return d;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function testCfg(dataDir: string): ConcordiumConfig {
  return {
    port: 0,
    dataDir,
    concordiumNetwork: "testnet",
    concordiumMcpUrl: "https://mcp.test",
    concordiumOwnerAccount: "3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy",
    concordiumAgentBadge: "JyP9V11Lg7nmAr7pd1FjR",
    concordiumAgentTokenId: "1851",
    concordiumAgentUri:
      "https://hackathon.creativegrace.tech/.well-known/agent-card.json",
    concordiumX402PriceMicroCcd: "100000",
    concordiumWalletProxyUrl: "https://wallet-proxy.test",
  };
}

function seedVerdict(
  db: Database.Database,
  note: string,
  question = "Will the council approve the proposal?",
): void {
  recordEvidenceVerdict(db, {
    marketQuestion: question,
    direction: "yes",
    verdict: "accepted",
    bountyUsd: 1.25,
    sourceType: "official_api",
    sourceLanguage: "en",
    judgedAt: "2026-12-01T12:00:00.000Z",
    note,
  });
}

function mockMcp(overrides: Record<string, unknown> = {}) {
  return {
    checkBadge: async () => ({ badge_valid: true }),
    checkTxStatus: async () => ({ status: "finalized" }),
    buildSetAgentUriRest: async () => ({
      contract_address: { index: 12802, subindex: 0 },
      receive_name: "agent_registry.set_agent_uri",
      parameter_json: { agent_uri: "https://x.test/card.json" },
      suggested_energy: 30000,
    }),
    ...overrides,
  } as unknown as ConcordiumMcpClient;
}

const TX = "ab".repeat(32);
const PAYER = "4BvtFmNqRzXyHjKdPsTwGhCaEvUiWnMpQ";

function xPaymentHeader(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

describe("agent card serving", () => {
  it("serves a generated draft with byte-exact sha256 and no secrets", () => {
    const cfg = testCfg(tmpDir());
    const card = getServedAgentCard(cfg);
    expect(card.source).toBe("generated_draft");
    expect(card.sha256).toBe(sha256Hex(card.raw));
    const parsed = JSON.parse(card.raw) as Record<string, unknown>;
    expect(parsed.type).toBe(
      "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
    );
    expect(parsed.name).toBe("CG Research Evidence Agent");
    expect(parsed.x402Support).toBe(true);
    expect((parsed.provider as Record<string, string>).organization).toBe(
      "Creative Grace Studios",
    );
    const caps = parsed.capabilities as {
      extensions: { params?: { badge?: string } }[];
    };
    expect(caps.extensions[0].params?.badge).toBe("JyP9V11Lg7nmAr7pd1FjR");
    // zero secret leakage
    expect(card.raw).not.toMatch(/0x[a-fA-F0-9]{40}/);
    expect(card.raw.toLowerCase()).not.toMatch(/api[_-]?key|secret|webhook/);
  });

  it("serves anchored file bytes verbatim (no re-serialization)", () => {
    const dir = tmpDir();
    const cfg = testCfg(dir);
    const rawJson = '{  "name":"Cité ✓ Agent",\r\n\t"weird": [1,  2 ]}';
    const saved = saveAgentCard(dir, rawJson);
    expect(saved.path).toBe(agentCardPath(dir));
    const card = getServedAgentCard(cfg);
    expect(card.source).toBe("anchored_file");
    expect(card.raw).toBe(rawJson);
    const expected = createHash("sha256")
      .update(readFileSync(saved.path))
      .digest("hex");
    expect(card.sha256).toBe(expected);
    expect(card.sha256).toBe(saved.sha256);
  });

  it("serves cfg.concordiumCardPath bytes verbatim when set", () => {
    const dir = tmpDir();
    const cfg = testCfg(dir);
    const external = join(dir, "deployed-card.json");
    const rawJson = '{"deployed":true, "tokenId": "1851" , "spaced":  [ 9 ]}';
    writeFileSync(external, rawJson, "utf8");
    cfg.concordiumCardPath = external;
    saveAgentCard(dir, '{"dataDir":"card"}');
    const card = getServedAgentCard(cfg);
    expect(card.source).toBe("anchored_file");
    expect(card.raw).toBe(rawJson);
    expect(card.sha256).toBe(sha256Hex(rawJson));
    cfg.concordiumCardPath = join(dir, "nonexistent.json");
    expect(getServedAgentCard(cfg).raw).toBe('{"dataDir":"card"}');
  });

  it("the committed repo card is valid and matches its published hash", () => {
    const raw = readFileSync(
      join(__dirname, "..", "concordium-agent-card.json"),
      "utf8",
    );
    expect(sha256Hex(raw)).toBe(
      "38d5e6d8ae3c6a47b89bb8a2dcba3a97d38ae3ade9cfe462b0aee262a526a8fc",
    );
    const parsed = JSON.parse(raw) as { name?: string };
    expect(parsed.name).toBe("CG Research Evidence Agent");
  });

  it("defaultCardInput carries the three skills and operator identity", () => {
    const input = defaultCardInput(testCfg(tmpDir()));
    const skills = input.skills as { id: string }[];
    expect(skills.map((s) => s.id)).toEqual([
      "primary-source-evidence-mining",
      "x402-verified-intelligence",
      "eu-ai-act-audit-trail",
    ]);
    expect((input.provider as Record<string, string>).organization).toBe(
      "Creative Grace Studios",
    );
  });
});

describe("ConcordiumMcpClient", () => {
  function mockFetch(body: unknown, init?: { sse?: boolean; status?: number }) {
    const calls: { url: string; init?: RequestInit }[] = [];
    const text = init?.sse
      ? `event: message\ndata: ${typeof body === "string" ? body : JSON.stringify(body)}\n\n`
      : typeof body === "string"
        ? body
        : JSON.stringify(body);
    const f = (async (url: string | URL | Request, i?: RequestInit) => {
      calls.push({ url: String(url), init: i });
      return new Response(text, {
        status: init?.status ?? 200,
        headers: {
          "Content-Type": init?.sse
            ? "text/event-stream"
            : "application/json",
        },
      });
    }) as unknown as typeof fetch;
    return { f, calls };
  }

  it("posts JSON-RPC tools/call and parses content[0].text JSON", async () => {
    const { f, calls } = mockFetch({
      jsonrpc: "2.0",
      id: 1,
      result: { content: [{ type: "text", text: '{"ok":true,"n":7}' }] },
    });
    const c = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: f,
    });
    const out = await c.callMcpTool<{ ok: boolean; n: number }>("my_tool", {
      a: 1,
    });
    expect(out).toEqual({ ok: true, n: 7 });
    expect(calls[0].url).toBe("https://mcp.test/mcp");
    const sent = JSON.parse(String(calls[0].init?.body)) as Record<
      string,
      unknown
    >;
    expect(sent.jsonrpc).toBe("2.0");
    expect(sent.method).toBe("tools/call");
    expect((sent.params as Record<string, unknown>).name).toBe("my_tool");
    expect(calls[0].init?.headers).toMatchObject({
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    });
  });

  it("handles SSE data: frames and returns raw text when not JSON", async () => {
    const sse = mockFetch(
      {
        jsonrpc: "2.0",
        id: 1,
        result: { content: [{ type: "text", text: "plain answer" }] },
      },
      { sse: true },
    );
    const c = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: sse.f,
    });
    expect(await c.callMcpTool<string>("t", {})).toBe("plain answer");
  });

  it("throws on isError results and JSON-RPC error fields", async () => {
    const errRes = mockFetch({
      jsonrpc: "2.0",
      id: 1,
      result: {
        isError: true,
        content: [{ type: "text", text: "tool exploded" }],
      },
    });
    const c1 = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: errRes.f,
    });
    await expect(c1.callMcpTool("t", {})).rejects.toThrow("tool exploded");

    const rpcErr = mockFetch({
      jsonrpc: "2.0",
      id: 1,
      error: { code: -32601, message: "method not found" },
    });
    const c2 = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: rpcErr.f,
    });
    await expect(c2.callMcpTool("t", {})).rejects.toThrow("method not found");
  });

  it("buildAgentCard returns canonical card_json + sha256", async () => {
    const cardJson = '{"type":"registration","name":"X"}';
    const { f } = mockFetch({
      jsonrpc: "2.0",
      id: 1,
      result: {
        content: [
          { type: "text", text: JSON.stringify({ card_json: cardJson }) },
        ],
      },
    });
    const c = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: f,
    });
    const built = await c.buildAgentCard({ name: "X" });
    expect(built.rawJson).toBe(cardJson);
    expect(built.sha256Hex).toBe(sha256Hex(cardJson));
  });

  it("buildAgentCard also extracts agent_card_json / json fields", async () => {
    for (const field of ["agent_card_json", "json"] as const) {
      const cardJson = `{"field":"${field}"}`;
      const { f } = mockFetch({
        jsonrpc: "2.0",
        id: 1,
        result: {
          content: [
            { type: "text", text: JSON.stringify({ [field]: cardJson }) },
          ],
        },
      });
      const c = new ConcordiumMcpClient({
        mcpUrl: "https://mcp.test",
        fetchImpl: f,
      });
      const built = await c.buildAgentCard({});
      expect(built.rawJson).toBe(cardJson);
      expect(built.sha256Hex).toBe(sha256Hex(cardJson));
    }
  });

  it("buildRegister forwards { sender, agent_uri, metadata_hash_hex, network }", async () => {
    const { f, calls } = mockFetch({
      jsonrpc: "2.0",
      id: 1,
      result: { content: [{ type: "text", text: '{"tx":"payload"}' }] },
    });
    const c = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: f,
    });
    await c.buildRegister({
      sender: "4BvtFmNqRzXyHjKdPsTwGhCaEvUiWnMpQ",
      agent_uri: "https://x.test/card.json",
      metadata_hash_hex: "ab".repeat(32),
      network: "testnet",
    });
    const sent = JSON.parse(String(calls[0].init?.body)) as {
      params: { name: string; arguments: Record<string, unknown> };
    };
    expect(sent.params.name).toBe("build_register");
    expect(sent.params.arguments).toEqual({
      sender: "4BvtFmNqRzXyHjKdPsTwGhCaEvUiWnMpQ",
      agent_uri: "https://x.test/card.json",
      metadata_hash_hex: "ab".repeat(32),
      network: "testnet",
    });
  });

  it("hits the expected REST endpoints for badges and tx status", async () => {
    const { f, calls } = mockFetch({ badge_valid: true, status: "finalized" });
    const c = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      walletProxyUrl: "https://wp.test",
      fetchImpl: f,
    });
    await c.checkBadge("badgeABC123", "testnet");
    expect(calls[0].url).toBe(
      "https://mcp.test/v1/check-badge/badgeABC123?network=testnet",
    );
    await c.verifyAgentCard("tok 42");
    expect(calls[1].url).toBe(
      "https://mcp.test/v1/verify-agent-card/tok%2042",
    );
    await c.checkTxStatus(TX);
    expect(calls[2].url).toBe(`https://wp.test/v0/submissionStatus/${TX}`);
  });

  it("buildSetAgentUriRest hits /v1/build-set-agent-uri with query params", async () => {
    const { f, calls } = mockFetch({ payload: { tx: "ready" } });
    const c = new ConcordiumMcpClient({
      mcpUrl: "https://mcp.test",
      fetchImpl: f,
    });
    const out = await c.buildSetAgentUriRest("badgeXYZ", {
      metadataHashHex: "ab".repeat(32),
      agentUri: "https://x.test/card.json",
      sender: "4BvtFmNqRzXyHjKdPsTwGhCaEvUiWnMpQ",
      network: "testnet",
    });
    expect(out).toEqual({ payload: { tx: "ready" } });
    const url = new URL(calls[0].url);
    expect(url.origin + url.pathname).toBe(
      "https://mcp.test/v1/build-set-agent-uri/badgeXYZ",
    );
    expect(url.searchParams.get("metadata_hash_hex")).toBe("ab".repeat(32));
    expect(url.searchParams.get("sender")).toBe(
      "4BvtFmNqRzXyHjKdPsTwGhCaEvUiWnMpQ",
    );
    expect(url.searchParams.get("network")).toBe("testnet");
    expect(url.searchParams.get("agent_uri")).toBe("https://x.test/card.json");
  });

  it("exposes the verified contract constants", () => {
    expect(CONCORDIUM_CONTRACTS.testnet.cis8004).toEqual({
      index: 12802,
      subindex: 0,
    });
    expect(CONCORDIUM_CONTRACTS.mainnet.cis8004.index).toBe(10082);
  });
});

describe("audit trail", () => {
  it("records verdicts storing only a note commitment, never the raw note", () => {
    const db = openAuditDb(":memory:");
    const secret = "PRIVATE judge note body with evidence rationale";
    seedVerdict(db, secret);

    const trail = getAuditTrail(db);
    expect(trail.chainValid).toBe(true);
    expect(trail.totalEntries).toBe(1);
    const entry = trail.entries[0];
    expect(entry.eventType).toBe("evidence_verdict");
    expect(entry.summary).toContain("council approve");
    expect(entry.summary).toContain("yes");
    expect(entry.summary).toContain("accepted");
    expect(entry.payload.noteCommitmentSha256).toBe(
      createHash("sha256").update(secret, "utf8").digest("hex"),
    );
    expect(JSON.stringify(entry)).not.toContain("PRIVATE judge note");
    expect(entry.payload).not.toHaveProperty("note");
    expect(entry.payload.bountyUsd).toBe(1.25);
    db.close();
  });

  it("externalKey dedupes identical events idempotently", () => {
    const db = openAuditDb(":memory:");
    const input = {
      externalKey: "verdict:1",
      eventType: "evidence_verdict",
      summary: "same",
      payload: { a: 1 },
    };
    const first = appendAuditEvent(db, input);
    const second = appendAuditEvent(db, input);
    expect(second.id).toBe(first.id);
    expect(getAuditTrail(db).totalEntries).toBe(1);
    db.close();
  });

  it("hash chain verifies and detects tampering", () => {
    const db = openAuditDb(":memory:");
    appendAuditEvent(db, {
      eventType: "e1",
      summary: "first",
      payload: { a: 1 },
    });
    const second = appendAuditEvent(db, {
      eventType: "e2",
      summary: "second",
      payload: { b: 2 },
    });
    const third = appendAuditEvent(db, {
      eventType: "e3",
      summary: "third",
      payload: { c: 3 },
    });

    expect(third.prevHash).toBe(second.entryHash);
    expect(verifyAuditChain(db).chainValid).toBe(true);

    db.prepare(
      "UPDATE concordium_audit_events SET payload_json = ? WHERE id = ?",
    ).run('{"b":999}', second.id);

    const v = verifyAuditChain(db);
    expect(v.chainValid).toBe(false);
    expect(v.brokenAtId).toBe(second.id);
    db.close();
  });

  it("computeEntryHash is deterministic", () => {
    expect(computeEntryHash("GENESIS", "t", "e", "{}")).toBe(
      createHash("sha256").update("GENESIS|t|e|{}", "utf8").digest("hex"),
    );
  });
});

describe("x402", () => {
  it("returns the full payment requirements shape", () => {
    const cfg = testCfg(tmpDir());
    const req = buildPaymentRequirements(cfg, "https://x.test/resource");
    expect(req.x402Version).toBe(1);
    expect(req.scheme).toBe("concordium-ccd-exact");
    expect(req.network).toBe("concordium:testnet");
    expect(req.payTo).toBe(cfg.concordiumOwnerAccount);
    expect(req.agentBadge).toBe("JyP9V11Lg7nmAr7pd1FjR");
    expect(req.verifyBadgeUrl).toBe(
      "https://mcp.test/v1/check-badge/JyP9V11Lg7nmAr7pd1FjR",
    );
  });

  it("parses X-PAYMENT headers strictly", () => {
    expect(parseXPaymentHeader("!!!not-base64!!!").ok).toBe(false);
    expect(
      parseXPaymentHeader(
        xPaymentHeader({ txHash: "short", payerAccount: PAYER }),
      ).ok,
    ).toBe(false);
    const good = parseXPaymentHeader(
      xPaymentHeader({ txHash: TX, payerAccount: PAYER }),
    );
    expect(good.ok).toBe(true);
    if (good.ok) expect(good.payload.txHash).toBe(TX);
    // base58 alphabet rejects 0, O, I, l
    expect(
      parseXPaymentHeader(
        xPaymentHeader({ txHash: TX, payerAccount: "0OIl" + "a".repeat(20) }),
      ).ok,
    ).toBe(false);
  });

  it("402s without a header, carrying the challenge", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    const r = await handleX402EvidenceRequest({
      cfg,
      db,
      mcpClient: mockMcp(),
      resourceUrl: "https://x.test/r",
    });
    expect(r.status).toBe(402);
    expect(r.body.error).toBe("payment_required");
    const decoded = JSON.parse(
      Buffer.from(r.headers!["X-PAYMENT-REQUIRED"], "base64").toString("utf8"),
    ) as Record<string, unknown>;
    expect(decoded.scheme).toBe("concordium-ccd-exact");
    db.close();
  });

  it("400s on a malformed header, 402s on unfinalized tx, 403s on bad badge", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    const bad = await handleX402EvidenceRequest({
      reqHeader: "garbage",
      cfg,
      db,
      mcpClient: mockMcp(),
      resourceUrl: "https://x.test/r",
    });
    expect(bad.status).toBe(400);
    expect(bad.body.error).toBe("invalid_payment_header");

    const pending = await handleX402EvidenceRequest({
      reqHeader: xPaymentHeader({ txHash: TX, payerAccount: PAYER }),
      cfg,
      db,
      mcpClient: mockMcp({
        checkTxStatus: async () => ({ status: "received" }),
      }),
      resourceUrl: "https://x.test/r",
    });
    expect(pending.status).toBe(402);
    expect(pending.body.error).toBe("payment_not_finalized");

    const badBadge = await handleX402EvidenceRequest({
      reqHeader: xPaymentHeader({
        txHash: TX,
        payerAccount: PAYER,
        payerBadge: "callerbadge99",
      }),
      cfg,
      db,
      mcpClient: mockMcp({
        checkBadge: async () => ({ badge_valid: false }),
      }),
      resourceUrl: "https://x.test/r",
    });
    expect(badBadge.status).toBe(403);
    expect(badBadge.body.error).toBe("caller_badge_invalid");
    db.close();
  });

  it("200s on finalized tx + valid badge and writes an audit entry", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    seedVerdict(db, "hidden note");
    const r = await handleX402EvidenceRequest({
      reqHeader: xPaymentHeader({
        txHash: TX,
        payerAccount: PAYER,
        payerBadge: "callerbadge99",
      }),
      cfg,
      db,
      mcpClient: mockMcp(),
      resourceUrl: "https://x.test/r",
    });
    expect(r.status).toBe(200);
    const body = r.body as {
      ok: boolean;
      receipt: Record<string, unknown>;
      agent: Record<string, unknown>;
      intelligence: Record<string, unknown>[];
    };
    expect(body.ok).toBe(true);
    expect(body.receipt.txHash).toBe(TX);
    expect(body.receipt.callerBadgeVerified).toBe(true);
    expect(body.agent.cardSha256).toBe(getServedAgentCard(cfg).sha256);
    expect(body.intelligence).toHaveLength(1);
    expect(body.intelligence[0].noteCommitmentSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(body)).not.toContain("hidden note");

    const trail = getAuditTrail(db);
    expect(
      trail.entries.some((e) => e.eventType === "x402_payment_verified"),
    ).toBe(true);
    expect(trail.chainValid).toBe(true);
    db.close();
  });
});

describe("public HTTP surface", () => {
  it("serves all Concordium routes end-to-end with zero secrets", async () => {
    const dir = tmpDir();
    const cfg = testCfg(dir);
    const db = openAuditDb(join(dir, "audit.sqlite"));
    seedVerdict(db, "top secret judge note");
    const mcp = mockMcp();

    const server = createServerApp({ cfg, db, mcpClient: mcp, port: 0 });
    await new Promise<void>((r) => server.once("listening", r));
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;
    try {
      // agent card: CORS + byte-exact sha256
      const cardRes = await fetch(`${base}/.well-known/agent-card.json`);
      expect(cardRes.status).toBe(200);
      expect(cardRes.headers.get("access-control-allow-origin")).toBe("*");
      const cardText = await cardRes.text();
      expect(cardText).toBe(getServedAgentCard(cfg).raw);
      expect(sha256Hex(cardText)).toBe(getServedAgentCard(cfg).sha256);
      expect(cardText).not.toMatch(/0x[a-fA-F0-9]{40}/);

      // public page gets the wallet CSP (esm.sh + wasm + chrome-extension)
      const concRes = await fetch(`${base}/concordium`);
      const html = await concRes.text();
      expect(html).toContain("Concordium");
      expect(html).toContain("audit");
      const concCsp = concRes.headers.get("content-security-policy") ?? "";
      expect(concCsp).toContain("https://esm.sh");
      expect(concCsp).toContain("'wasm-unsafe-eval'");
      expect(concCsp).toContain("chrome-extension:");

      // wallet action buttons are wired into the page
      for (const id of ["x402PayBtn", "x402ReplayBtn", "anchorBtn"]) {
        expect(html).toContain(`id="${id}"`);
      }

      // healthz
      expect((await fetch(`${base}/healthz`)).status).toBe(200);

      // status
      const status = (await (
        await fetch(`${base}/api/concordium/status`)
      ).json()) as Record<string, unknown>;
      expect(status.cardSha256).toBe(getServedAgentCard(cfg).sha256);
      expect(status.badgeCheck).toMatchObject({ badge_valid: true });

      // pin-payload: sign-ready tx + embedded CIS-8004 schema
      const pin = (await (
        await fetch(`${base}/api/concordium/pin-payload`)
      ).json()) as {
        ok: boolean;
        cardSha256: string;
        payload: Record<string, unknown>;
        schemaBase64: string;
      };
      expect(pin.ok).toBe(true);
      expect(pin.cardSha256).toBe(getServedAgentCard(cfg).sha256);
      expect(pin.payload.contract_address).toMatchObject({ index: 12802 });
      expect(pin.schemaBase64.length).toBeGreaterThan(1000);

      // audit trail
      const audit = (await (
        await fetch(`${base}/api/concordium/audit`)
      ).json()) as {
        chainValid: boolean;
        totalEntries: number;
      };
      expect(audit.chainValid).toBe(true);
      expect(audit.totalEntries).toBeGreaterThanOrEqual(1);
      expect(JSON.stringify(audit)).not.toContain("top secret judge note");

      // verify-badge
      const vb = (await (
        await fetch(`${base}/api/concordium/verify-badge?id=callerbadge99`)
      ).json()) as Record<string, unknown>;
      expect(vb.badge_valid).toBe(true);
      const vbBad = await fetch(`${base}/api/concordium/verify-badge?id=no!`);
      expect(vbBad.status).toBe(400);

      // x402: 402 challenge, then 200 with a verified payment
      const c402 = await fetch(`${base}/api/concordium/x402/evidence`);
      expect(c402.status).toBe(402);
      expect(c402.headers.get("x-payment-required")).toBeTruthy();
      const c200 = await fetch(`${base}/api/concordium/x402/evidence`, {
        headers: {
          "X-PAYMENT": xPaymentHeader({
            txHash: TX,
            payerAccount: PAYER,
            payerBadge: "callerbadge99",
          }),
        },
      });
      expect(c200.status).toBe(200);
      const paid = (await c200.json()) as { ok: boolean };
      expect(paid.ok).toBe(true);
    } finally {
      server.close();
      db.close();
    }
  });

  it("pin-payload 400s when the agent badge is unconfigured", async () => {
    const dir = tmpDir();
    const cfg = testCfg(dir);
    delete cfg.concordiumAgentBadge;
    const db = openAuditDb(":memory:");
    const server = createServerApp({ cfg, db, mcpClient: mockMcp(), port: 0 });
    await new Promise<void>((r) => server.once("listening", r));
    const port = (server.address() as AddressInfo).port;
    try {
      const res = await fetch(
        `http://127.0.0.1:${port}/api/concordium/pin-payload`,
      );
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe(
        "badge_not_configured",
      );
    } finally {
      server.close();
      db.close();
    }
  });
});

describe("strict x402 on-chain verification", () => {
  const fullTx = (
    cfg: ConcordiumConfig,
    over: Record<string, unknown> = {},
  ) => ({
    status: "finalized",
    outcome: "success",
    to: cfg.concordiumOwnerAccount,
    sender: PAYER,
    amount: "100000",
    ...over,
  });
  const pay = (
    cfg: ConcordiumConfig,
    db: Database.Database,
    txStatus: Record<string, unknown>,
  ) =>
    handleX402EvidenceRequest({
      reqHeader: xPaymentHeader({ txHash: TX, payerAccount: PAYER }),
      cfg,
      db,
      mcpClient: mockMcp({ checkTxStatus: async () => txStatus }),
      resourceUrl: "https://x.test/r",
    });

  it("402s with payment_failed on a non-success outcome", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    const r = await pay(cfg, db, fullTx(cfg, { outcome: "reject" }));
    expect(r.status).toBe(402);
    expect(r.body.error).toBe("payment_failed");
    expect(r.body.outcome).toBe("reject");
    db.close();
  });

  it("402s with payment_wrong_recipient when `to` is not the owner", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    const r = await pay(cfg, db, fullTx(cfg, { to: PAYER }));
    expect(r.status).toBe(402);
    expect(r.body.error).toBe("payment_wrong_recipient");
    expect(r.body.expected).toBe(cfg.concordiumOwnerAccount);
    expect(r.body.actual).toBe(PAYER);
    db.close();
  });

  it("402s with payment_sender_mismatch when tx sender differs", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    const r = await pay(
      cfg,
      db,
      fullTx(cfg, { sender: cfg.concordiumOwnerAccount }),
    );
    expect(r.status).toBe(402);
    expect(r.body.error).toBe("payment_sender_mismatch");
    db.close();
  });

  it("402s with payment_insufficient_amount on underpayment", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    const r = await pay(cfg, db, fullTx(cfg, { amount: "50000" }));
    expect(r.status).toBe(402);
    expect(r.body.error).toBe("payment_insufficient_amount");
    expect(r.body.requiredMicroCcd).toBe("100000");
    expect(r.body.actualMicroCcd).toBe("50000");
    db.close();
  });

  it("200s with explorerUrl on a fully verified wallet-proxy tx", async () => {
    const cfg = testCfg(tmpDir());
    const db = openAuditDb(":memory:");
    seedVerdict(db, "note");
    const r = await pay(cfg, db, fullTx(cfg));
    expect(r.status).toBe(200);
    const body = r.body as { receipt: { explorerUrl: string } };
    expect(body.receipt.explorerUrl).toBe(
      `https://ccdexplorer.io/testnet/transaction/${TX}`,
    );
    db.close();
  });
});

async function startConcordiumServer(
  dir: string,
  mcp: ConcordiumMcpClient,
  memoryDb = false,
) {
  const cfg = testCfg(dir);
  const db = openAuditDb(memoryDb ? ":memory:" : join(dir, "audit.sqlite"));
  const server = createServerApp({ cfg, db, mcpClient: mcp, port: 0 });
  await new Promise<void>((r) => server.once("listening", r));
  const port = (server.address() as AddressInfo).port;
  return { cfg, db, server, base: `http://127.0.0.1:${port}` };
}

const postAnchor = (base: string, body: unknown) =>
  fetch(`${base}/api/concordium/audit/anchor`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

describe("audit root anchor endpoint", () => {
  it("400s on invalid txHash / rootHash / anchoredBy", async () => {
    const { server, base, db } = await startConcordiumServer(
      tmpDir(),
      mockMcp(),
      true,
    );
    try {
      let res = await postAnchor(base, {
        txHash: "nope",
        rootHash: "ab".repeat(32),
        anchoredBy: PAYER,
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe(
        "invalid_txHash",
      );

      res = await postAnchor(base, {
        txHash: TX,
        rootHash: "nope",
        anchoredBy: PAYER,
      });
      expect(((await res.json()) as { error: string }).error).toBe(
        "invalid_rootHash",
      );

      res = await postAnchor(base, {
        txHash: TX,
        rootHash: "ab".repeat(32),
        anchoredBy: "!!!",
      });
      expect(((await res.json()) as { error: string }).error).toBe(
        "invalid_anchoredBy",
      );
    } finally {
      server.close();
      db.close();
    }
  });

  it("400s with unknown_audit_root when the hash is not in the chain", async () => {
    const { server, base, db } = await startConcordiumServer(
      tmpDir(),
      mockMcp(),
      true,
    );
    try {
      const res = await postAnchor(base, {
        txHash: TX,
        rootHash: "cd".repeat(32),
        anchoredBy: PAYER,
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe(
        "unknown_audit_root",
      );
    } finally {
      server.close();
      db.close();
    }
  });

  it("402s with anchor_tx_not_finalized while the tx is pending", async () => {
    const { server, base, db } = await startConcordiumServer(
      tmpDir(),
      mockMcp({ checkTxStatus: async () => ({ status: "received" }) }),
      true,
    );
    try {
      const entry = appendAuditEvent(db, {
        eventType: "sync",
        summary: "seed root",
        payload: {},
      });
      const res = await postAnchor(base, {
        txHash: TX,
        rootHash: entry.entryHash,
        anchoredBy: PAYER,
      });
      expect(res.status).toBe(402);
      expect(((await res.json()) as { error: string }).error).toBe(
        "anchor_tx_not_finalized",
      );
    } finally {
      server.close();
      db.close();
    }
  });

  it("records a verified anchor idempotently and exposes it via audit + status", async () => {
    const { server, base, db } = await startConcordiumServer(
      tmpDir(),
      mockMcp({
        checkTxStatus: async () => ({
          status: "finalized",
          outcome: "success",
          sender: PAYER,
        }),
      }),
      true,
    );
    try {
      const root = appendAuditEvent(db, {
        eventType: "sync",
        summary: "seed root",
        payload: {},
      }).entryHash;
      const body = {
        txHash: TX,
        rootHash: root,
        totalEntries: 1,
        anchoredBy: PAYER,
      };

      const res = await postAnchor(base, body);
      expect(res.status).toBe(200);
      const ok = (await res.json()) as { ok: boolean; explorerUrl: string };
      expect(ok.ok).toBe(true);
      expect(ok.explorerUrl).toBe(
        `https://ccdexplorer.io/testnet/transaction/${TX}`,
      );

      const before = getAuditTrail(db).totalEntries;
      const again = await postAnchor(base, body);
      expect(again.status).toBe(200);
      expect(getAuditTrail(db).totalEntries).toBe(before);

      const anchor = getLatestAuditEventByType(db, "audit_root_anchored");
      expect(anchor?.payload.anchoredRootHash).toBe(root);

      const audit = (await (
        await fetch(`${base}/api/concordium/audit`)
      ).json()) as {
        latestAnchor: { payload: { txHash: string } } | null;
      };
      expect(audit.latestAnchor?.payload.txHash).toBe(TX);

      const status = (await (
        await fetch(`${base}/api/concordium/status`)
      ).json()) as {
        latestAuditAnchor: { txHash: string; anchoredRootHash: string } | null;
        x402PriceMicroCcd: string;
        onChainProofs: { registerTxHash: string; setAgentUriTxHash: string } | null;
      };
      expect(status.latestAuditAnchor?.txHash).toBe(TX);
      expect(status.latestAuditAnchor?.anchoredRootHash).toBe(root);
      expect(status.x402PriceMicroCcd).toBe("100000");
      // this cfg uses the live Agent #1851 badge on testnet
      expect(status.onChainProofs?.registerTxHash).toBe(
        "57414fc6cb24428a8f74704489b7be4f3ad0fc9f9a6b6a40969a4988fc3cbd78",
      );
      expect(status.onChainProofs?.setAgentUriTxHash).toBe(
        "d5def80fc7bda21d242e30d88e0d18f76fc0aa8f85558999e4fcbb190fc7f23a",
      );
    } finally {
      server.close();
      db.close();
    }
  });
});

describe("counterparty trust policy", () => {
  it("returns ALLOW for a fully verified active agent", () => {
    const p = evaluateCounterpartyPolicy({
      badge_valid: true,
      on_chain: { status: "Active" },
      checks: { badge_present: true, hash_matches_on_chain: true },
    });
    expect(p.decision).toBe("ALLOW");
    expect(p.reasons).toContain("Active CIS-8004 agent");
  });

  it("returns REVIEW for an active agent with failing checks", () => {
    const p = evaluateCounterpartyPolicy({
      badge_valid: false,
      on_chain: { status: "Active" },
      checks: {
        badge_present: true,
        hash_matches_on_chain: false,
        badge_embedding: "extension",
      },
    });
    expect(p.decision).toBe("REVIEW");
    expect(p.reasons).toContain("hash_matches_on_chain");
    // non-boolean check fields are never reported as failures
    expect(p.reasons).not.toContain("badge_embedding");
  });

  it("returns BLOCK for a non-active or unknown agent", () => {
    expect(evaluateCounterpartyPolicy({ badge_valid: false }).decision).toBe(
      "BLOCK",
    );
  });

  it("renders object-shaped issues as readable reasons", () => {
    const p = evaluateCounterpartyPolicy({
      badge_valid: false,
      issues: [
        { code: "card_fetch_failed", message: "HTTP 502 fetching card" },
        { reason: "untrusted" },
        "plain string issue",
      ],
    });
    expect(p.decision).toBe("BLOCK");
    expect(p.reasons).toContain("card_fetch_failed: HTTP 502 fetching card");
    expect(p.reasons).toContain("untrusted");
    expect(p.reasons).toContain("plain string issue");
    expect(p.reasons.join(" ")).not.toContain("[object Object]");
  });

  it("returns ALLOW when an account lookup holds verified agents", () => {
    const p = evaluateCounterpartyPolicy({
      account: "3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy",
      agent_count: 1,
      summary: { valid: 1, invalid: 0 },
      agents: [
        {
          badge_valid: true,
          on_chain: { status: "Active" },
          checks: { badge_present: true, hash_matches_on_chain: true },
        },
      ],
    });
    expect(p.decision).toBe("ALLOW");
    expect(p.reasons[0]).toContain("1 verified CIS-8004 agent");
  });

  it("returns BLOCK when an account lookup finds no agents", () => {
    const p = evaluateCounterpartyPolicy({
      account: "3v1JUB1R1JLFtcKvHqD9QFqe2NXeBF53tp69FLPHYipTjNgLrV",
      agent_count: 0,
      agents: [],
    });
    expect(p.decision).toBe("BLOCK");
    expect(p.reasons[0]).toContain("No registered CIS-8004 agents");
  });

  it("attaches policy verdicts via /api/concordium/verify-badge", async () => {
    const mcp = mockMcp({
      checkBadge: async (id: string) => {
        if (id === "allowbadge01")
          return {
            badge_valid: true,
            on_chain: { status: "Active" },
            checks: { badge_present: true, hash_matches_on_chain: true },
          };
        if (id === "reviewbadge1")
          return {
            badge_valid: false,
            on_chain: { status: "Active" },
            checks: { badge_present: true, hash_matches_on_chain: false },
          };
        return { badge_valid: false };
      },
    });
    const { server, base, db } = await startConcordiumServer(
      tmpDir(),
      mcp,
      true,
    );
    try {
      for (const [id, decision] of [
        ["allowbadge01", "ALLOW"],
        ["reviewbadge1", "REVIEW"],
        ["blockbadge01", "BLOCK"],
      ] as const) {
        const v = (await (
          await fetch(
            `${base}/api/concordium/verify-badge?id=${id}`,
          )
        ).json()) as { policy: { decision: string } };
        expect(v.policy.decision).toBe(decision);
      }
    } finally {
      server.close();
      db.close();
    }
  });
});

describe("on-chain receipts in status", () => {
  it("grows onChainReceiptsCount as x402 payments and anchors are recorded", async () => {
    const { server, base, db } = await startConcordiumServer(
      tmpDir(),
      mockMcp(),
      true,
    );
    try {
      const s1 = (await (
        await fetch(`${base}/api/concordium/status`)
      ).json()) as {
        onChainReceipts: { kind: string; txHash: unknown }[];
        onChainReceiptsCount: number;
      };
      expect(Array.isArray(s1.onChainReceipts)).toBe(true);
      const n0 = s1.onChainReceiptsCount;
      expect(n0).toBe(s1.onChainReceipts.length);

      appendAuditEvent(db, {
        eventType: "x402_payment_verified",
        summary: "x402 payment verified",
        payload: { txHash: "aa".repeat(32) },
      });
      const s2 = (await (
        await fetch(`${base}/api/concordium/status`)
      ).json()) as { onChainReceiptsCount: number };
      expect(s2.onChainReceiptsCount).toBe(n0 + 1);

      appendAuditEvent(db, {
        eventType: "audit_root_anchored",
        summary: "audit root anchored",
        payload: { txHash: "bb".repeat(32) },
      });
      const s3 = (await (
        await fetch(`${base}/api/concordium/status`)
      ).json()) as {
        onChainReceipts: { kind: string }[];
        onChainReceiptsCount: number;
      };
      expect(s3.onChainReceiptsCount).toBe(n0 + 2);
      const kinds = s3.onChainReceipts.map((r) => r.kind);
      expect(kinds).toContain("x402_payment");
      expect(kinds).toContain("audit_anchor");
    } finally {
      server.close();
      db.close();
    }
  });
});
