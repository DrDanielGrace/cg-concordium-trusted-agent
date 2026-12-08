/**
 * cg-concordium-trusted-agent — public Concordium Trusted Agents surface.
 * Native Node http (no Express). All routes are public and leak ZERO secrets.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type Database from "better-sqlite3";
import { getConfig, type ConcordiumConfig } from "./config.js";
import {
  CONCORDIUM_CONTRACTS,
  ConcordiumMcpClient,
} from "./concordium/mcpClient.js";
import {
  getServedAgentCard,
  AGENT_NAME,
  OPERATOR_ORG,
} from "./concordium/agentCard.js";
import {
  getAuditTrail,
  getLatestAuditEventByType,
  getRecentOnChainAuditEvents,
  openAuditDb,
  verifyAndRecordAuditAnchor,
} from "./concordium/auditTrail.js";
import { evaluateCounterpartyPolicy } from "./concordium/policy.js";
import {
  handleX402EvidenceRequest,
  verifyX402ReceiptProof,
} from "./concordium/x402.js";

const DIR = dirname(fileURLToPath(import.meta.url));
// Running via tsx: DIR = src/ ; compiled: DIR = dist/src/
const SRC = [DIR, join(DIR, "..", "..", "src")].find((p) =>
  existsSync(join(p, "views", "concordium.html")),
)!;
const VIEWS = join(SRC, "views");
const SCHEMA_B64_PATH = join(SRC, "concordium", "cis8004-schema.b64");

const SEC_HEADERS: Record<string, string> = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
};

// Page-scoped CSP for the wallet flow: allows the dynamic ES-module import of
// Concordium's Web SDK (esm.sh), WASM schema serialization, and the browser
// wallet extension injecting window.concordium.
const WALLET_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://esm.sh chrome-extension:; connect-src 'self' https://esm.sh; style-src 'self' 'unsafe-inline'; img-src 'self' data:";

interface Ctx {
  cfg: ConcordiumConfig;
  db: Database.Database;
  mcpClient: ConcordiumMcpClient;
}

function send(
  res: ServerResponse,
  code: number,
  body: string | Buffer,
  type = "text/html; charset=utf-8",
  extra: Record<string, string> = {},
) {
  res.writeHead(code, { "Content-Type": type, ...SEC_HEADERS, ...extra });
  res.end(body);
}
const sendJson = (
  res: ServerResponse,
  code: number,
  obj: unknown,
  extra?: Record<string, string>,
) => send(res, code, JSON.stringify(obj), "application/json; charset=utf-8", extra);

function readBody(req: IncomingMessage, limit = 64_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c: Buffer) => {
      data += c.toString("utf8");
      if (data.length > limit) {
        reject(new Error("body_too_large"));
        req.destroy();
      }
    });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

function resourceUrl(cfg: ConcordiumConfig): string {
  try {
    return `${new URL(cfg.concordiumAgentUri).origin}/api/concordium/x402/evidence`;
  } catch {
    return "https://hackathon.creativegrace.tech/api/concordium/x402/evidence";
  }
}

async function route(
  req: IncomingMessage,
  res: ServerResponse,
  ctx: Ctx,
): Promise<void> {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;

  if (req.method === "GET" && (path === "/" || path === "/concordium")) {
    return send(res, 200, readFileSync(join(VIEWS, "concordium.html")), "text/html; charset=utf-8", {
      "Content-Security-Policy": WALLET_CSP,
    });
  }
  if (
    req.method === "GET" &&
    (path === "/.well-known/agent-card.json" ||
      path === "/concordium/agent-card.json")
  ) {
    const card = getServedAgentCard(ctx.cfg);
    return send(res, 200, card.raw, "application/json; charset=utf-8", {
      "Access-Control-Allow-Origin": "*",
    });
  }
  if (req.method === "GET" && (path === "/healthz" || path === "/health")) {
    return sendJson(res, 200, { ok: true });
  }
  if (req.method === "GET" && path === "/api/concordium/status") {
    const card = getServedAgentCard(ctx.cfg);
    const contracts =
      CONCORDIUM_CONTRACTS[ctx.cfg.concordiumNetwork] ??
      CONCORDIUM_CONTRACTS.testnet;
    let badgeCheck: Record<string, unknown> | null = null;
    let liveCheckError: string | null = null;
    if (ctx.cfg.concordiumAgentBadge) {
      try {
        badgeCheck = await ctx.mcpClient.checkBadge(
          ctx.cfg.concordiumAgentBadge,
          ctx.cfg.concordiumNetwork,
        );
      } catch (err) {
        liveCheckError = err instanceof Error ? err.message : String(err);
      }
    }
    const latestX402 = getLatestAuditEventByType(
      ctx.db,
      "x402_payment_verified",
    );
    const latestAnchor = getLatestAuditEventByType(
      ctx.db,
      "audit_root_anchored",
    );
    const ccdExplorerTx = (hash: unknown) =>
      `https://ccdexplorer.io/${ctx.cfg.concordiumNetwork}/transaction/${hash}`;
    const onChainProofs =
      ctx.cfg.concordiumAgentBadge === "JyP9V11Lg7nmAr7pd1FjR" &&
      ctx.cfg.concordiumNetwork === "testnet"
        ? {
            registerTxHash:
              "57414fc6cb24428a8f74704489b7be4f3ad0fc9f9a6b6a40969a4988fc3cbd78",
            setAgentUriTxHash:
              "d5def80fc7bda21d242e30d88e0d18f76fc0aa8f85558999e4fcbb190fc7f23a",
          }
        : null;
    const onChainReceipts: {
      id?: number;
      kind: "register" | "setAgentURI" | "x402_payment" | "audit_anchor";
      label: string;
      txHash: unknown;
      explorerUrl: string;
      createdAt: string | null;
      amountMicroCcd?: string | null;
      payerAccount?: string | null;
      challengeId?: string | null;
      anchoredRootHash?: string | null;
    }[] = [];
    // Newest first: live audit events lead, static register/setAgentURI last.
    for (const ev of getRecentOnChainAuditEvents(ctx.db, 25)) {
      const tx = ev.payload.txHash;
      onChainReceipts.push({
        id: ev.id,
        kind:
          ev.eventType === "x402_payment_verified"
            ? "x402_payment"
            : "audit_anchor",
        label:
          ev.eventType === "x402_payment_verified"
            ? "Live x402 Payment"
            : "EU AI Act Audit Anchor",
        txHash: tx ?? null,
        explorerUrl:
          (ev.payload.explorerUrl as string | undefined) ??
          (tx ? ccdExplorerTx(tx) : ""),
        createdAt: ev.createdAt ?? null,
        amountMicroCcd: (ev.payload.amountMicroCcd as string | null) ?? null,
        payerAccount:
          (ev.payload.payerAccount as string | null) ??
          (ev.payload.anchoredBy as string | null) ??
          null,
        challengeId: (ev.payload.challengeId as string | null) ?? null,
        anchoredRootHash:
          (ev.payload.anchoredRootHash as string | null) ?? null,
      });
    }
    if (onChainProofs) {
      onChainReceipts.push(
        {
          kind: "setAgentURI",
          label: "SetAgentURI Hash Pin",
          txHash: onChainProofs.setAgentUriTxHash,
          explorerUrl: ccdExplorerTx(onChainProofs.setAgentUriTxHash),
          createdAt: "2026-12-07T00:49:49.033Z",
        },
        {
          kind: "register",
          label: "CIS-8004 Register",
          txHash: onChainProofs.registerTxHash,
          explorerUrl: ccdExplorerTx(onChainProofs.registerTxHash),
          createdAt: "2026-12-07T00:02:53.033Z",
        },
      );
    }
    return sendJson(res, 200, {
      ok: true,
      network: ctx.cfg.concordiumNetwork,
      contracts,
      agentUri: ctx.cfg.concordiumAgentUri,
      cardSha256: card.sha256,
      cardSource: card.source,
      ownerAccount: ctx.cfg.concordiumOwnerAccount ?? null,
      badge: ctx.cfg.concordiumAgentBadge ?? null,
      tokenId: ctx.cfg.concordiumAgentTokenId ?? null,
      explorerUrl: contracts.explorerBase,
      verifyUrl: ctx.cfg.concordiumAgentBadge
        ? `${ctx.cfg.concordiumMcpUrl}/v1/check-badge/${ctx.cfg.concordiumAgentBadge}`
        : `${ctx.cfg.concordiumMcpUrl}/v1/check-badge`,
      badgeCheck,
      liveCheckError,
      x402PriceMicroCcd: ctx.cfg.concordiumX402PriceMicroCcd,
      policy: badgeCheck ? evaluateCounterpartyPolicy(badgeCheck) : null,
      onChainProofs,
      onChainReceipts,
      onChainReceiptsCount: onChainReceipts.length,
      latestX402Receipt: latestX402
        ? {
            txHash: latestX402.payload.txHash ?? null,
            payerAccount: latestX402.payload.payerAccount ?? null,
            payerBadge: latestX402.payload.payerBadge ?? null,
            amountMicroCcd: latestX402.payload.amountMicroCcd ?? null,
            createdAt: latestX402.createdAt,
            explorerUrl:
              latestX402.payload.explorerUrl ??
              ccdExplorerTx(latestX402.payload.txHash),
          }
        : null,
      latestAuditAnchor: latestAnchor
        ? {
            txHash: latestAnchor.payload.txHash ?? null,
            anchoredRootHash: latestAnchor.payload.anchoredRootHash ?? null,
            anchoredEntries: latestAnchor.payload.anchoredEntries ?? null,
            anchoredBy: latestAnchor.payload.anchoredBy ?? null,
            createdAt: latestAnchor.createdAt,
            explorerUrl:
              latestAnchor.payload.explorerUrl ??
              ccdExplorerTx(latestAnchor.payload.txHash),
          }
        : null,
    });
  }
  if (req.method === "GET" && path === "/api/concordium/pin-payload") {
    if (!ctx.cfg.concordiumAgentBadge || !ctx.cfg.concordiumOwnerAccount) {
      return sendJson(res, 400, { error: "badge_not_configured" });
    }
    try {
      const card = getServedAgentCard(ctx.cfg);
      const payload = await ctx.mcpClient.buildSetAgentUriRest(
        ctx.cfg.concordiumAgentBadge,
        {
          metadataHashHex: card.sha256,
          sender: ctx.cfg.concordiumOwnerAccount,
          network: ctx.cfg.concordiumNetwork,
        },
      );
      const schemaBase64 = readFileSync(SCHEMA_B64_PATH, "utf8").trim();
      return sendJson(res, 200, {
        ok: true,
        network: ctx.cfg.concordiumNetwork,
        badge: ctx.cfg.concordiumAgentBadge,
        ownerAccount: ctx.cfg.concordiumOwnerAccount,
        cardSha256: card.sha256,
        agentUri: ctx.cfg.concordiumAgentUri,
        payload,
        schemaBase64,
      });
    } catch (err) {
      return sendJson(res, 502, {
        error: "registry_unreachable",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }
  if (req.method === "GET" && path === "/api/concordium/verify-badge") {
    const id = url.searchParams.get("id") ?? "";
    const network = url.searchParams.get("network") ?? undefined;
    if (!/^[A-Za-z0-9]{10,128}$/.test(id)) {
      return sendJson(res, 400, {
        error: "invalid_id",
        message: "id must be 10-128 alphanumeric characters",
      });
    }
    if (
      network !== undefined &&
      !["testnet", "mainnet", "devnet"].includes(network)
    ) {
      return sendJson(res, 400, { error: "invalid_network" });
    }
    try {
      const result = await ctx.mcpClient.checkBadge(id, network);
      return sendJson(res, 200, {
        ...result,
        policy: evaluateCounterpartyPolicy(result),
      });
    } catch (err) {
      return sendJson(res, 502, {
        error: "registry_unreachable",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }
  if (req.method === "GET" && path === "/api/concordium/audit") {
    return sendJson(res, 200, {
      ...getAuditTrail(ctx.db, 50),
      latestAnchor: getLatestAuditEventByType(ctx.db, "audit_root_anchored"),
    });
  }
  if (req.method === "GET" && path === "/api/concordium/audit/export") {
    const trail = getAuditTrail(ctx.db, 200);
    const latestAnchor = getLatestAuditEventByType(
      ctx.db,
      "audit_root_anchored",
    );
    const card = getServedAgentCard(ctx.cfg);
    const contracts =
      CONCORDIUM_CONTRACTS[ctx.cfg.concordiumNetwork] ??
      CONCORDIUM_CONTRACTS.testnet;
    return sendJson(
      res,
      200,
      {
        standard: "EU AI Act Article 12 · Hash-Chained Audit Proof Bundle",
        exportedAt: new Date().toISOString(),
        agent: {
          name: AGENT_NAME,
          operator: OPERATOR_ORG,
          badge: ctx.cfg.concordiumAgentBadge ?? null,
          tokenId: ctx.cfg.concordiumAgentTokenId ?? null,
          network: ctx.cfg.concordiumNetwork,
          agentCardUri: ctx.cfg.concordiumAgentUri,
          agentCardSha256: card.sha256,
          ownerAccount: ctx.cfg.concordiumOwnerAccount ?? null,
          contracts,
        },
        chain: {
          valid: trail.chainValid,
          brokenAtId: trail.brokenAtId,
          totalEntries: trail.totalEntries,
          latestHash: trail.latestHash,
          latestAnchor,
        },
        verificationFormula:
          "SHA-256(prevHash + '|' + createdAt + '|' + eventType + '|' + JSON.stringify(payload)) from GENESIS in ascending id order",
        entries: trail.entries,
      },
      {
        "Content-Disposition":
          'attachment; filename="cg-eu-ai-act-audit-proof.json"',
        "Cache-Control": "no-store",
      },
    );
  }
  if (req.method === "POST" && path === "/api/concordium/audit/anchor") {
    let body: Record<string, unknown>;
    try {
      body = JSON.parse((await readBody(req, 16_000)) || "{}") as Record<
        string,
        unknown
      >;
    } catch {
      return sendJson(res, 400, { error: "invalid_json" });
    }
    const result = await verifyAndRecordAuditAnchor({
      db: ctx.db,
      cfg: ctx.cfg,
      mcpClient: ctx.mcpClient,
      body,
    });
    return sendJson(res, result.status, result.body);
  }
  if (req.method === "GET" && path === "/api/concordium/x402/evidence") {
    const xPayment = req.headers["x-payment"];
    const result = await handleX402EvidenceRequest({
      reqHeader: Array.isArray(xPayment) ? xPayment[0] : xPayment,
      cfg: ctx.cfg,
      db: ctx.db,
      mcpClient: ctx.mcpClient,
      resourceUrl: resourceUrl(ctx.cfg),
    });
    return sendJson(res, result.status, result.body, result.headers);
  }
  if (req.method === "GET" && path === "/api/concordium/x402/verify-receipt") {
    const result = await verifyX402ReceiptProof({
      txHash: url.searchParams.get("txHash") ?? "",
      cfg: ctx.cfg,
      db: ctx.db,
      mcpClient: ctx.mcpClient,
    });
    return sendJson(res, result.status, result.body);
  }

  send(res, 404, "Not found", "text/plain");
}

export function createServerApp(
  opts: {
    cfg?: ConcordiumConfig;
    db?: Database.Database;
    mcpClient?: ConcordiumMcpClient;
    port?: number;
    host?: string;
  } = {},
) {
  const cfg = opts.cfg ?? getConfig();
  const db = opts.db ?? openAuditDb(join(cfg.dataDir, "audit.sqlite"));
  const mcpClient =
    opts.mcpClient ??
    new ConcordiumMcpClient({
      mcpUrl: cfg.concordiumMcpUrl,
      walletProxyUrl: cfg.concordiumWalletProxyUrl,
    });
  const server = createServer((req, res) => {
    route(req, res, { cfg, db, mcpClient }).catch((err) => {
      console.error(`[web] ${req.method} ${req.url}:`, err);
      if (!res.headersSent) sendJson(res, 500, { error: "internal" });
      else res.end();
    });
  });
  const port = opts.port ?? cfg.port;
  server.listen(port, opts.host ?? "127.0.0.1", () => {
    const addr = server.address();
    const p = typeof addr === "object" && addr ? addr.port : port;
    console.log(`[web] cg-concordium-trusted-agent listening on http://127.0.0.1:${p}`);
  });
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  createServerApp();
}
