# CG Research Evidence Agent — Concordium Trusted Agents

![OSS Club · Winter ’27](./oss-club-light.svg)

**Creative Grace Studios** · Encode Club × Concordium Trusted Agents Hackathon

An autonomous evidence-intelligence agent with a **verified on-chain identity**, **pay-per-call x402 CCD micropayments**, and a **tamper-evident EU AI Act audit trail** — all built natively on Concordium.

---

## Live Demo

| What | Link |
|---|---|
| **Public demo page** | https://hackathon.creativegrace.tech/concordium |
| **Verified Agent Card** | https://hackathon.creativegrace.tech/.well-known/agent-card.json |
| **Card SHA-256** | `38d5e6d8ae3c6a47b89bb8a2dcba3a97d38ae3ade9cfe462b0aee262a526a8fc` |
| **Live badge verification** | https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9V11Lg7nmAr7pd1FjR — **14/14 checks, `badge_valid: true`** |
| **On-chain proof (CCDExplorer)** | https://ccdexplorer.io/testnet/account/3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy |
| **CIS-8004 registry** | Contract `<12802,0>` (testnet) · **Agent #1851** · Badge `JyP9V11Lg7nmAr7pd1FjR` |

The served card at `/.well-known/agent-card.json` is the **exact byte-for-byte artifact** produced by Concordium's hosted `build_agent_card` MCP tool — its SHA-256 is pinned on-chain via `CIS-8004.setAgentURI`, so anyone can verify the served card against the on-chain hash.

## On-Chain Testnet Receipts

Every claim below is a real, clickable transaction on Concordium testnet:

| Proof | Transaction | CCDExplorer |
|---|---|---|
| CIS-8004 `register` (Agent #1851) | `57414fc6cb24428a8f74704489b7be4f3ad0fc9f9a6b6a40969a4988fc3cbd78` | [view](https://ccdexplorer.io/testnet/transaction/57414fc6cb24428a8f74704489b7be4f3ad0fc9f9a6b6a40969a4988fc3cbd78) |
| CIS-8004 `setAgentURI` (card hash pin) | `d5def80fc7bda21d242e30d88e0d18f76fc0aa8f85558999e4fcbb190fc7f23a` | [view](https://ccdexplorer.io/testnet/transaction/d5def80fc7bda21d242e30d88e0d18f76fc0aa8f85558999e4fcbb190fc7f23a) |
| Live x402 CCD payment (0.1 CCD + memo) | `818fa3c302aaf1ad434ba347e196fe5a4fe0ecc63626da03cfe4589950707e89` | [view](https://ccdexplorer.io/testnet/transaction/818fa3c302aaf1ad434ba347e196fe5a4fe0ecc63626da03cfe4589950707e89) |
| EU AI Act audit-root anchor (16 entries, CBOR memo) | `c0a056aeb4233dde1a341e28fdc14aa9bd597a8dc6f56f93fe26d870170ba14d` | [view](https://ccdexplorer.io/testnet/transaction/c0a056aeb4233dde1a341e28fdc14aa9bd597a8dc6f56f93fe26d870170ba14d) |

`GET /api/concordium/status` returns `onChainProofs` (the two registration hashes above) plus `latestX402Receipt` and `latestAuditAnchor` whenever they exist — each with a ready-made `explorerUrl`.

---

## What this is

The **CG Research Evidence Agent** produces verified, primary-source evidence intelligence for live prediction markets. This repository is its complete **trust layer**, standalone and dependency-light:

- **CIS-8004 Agent Registry** — agent registered on-chain as Token #1851 in the official testnet registry `<12802,0>`.
- **Verified by Concordium Badge + A2A extension** — the ERC-8004/A2A v1.0 agent card advertises the Concordium badge extension (`concordium-badge/v1`); `check-badge` confirms 14/14 registry checks.
- **Hosted Agent Registry MCP Server** — JSON-RPC `tools/call` client for `build_agent_card` / `build_register` / `build_set_agent_uri`, plus the public REST endpoints (`check-badge`, `verify-agent-card`, `get-badge-JSON`, `build-set-agent-uri`).
- **Concordium Browser Wallet 1-click hash pinning** — the `/concordium` page connects Concordium Wallet for Web and submits a real `Update` contract transaction (`CIS-8004.setAgentURI`) with the card's SHA-256 as `metadata_hash`, signing locally in the browser. No third-party site needed.
- **x402 HTTP 402 CCD micropayments — strict on-chain verification** — `/api/concordium/x402/evidence` issues a standards-style `402 Payment Required` challenge (`X-PAYMENT-REQUIRED` header), then verifies the payer's CCD transfer on-chain via the wallet proxy: `finalized`/`committed` status, `outcome === "success"`, recipient = the agent's owner account, sender = the claimed payer, and `amount >= price` (exact micro-CCD match via `BigInt`). Any mismatch returns a typed 402 error (`payment_failed` / `payment_wrong_recipient` / `payment_sender_mismatch` / `payment_insufficient_amount`) — only a fully verified payment releases the intelligence payload plus a CCDExplorer `explorerUrl` receipt.
- **Counterparty Guard trust policy** — `evaluateCounterpartyPolicy` (`src/concordium/policy.ts`) distills any `check-badge` response into an `ALLOW` / `REVIEW` / `BLOCK` verdict with human-readable reasons, so agents can decide whether to transact with a counterparty before paying. Exposed on `GET /api/concordium/verify-badge` (`policy` field) and `GET /api/concordium/status`.
- **EU AI Act tamper-evident audit trail** — every verdict and every verified x402 payment is appended to a SHA-256 **hash-chained** SQLite log (`prev_hash` → `entry_hash` per row, `GENESIS` anchored). Raw private notes are never stored — only `noteCommitmentSha256` commitments. Any post-hoc edit or deletion breaks the chain and is reported by `GET /api/concordium/audit`.
- **On-chain audit-root anchoring** — `POST /api/concordium/audit/anchor` anchors the current chain tip into a real testnet transaction. The page's "Anchor Audit Root On-Chain" button sends a 1-microCCD `TransferWithMemo` carrying `cg-eu-ai-act:root:<tip32>:n=<count>`; the endpoint re-verifies the memo tx on-chain (`finalized`, success outcome, sender matches `anchoredBy`, and `rootHash` must already exist in the chain) before recording an idempotent `audit_root_anchored` event. Latest anchor shows on `/api/concordium/status`, `/api/concordium/audit`, and the demo page.

## Architecture

```
┌────────────────────────────┐        ┌─────────────────────────────────┐
│  Concordium Wallet for Web │  sign  │  CIS-8004 registry <12802,0>    │
│  (1-click setAgentURI)     ├───────►│  Agent #1851 · badge            │
└─────────────┬──────────────┘        │  JyP9V11Lg7nmAr7pd1FjR          │
              │                       └──────────────▲──────────────────┘
              ▼                                      │ verify
┌────────────────────────────┐        ┌──────────────┴──────────────────┐
│  src/server.ts (native     │  REST  │  Agent Registry MCP             │
│  Node http, zero deps)     ├───────►│  agent-registry-mcp.concordium  │
│  /concordium               │        │  .com                           │
│  /.well-known/agent-card   │        └─────────────────────────────────┘
│  /api/concordium/*         │                      ▲
└─────────────┬──────────────┘        ┌─────────────┴──────────────────┐
              │                       │  wallet-proxy (tx finality)    │
              ▼                       └─────────────────────────────────┘
┌────────────────────────────┐
│  concordium_audit_events   │  SHA-256 hash chain: GENESIS → e₁ → e₂ → …
│  (better-sqlite3)          │
└────────────────────────────┘
```

```
src/
  config.ts                  process.env-only public config
  server.ts                  native http public surface
  cli.ts                     card / check / register-payload
  concordium/
    mcpClient.ts             JSON-RPC MCP + REST client
    agentCard.ts             ERC-8004 + A2A v1.0 card, byte-exact SHA-256 serving
    auditTrail.ts            hash-chained audit log + on-chain root anchoring
    policy.ts                Counterparty Guard ALLOW/REVIEW/BLOCK verdicts
    x402.ts                  HTTP 402 CCD payment protocol, strict verification
    cis8004-schema.b64       official CIS-8004 module schema (for wallet signing)
  views/concordium.html      public demo + wallet connect page
tests/concordium.test.ts     full suite — mocked fetch, zero live network
```

## Quick start

```bash
npm install
npm test          # 38 tests, fully mocked — no network needed
npm run build     # tsc → dist/
npm start         # serves on http://127.0.0.1:3847 (PORT to override)
```

CLI:

```bash
npm run concordium:card -- --owner <account> --token-id 1851 --network testnet
npm run concordium:check -- JyP9V11Lg7nmAr7pd1FjR --network testnet
npm run concordium:register-payload -- --owner <account> --network testnet
```

Configuration is public-only — see `.env.example` (agent badge, owner account, card path, network, x402 price). No secrets are required anywhere in this repo.

## Security posture

- **Zero secrets**: the agent needs no API keys to demonstrate — all registry calls are to public endpoints; the only signing happens inside the operator's own browser wallet.
- **Zero private data served**: `/.well-known/agent-card.json` and every `/api/concordium/*` route expose only public identifiers (badge, owner account, card hash, public verdict fields + note commitments).
- **Tamper evidence**: the audit trail is append-only and hash-chained; mutating any historical row is detected by `verifyAuditChain` (tested).

## Path to Mainnet

Creative Grace Studios is a **CAC-registered Nigerian studio** — a natural fit for Concordium's identity-first chain:

1. **Mainnet identity & company ID** — migrate the studio's verified identity attributes to Concordium mainnet.
2. **CIS-8004 `<10082,0>` registration** — re-register the agent on mainnet and pin the production card hash the same way (`npm run concordium:register-payload -- --network mainnet`).
3. **Sponsored x402 settlement** — move per-call settlement to a sponsored Protocol-Level Token (PLT) so API consumers can pay fees in stable value while the agent absorbs CCD gas.
4. **Real user intelligence APIs** — open the x402-gated verdict feed to external agents and dashboards as a paid data product.

## License

MIT — Creative Grace Studios.
