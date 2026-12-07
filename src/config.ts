/**
 * Standalone Concordium configuration — reads ONLY process.env.
 * Every value is public configuration; this agent needs no secrets.
 */
export interface ConcordiumConfig {
  port: number;
  dataDir: string;
  concordiumNetwork: "testnet" | "mainnet" | "devnet";
  concordiumMcpUrl: string;
  concordiumOwnerAccount?: string;
  concordiumAgentBadge?: string;
  concordiumAgentTokenId?: string;
  concordiumAgentUri: string;
  concordiumCardPath?: string;
  concordiumX402PriceMicroCcd: string;
  concordiumWalletProxyUrl: string;
}

let cached: ConcordiumConfig | undefined;

export function getConfig(): ConcordiumConfig {
  if (cached) return cached;
  const env = process.env;
  const n = env.CONCORDIUM_NETWORK;
  const network: ConcordiumConfig["concordiumNetwork"] =
    n === "mainnet" || n === "devnet" ? n : "testnet";

  cached = {
    port: Number(env.PORT ?? 3847),
    dataDir: env.DATA_DIR ?? "./data",
    concordiumNetwork: network,
    concordiumMcpUrl:
      env.CONCORDIUM_MCP_URL ?? "https://agent-registry-mcp.concordium.com",
    // Defaults match live testnet Agent #1851 (Creative Grace Studios).
    concordiumOwnerAccount:
      env.CONCORDIUM_OWNER_ACCOUNT ??
      "3sMinES7P6Vh87WbaaM3UgWVuMgQpiLTPyb1ntcF8nUfvPeBzy",
    concordiumAgentBadge:
      env.CONCORDIUM_AGENT_BADGE ?? "JyP9V11Lg7nmAr7pd1FjR",
    concordiumAgentTokenId: env.CONCORDIUM_AGENT_TOKEN_ID ?? "1851",
    concordiumAgentUri:
      env.CONCORDIUM_AGENT_URI ??
      "https://hackathon.creativegrace.tech/.well-known/agent-card.json",
    concordiumCardPath:
      env.CONCORDIUM_CARD_PATH ?? "./concordium-agent-card.json",
    concordiumX402PriceMicroCcd:
      env.CONCORDIUM_X402_PRICE_MICRO_CCD ?? "100000",
    concordiumWalletProxyUrl:
      env.CONCORDIUM_WALLET_PROXY_URL ??
      (network === "mainnet"
        ? "https://wallet-proxy.mainnet.concordium.software"
        : "https://wallet-proxy.testnet.concordium.com"),
  };
  return cached;
}

/** Test hook: reset the memoized config. */
export function resetConfigForTests(): void {
  cached = undefined;
}
