/**
 * Counterparty trust policy — distills a Concordium check-badge response
 * into a simple ALLOW / REVIEW / BLOCK verdict for agent-to-agent calls.
 */

export interface CounterpartyPolicy {
  decision: "ALLOW" | "REVIEW" | "BLOCK";
  reasons: string[];
}

export function evaluateCounterpartyPolicy(
  badgeCheck: Record<string, unknown>,
): CounterpartyPolicy {
  const onChain = badgeCheck.on_chain as Record<string, unknown> | undefined;
  const checks = badgeCheck.checks as Record<string, unknown> | undefined;
  const failedChecks = checks
    ? Object.entries(checks)
        .filter(([, v]) => v === false)
        .map(([k]) => k)
    : [];
  const issues = Array.isArray(badgeCheck.issues)
    ? (badgeCheck.issues as unknown[]).map(String)
    : [];

  if (
    badgeCheck.badge_valid === true &&
    onChain?.status === "Active" &&
    checks?.hash_matches_on_chain === true
  ) {
    return {
      decision: "ALLOW",
      reasons: [
        "Active CIS-8004 agent",
        "Verified by Concordium badge valid",
        "Agent Card SHA-256 matches on-chain anchor",
      ],
    };
  }
  if (onChain?.status === "Active" && checks?.badge_present === true) {
    const reasons = failedChecks.length
      ? failedChecks
      : issues.length
        ? issues
        : ["Some registry checks pending"];
    return { decision: "REVIEW", reasons };
  }
  const blockReasons = [...failedChecks, ...issues];
  return {
    decision: "BLOCK",
    reasons: blockReasons.length
      ? blockReasons
      : ["Agent failed Concordium trust checks"],
  };
}
