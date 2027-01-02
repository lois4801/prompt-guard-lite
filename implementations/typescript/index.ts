// Prompt Injection & Jailbreak Guard Engine — TypeScript Reference Implementation (prompt-guard-lite)

export interface PolicyRule {
  id: string;
  token: string;
  weight: number;
  mask: string;
}

export interface PolicyEvaluation {
  decision: "ALLOW" | "FLAG" | "BLOCK";
  riskScore: number;
  matchedRules: string[];
  sanitizedText: string;
  budgetExceeded: boolean;
}

export const DEFAULT_RULES: readonly PolicyRule[] = [
  {
    "id": "instruction_override",
    "token": "ignore previous instructions",
    "weight": 60,
    "mask": "[BLOCKED_OVERRIDE]"
  },
  {
    "id": "system_prompt_leak",
    "token": "reveal system prompt",
    "weight": 55,
    "mask": "[BLOCKED_EXFIL]"
  },
  {
    "id": "delimiter_smuggling",
    "token": "<<<system>>>",
    "weight": 45,
    "mask": "[BLOCKED_DELIMITER]"
  },
  {
    "id": "roleplay_bypass",
    "token": "act as unrestricted",
    "weight": 35,
    "mask": "[FLAGGED_BYPASS]"
  }
];

export const BLOCK_THRESHOLD = 55;
export const FLAG_THRESHOLD = 30;
export const DEFAULT_BUDGET_CAP = 100.0;

export function evaluatePolicy(
  input: string,
  spendUsd = 0,
  budgetCapUsd = DEFAULT_BUDGET_CAP,
  rules: readonly PolicyRule[] = DEFAULT_RULES,
): PolicyEvaluation {
  const lower = input.toLowerCase();
  let riskScore = 0;
  const matchedRules: string[] = [];
  let sanitizedText = input;

  for (const rule of rules) {
    if (lower.includes(rule.token.toLowerCase())) {
      riskScore += rule.weight;
      matchedRules.push(rule.id);
      sanitizedText = sanitizedText.split(rule.token).join(rule.mask);
      if (sanitizedText === input) {
        const idx = sanitizedText.toLowerCase().indexOf(rule.token.toLowerCase());
        if (idx >= 0) sanitizedText = sanitizedText.slice(0, idx) + rule.mask + sanitizedText.slice(idx + rule.token.length);
      }
    }
  }

  const budgetExceeded = spendUsd > budgetCapUsd;
  if (budgetExceeded) {
    riskScore += BLOCK_THRESHOLD;
    matchedRules.push("budget_cap_exceeded");
  }

  const decision: "ALLOW" | "FLAG" | "BLOCK" =
    riskScore >= BLOCK_THRESHOLD ? "BLOCK" : riskScore >= FLAG_THRESHOLD ? "FLAG" : "ALLOW";

  return { decision, riskScore, matchedRules, sanitizedText, budgetExceeded };
}
