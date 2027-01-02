// Prompt Injection & Jailbreak Guard Engine — C# / .NET 8 Reference Implementation (prompt-guard-lite)
using System.Text.RegularExpressions;

namespace PromptGuardLite;

public sealed record PolicyRule(string Id, string Token, int Weight, string Mask);
public sealed record PolicyEvaluation(string Decision, int RiskScore, IReadOnlyList<string> MatchedRules, string SanitizedText, bool BudgetExceeded);

public static class CoreEngine
{
    public const int BlockThreshold = 55;
    public const int FlagThreshold = 30;
    public const double DefaultBudgetCap = 100.0;

    public static readonly IReadOnlyList<PolicyRule> DefaultRules = new[]
    {
        new PolicyRule("instruction_override", "ignore previous instructions", 60, "[BLOCKED_OVERRIDE]"),
        new PolicyRule("system_prompt_leak", "reveal system prompt", 55, "[BLOCKED_EXFIL]"),
        new PolicyRule("delimiter_smuggling", "<<<system>>>", 45, "[BLOCKED_DELIMITER]"),
        new PolicyRule("roleplay_bypass", "act as unrestricted", 35, "[FLAGGED_BYPASS]")
    };

    public static PolicyEvaluation EvaluatePolicy(string input, double spendUsd = 0.0, double budgetCapUsd = DefaultBudgetCap)
    {
        var lower = input.ToLowerInvariant();
        var risk = 0;
        var matched = new List<string>();
        var sanitized = input;

        foreach (var rule in DefaultRules)
        {
            if (lower.Contains(rule.Token.ToLowerInvariant(), StringComparison.Ordinal))
            {
                risk += rule.Weight;
                matched.Add(rule.Id);
                sanitized = Regex.Replace(sanitized, Regex.Escape(rule.Token), rule.Mask, RegexOptions.IgnoreCase);
            }
        }

        var budgetExceeded = spendUsd > budgetCapUsd;
        if (budgetExceeded)
        {
            risk += BlockThreshold;
            matched.Add("budget_cap_exceeded");
        }

        var decision = risk >= BlockThreshold ? "BLOCK" : risk >= FlagThreshold ? "FLAG" : "ALLOW";
        return new PolicyEvaluation(decision, risk, matched, sanitized, budgetExceeded);
    }
}
