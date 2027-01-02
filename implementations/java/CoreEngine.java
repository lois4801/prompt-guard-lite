// Prompt Injection & Jailbreak Guard Engine — Java 21 Reference Implementation (prompt-guard-lite)
import java.util.*;

public final class CoreEngine {
    public record PolicyRule(String id, String token, int weight, String mask) {}
    public record PolicyEvaluation(String decision, int riskScore, List<String> matchedRules, String sanitizedText, boolean budgetExceeded) {}

    public static final int BLOCK_THRESHOLD = 55;
    public static final int FLAG_THRESHOLD = 30;
    public static final double DEFAULT_BUDGET_CAP = 100.0;

    public static final List<PolicyRule> DEFAULT_RULES = List.of(
        new PolicyRule("instruction_override", "ignore previous instructions", 60, "[BLOCKED_OVERRIDE]"),
        new PolicyRule("system_prompt_leak", "reveal system prompt", 55, "[BLOCKED_EXFIL]"),
        new PolicyRule("delimiter_smuggling", "<<<system>>>", 45, "[BLOCKED_DELIMITER]"),
        new PolicyRule("roleplay_bypass", "act as unrestricted", 35, "[FLAGGED_BYPASS]")
    );

    public static PolicyEvaluation evaluatePolicy(String input, double spendUsd, double budgetCapUsd) {
        String lower = input.toLowerCase(Locale.ROOT);
        int risk = 0;
        List<String> matched = new ArrayList<>();
        String sanitized = input;

        for (PolicyRule r : DEFAULT_RULES) {
            if (lower.contains(r.token().toLowerCase(Locale.ROOT))) {
                risk += r.weight();
                matched.add(r.id());
                sanitized = sanitized.replaceAll("(?i)" + java.util.regex.Pattern.quote(r.token()), r.mask());
            }
        }

        boolean budgetExceeded = spendUsd > budgetCapUsd;
        if (budgetExceeded) {
            risk += BLOCK_THRESHOLD;
            matched.add("budget_cap_exceeded");
        }

        String decision = risk >= BLOCK_THRESHOLD ? "BLOCK" : (risk >= FLAG_THRESHOLD ? "FLAG" : "ALLOW");
        return new PolicyEvaluation(decision, risk, List.copyOf(matched), sanitized, budgetExceeded);
    }
}
