/* Prompt Injection & Jailbreak Guard Engine — C11 Reference Implementation (prompt-guard-lite) */
#include <ctype.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    const char *token;
    int weight;
} PolicyRule;

typedef struct {
    int decision; /* 0=ALLOW, 1=FLAG, 2=BLOCK */
    int risk_score;
    int matched_count;
    int budget_exceeded;
} PolicyResult;

static int contains_icase(const char *haystack, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return 1;
    for (size_t i = 0; haystack[i] != 0; i++) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] != 0 &&
               tolower((unsigned char)haystack[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

PolicyResult evaluate_policy(const char *input, double spend_usd, double budget_cap_usd) {
    static const PolicyRule rules[] = {
    {"ignore previous instructions", 60},
    {"reveal system prompt", 55},
    {"<<<system>>>", 45},
    {"act as unrestricted", 35},
    };
    const int block_threshold = 55;
    const int flag_threshold = 30;

    PolicyResult res = {0, 0, 0, 0};
    size_t nrules = sizeof(rules) / sizeof(rules[0]);
    for (size_t i = 0; i < nrules; i++) {
        if (contains_icase(input, rules[i].token)) {
            res.risk_score += rules[i].weight;
            res.matched_count += 1;
        }
    }
    if (spend_usd > budget_cap_usd) {
        res.budget_exceeded = 1;
        res.risk_score += block_threshold;
        res.matched_count += 1;
    }
    if (res.risk_score >= block_threshold) res.decision = 2;
    else if (res.risk_score >= flag_threshold) res.decision = 1;
    else res.decision = 0;
    return res;
}
