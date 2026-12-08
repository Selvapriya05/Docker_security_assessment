# scanner/risk_engine.py
# Calculates security score and risk level based on security check findings.

# Points deducted per severity level - easy to modify
DEDUCTIONS = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}

# Score thresholds for risk classification
RISK_LEVELS = [
    (90, "SECURE"),
    (75, "LOW RISK"),
    (50, "MEDIUM RISK"),
    (25, "HIGH RISK"),
    (0,  "CRITICAL RISK"),
]


def calculate_score(findings: list) -> dict:
    """
    Takes a list of security check result dicts.
    Returns a dict with 'score' and 'risk_level'.
    Only FAIL findings deduct points; PASS and WARNING do not.
    """
    score = 100

    for finding in findings:
        if finding.get("status") == "FAIL":
            severity = finding.get("severity", "").upper()
            score -= DEDUCTIONS.get(severity, 0)

    # Score never goes below 0
    score = max(score, 0)

    risk_level = "CRITICAL RISK"
    for threshold, label in RISK_LEVELS:
        if score >= threshold:
            risk_level = label
            break

    return {"score": score, "risk_level": risk_level}
