SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

def summarize(findings):
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1

    # Weighted capped score: intentionally simple and explainable.
    raw = sum(f.score for f in findings if f.severity != "INFO")
    score = min(10.0, round(raw / 4.0, 1))

    if counts["CRITICAL"]:
        rating = "CRITICAL"
    elif counts["HIGH"]:
        rating = "HIGH"
    elif counts["MEDIUM"]:
        rating = "MEDIUM"
    elif counts["LOW"]:
        rating = "LOW"
    else:
        rating = "INFO"

    return {"score": score, "rating": rating, "counts": counts}
