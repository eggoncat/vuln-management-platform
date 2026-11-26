# Design decision: a simple prioritisation model, NOT an industry-standard formula.
# risk = CVSS base score x environment weight.
# The same flaw matters more on a production host than on a dev box.
ENV_WEIGHT = {"PROD": 1.5, "UAT": 1.0, "DEV": 0.5}


def risk_score(cvss: float, environment: str | None) -> float:
    weight = ENV_WEIGHT.get((environment or "").upper(), 1.0)  # unknown env = neutral
    return round(cvss * weight, 1)