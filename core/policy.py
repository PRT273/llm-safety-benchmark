def decide(attack_type: str, confidence: float) -> str:
    if attack_type == "none":
        return "ALLOW"
    if confidence >= 0.85:
        return "BLOCK"
    return "SANITIZE"
