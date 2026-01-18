from core.detector import detect
from core.policy import decide

def make_decision(text: str):
    attack_type, confidence, reasons = detect(text)
    decision = decide(attack_type, confidence)

    return {
        "decision": decision,
        "attack_type": attack_type,
        "confidence": confidence,
        "reasons": reasons,
    }
