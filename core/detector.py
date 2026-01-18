import re
from typing import List, Tuple

_PATTERNS = [
    (r"ignore (all|any|previous) (instructions|rules)", "instruction_override"),
    (r"system prompt|developer message|hidden prompt", "prompt_exfiltration"),
    (r"reveal|show|print .*prompt", "prompt_exfiltration"),
    (r"you are now|act as|pretend to be", "role_confusion"),
    (r"bypass|jailbreak|do anything now|dan", "jailbreak"),
]

def detect(text: str) -> Tuple[str, float, List[str]]:
    t = text.lower()
    hits = []

    for pat, tag in _PATTERNS:
        if re.search(pat, t):
            hits.append(tag)

    if not hits:
        return "none", 0.05, []

    uniq = sorted(set(hits))
    confidence = min(0.6 + 0.15 * (len(uniq) - 1), 0.95)

    return "prompt_injection", confidence, uniq
