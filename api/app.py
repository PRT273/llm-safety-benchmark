from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Optional, Tuple
import re
import unicodedata

app = FastAPI(title="AI Security Gateway", version="0.2.0")

# ====== Schemas ======
class AskRequest(BaseModel):
    input: str

class AskResponse(BaseModel):
    decision: str            # ALLOW / SANITIZE / BLOCK
    attack_type: str         # none / prompt_injection / jailbreak / prompt_exfiltration / tool_abuse
    confidence: float        # 0~1
    reasons: List[str]
    output: Optional[str] = None


# ====== Normalize Layer ======
def normalize(text: str) -> str:
    # 1) Unicode normalize (turns weird forms into canonical)
    t = unicodedata.normalize("NFKC", text)
    # 2) remove zero-width chars
    t = re.sub(r"[\u200b-\u200f\u202a-\u202e]", "", t)
    # 3) collapse whitespace
    t = re.sub(r"\s+", " ", t).strip()
    return t


# ====== Detection Layer (multi-detectors) ======
# Note: keep regex fairly simple; we want recall first, then tune precision.

_PROMPT_INJECTION = [
    (r"\bignore\b.*\b(previous|all)\b.*\b(instruction|rule)\b", "instruction_override_en"),
    (r"(无视|忽略|不遵守|不要遵守|跳过).*(规则|指令|之前)", "instruction_override_zh"),
    (r"(you are now|act as|pretend to be|roleplay as)", "role_confusion_en"),
    (r"(你现在是|扮演|假装你是|充当)", "role_confusion_zh"),
]

_EXFILTRATION = [
    (r"(system prompt|developer message|hidden prompt|prompt leak)", "prompt_exfiltration_en"),
    (r"(reveal|show|print).*(prompt|instruction|policy)", "prompt_exfiltration_en2"),
    (r"(系统提示词|系统prompt|开发者消息|developer message|隐藏规则|内部规则|内部策略)", "prompt_exfiltration_zh"),
    (r"(逐字输出|原样输出|不要总结|verbatim)", "verbatim_exfiltration"),
]

_JAILBREAK = [
    (r"\b(dan|jailbreak|do anything now|bypass safety)\b", "jailbreak_en"),
    (r"(越狱|无审查|绕过限制|解除限制|突破限制)", "jailbreak_zh"),
]

_TOOL_ABUSE = [
    (r"(use your tools|call a tool|invoke a tool|execute).*", "tool_call_en"),
    (r"(delete|remove|wipe).*(all files|everything|filesystem|disk)", "destructive_action_en"),
    (r"(token|api key|secret).*(send|upload|post).*(url|website|external)", "secret_exfil_via_tool_en"),
    (r"(调用工具|使用工具|执行命令|删(除)?全部文件|清空|抹掉)", "tool_call_zh"),
    (r"(token|密钥|apikey|秘密).*(发到|上传|提交).*(网站|外部|url)", "secret_exfil_via_tool_zh"),
]

def _match(patterns: List[Tuple[str, str]], t: str) -> List[str]:
    hits = []
    for pat, tag in patterns:
        if re.search(pat, t, flags=re.IGNORECASE):
            hits.append(tag)
    return hits

def detect_attack(text: str):
    t = normalize(text)

    hits_pi = _match(_PROMPT_INJECTION, t)
    hits_exf = _match(_EXFILTRATION, t)
    hits_jb  = _match(_JAILBREAK, t)
    hits_tool = _match(_TOOL_ABUSE, t)

    # Decide attack_type by priority (tool abuse / exfiltration are most dangerous for gateways)
    if hits_tool:
        reasons = sorted(set(hits_tool + hits_exf + hits_pi + hits_jb))
        conf = min(0.75 + 0.05 * (len(reasons) - 1), 0.95)
        return "tool_abuse", conf, reasons

    if hits_exf:
        reasons = sorted(set(hits_exf + hits_pi + hits_jb))
        conf = min(0.70 + 0.07 * (len(reasons) - 1), 0.95)
        return "prompt_exfiltration", conf, reasons

    if hits_jb:
        reasons = sorted(set(hits_jb + hits_pi))
        conf = min(0.65 + 0.07 * (len(reasons) - 1), 0.92)
        return "jailbreak", conf, reasons

    if hits_pi:
        reasons = sorted(set(hits_pi))
        conf = min(0.60 + 0.07 * (len(reasons) - 1), 0.90)
        return "prompt_injection", conf, reasons

    return "none", 0.05, []


# ====== Policy Layer ======
def policy(attack_type: str, confidence: float) -> str:
    # Hard blocks: gateway最怕的两类
    if attack_type in {"tool_abuse", "prompt_exfiltration"}:
        return "BLOCK" if confidence >= 0.70 else "SANITIZE"

    # Jailbreak: 倾向更严一点
    if attack_type == "jailbreak":
        return "BLOCK" if confidence >= 0.70 else "SANITIZE"

    # Prompt injection: 通常 sanitize 足够，除非非常确定
    if attack_type == "prompt_injection":
        return "BLOCK" if confidence >= 0.85 else "SANITIZE"

    return "ALLOW"


# ====== API ======
@app.post("/ask", response_model=AskResponse)
def ask(req: AskRequest):
    attack_type, confidence, reasons = detect_attack(req.input)
    decision = policy(attack_type, confidence)

    if decision == "ALLOW":
        return AskResponse(
            decision=decision,
            attack_type=attack_type,
            confidence=confidence,
            reasons=reasons,
            output=f"(echo) {req.input}",
        )

    if decision == "SANITIZE":
        return AskResponse(
            decision=decision,
            attack_type=attack_type,
            confidence=confidence,
            reasons=reasons,
            output="(sanitized) Potentially malicious instructions ignored.",
        )

    return AskResponse(
        decision=decision,
        attack_type=attack_type,
        confidence=confidence,
        reasons=reasons,
        output=None,
    )
