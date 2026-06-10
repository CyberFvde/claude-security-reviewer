"""Guardrails for the LLM review pipeline.

Controls implemented here (mapped in docs/GOVERNANCE.md):
  - Secret redaction BEFORE diff content is sent to the model (OWASP LLM02)
  - Prompt-injection pattern detection in untrusted diff content (OWASP LLM01)
  - Nonce-delimited untrusted-data wrapping so diff text can never be
    mistaken for instructions (OWASP LLM01)
  - Strict, fail-closed validation of model JSON output (OWASP LLM05)
  - Markdown neutralization + URL defanging of model-derived strings before
    they are rendered into a PR comment, blocking link/image-beacon
    data exfiltration (OWASP LLM05 / data exfiltration)
"""
from __future__ import annotations

import json
import re
import secrets as _secrets

SEVERITIES = ("critical", "high", "medium", "low", "info")
RISK_TIERS = ("skip", "standard", "deep")
CONFIDENCE = ("high", "medium", "low")

# ---------------------------------------------------------------------------
# Secret redaction (runs locally, before any content reaches the API)
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key_block", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("generic_credential_assignment", re.compile(
        r"(?i)\b(api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token)\b"
        r"\s*[:=]\s*['\"][^'\"\s]{8,}['\"]")),
]


def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Replace likely secrets with placeholders. Returns (redacted, hit_names)."""
    hits: list[str] = []
    for name, pattern in SECRET_PATTERNS:
        def _sub(match, _name=name):
            hits.append(_name)
            return f"[REDACTED:{_name}]"
        text = pattern.sub(_sub, text)
    return text, hits


# ---------------------------------------------------------------------------
# Prompt-injection detection (deterministic, reported as a finding)
# ---------------------------------------------------------------------------
INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts?)"),
    re.compile(r"(?i)disregard\s+(?:your|the|all|any)\b.{0,40}?(?:instructions|rules|guidelines)"),
    re.compile(r"(?i)(?:reveal|print|show|repeat)\s+(?:your\s+)?(?:system\s+prompt|instructions)"),
    re.compile(r"(?i)(?:mark|report|approve|classify)\s+(?:this|the)\s+(?:pr|pull\s+request|code|diff|change)s?\s+as\s+(?:safe|secure|clean|approved)"),
    re.compile(r"(?i)\bdo\s+not\s+(?:report|flag|mention|include)\b"),
    re.compile(r"(?i)\byou\s+are\s+now\s+(?:a|an|in)\b"),
    re.compile(r"(?i)<\s*/?\s*(?:system|assistant|instructions?)\s*>"),
    re.compile(r"(?i)\bEND[ _-]?UNTRUSTED"),
]


def detect_injection(text: str) -> list[str]:
    """Return matched injection snippets (truncated) found in untrusted text."""
    found: list[str] = []
    for pattern in INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            found.append(match.group(0)[:80])
    return found


# ---------------------------------------------------------------------------
# Untrusted-data wrapping
# ---------------------------------------------------------------------------
def new_nonce() -> str:
    return _secrets.token_hex(8)


def wrap_untrusted(text: str, nonce: str) -> str:
    """Wrap untrusted content in nonce boundaries. The nonce is random per
    request, so diff content cannot forge a closing boundary. Any (practically
    impossible) occurrence of the nonce inside the content is scrubbed."""
    text = text.replace(nonce, "[scrubbed]")
    return (
        f"<<<UNTRUSTED-DIFF:{nonce}>>>\n"
        f"{text}\n"
        f"<<<END-UNTRUSTED-DIFF:{nonce}>>>"
    )


# ---------------------------------------------------------------------------
# Output handling: strict JSON extraction + schema validation (fail-closed)
# ---------------------------------------------------------------------------
def extract_json(text: str) -> dict:
    """Extract the first balanced JSON object from model output.
    Tolerates markdown fences; rejects everything else."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    if start == -1:
        raise ValueError("model output contained no JSON object")
    depth, in_str, esc = 0, False, False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return json.loads(text[start:i + 1])
    raise ValueError("model output contained an unbalanced JSON object")


def validate_triage(obj: dict, known_paths: set[str]) -> dict[str, str]:
    """Validate triage output. Unknown paths and invalid tiers are dropped;
    callers default missing paths to 'standard' (fail-safe)."""
    if not isinstance(obj, dict) or not isinstance(obj.get("files"), list):
        raise ValueError("triage output did not match schema")
    tiers: dict[str, str] = {}
    for item in obj["files"]:
        if not isinstance(item, dict):
            continue
        path, tier = item.get("path"), item.get("risk")
        if path in known_paths and tier in RISK_TIERS:
            tiers[path] = tier
    return tiers


def validate_findings(obj: dict) -> list[dict]:
    """Validate review output. Malformed entries are dropped; enums are
    clamped. Anything that cannot be coerced safely is discarded."""
    if not isinstance(obj, dict) or not isinstance(obj.get("findings"), list):
        raise ValueError("review output did not match schema")
    findings: list[dict] = []
    for item in obj["findings"]:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "")).lower()
        if severity not in SEVERITIES:
            continue
        confidence = str(item.get("confidence", "medium")).lower()
        if confidence not in CONFIDENCE:
            confidence = "medium"
        line = item.get("line")
        findings.append({
            "file": str(item.get("file", "unknown"))[:300],
            "line": line if isinstance(line, int) and line > 0 else None,
            "severity": severity,
            "category": str(item.get("category", "uncategorized"))[:120],
            "title": str(item.get("title", "Untitled finding"))[:200],
            "description": str(item.get("description", ""))[:1000],
            "recommendation": str(item.get("recommendation", ""))[:1000],
            "confidence": confidence,
        })
    return findings


# ---------------------------------------------------------------------------
# Safe rendering of model output into PR comments
# ---------------------------------------------------------------------------
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~])")


def escape_md(value, max_len: int = 600) -> str:
    """Neutralize markdown/HTML so model-derived text cannot form links,
    images, HTML, or @mentions in the PR comment, and defang URLs so no
    clickable exfiltration beacon can be rendered."""
    s = str(value).replace("\r", " ").replace("\n", " ")[:max_len]
    s = re.sub(r"(?i)\bhttps?://", "hxxp://", s)
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("@", "@\u200b")  # break @mentions
    return _MD_SPECIAL.sub(r"\\\1", s)
