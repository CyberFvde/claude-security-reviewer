"""Anthropic API client wrapper: retries, temperature-0 determinism, prompt loading."""
from __future__ import annotations

import os
import time

from anthropic import Anthropic

_client: Anthropic | None = None

RETRYABLE_STATUS = {429, 500, 502, 503, 529}


def client() -> Anthropic:
    global _client
    if _client is None:
        _client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    return _client


def call_claude(model: str, system: str, user: str,
                max_tokens: int = 4000, attempts: int = 3) -> str:
    """Single-turn call. Temperature 0 for reproducible CI behavior.
    No tools are ever passed: the reviewer has zero agency beyond text
    output (OWASP LLM06 control)."""
    delay = 2.0
    last_err: Exception | None = None
    for attempt in range(attempts):
        try:
            resp = client().messages.create(
                model=model,
                max_tokens=max_tokens,
                temperature=0,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            return "\n".join(
                block.text for block in resp.content
                if getattr(block, "type", "") == "text"
            )
        except Exception as err:  # noqa: BLE001 - classify by status below
            last_err = err
            status = getattr(err, "status_code", None)
            if status is not None and status not in RETRYABLE_STATUS:
                raise
            if attempt < attempts - 1:
                time.sleep(delay)
                delay *= 2
    raise RuntimeError(f"Claude API call failed after {attempts} attempts: {last_err}")


def load_prompt(name: str) -> str:
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "prompts")
    with open(os.path.join(base, name), encoding="utf-8") as fh:
        return fh.read()
