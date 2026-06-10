# Governance & Security Model

This document maps the reviewer's design to the **OWASP Top 10 for LLM Applications (2025)** and the **NIST AI Risk Management Framework (AI RMF 1.0)**, states the threat model, and lists residual risks. It exists so a security organization can onboard the tool with an auditable answer to "is the AI reviewer itself safe?"

## Threat model

**Assets:** source code in PR diffs, the Anthropic API key, the `GITHUB_TOKEN`, merge-gate integrity (a required check that can block or admit code), and the credibility of posted findings.

**Trust boundaries:**

| Zone | Trust | Notes |
|---|---|---|
| PR diff content | **Untrusted** | Authored by anyone who can open a PR, including external attackers on public repos |
| Model output | **Semi-trusted** | Helpful but manipulable; must be validated and neutralized before use |
| Pipeline code & prompts | Trusted | Versioned, reviewed, public by design |
| Runner environment | Trusted | GitHub-hosted; outbound calls limited to `api.anthropic.com` and the GitHub API |

**Primary adversary:** a PR author attempting to (a) make the reviewer suppress findings, (b) exfiltrate secrets or code via the model's rendered output, or (c) inflict denial-of-wallet through oversized diffs.

## OWASP Top 10 for LLM Applications — control mapping

| Risk | Control in this tool |
|---|---|
| **LLM01 Prompt Injection** | Diff content is wrapped in per-request random-nonce boundaries (`<<<UNTRUSTED-DIFF:nonce>>>`) so content cannot forge a closing boundary; the nonce is scrubbed from content as defense-in-depth. System prompts declare boundary content data-not-instructions. Injection phrases are *also* detected by deterministic regex (`guardrails.detect_injection`) and reported as `high` findings with category `OWASP-LLM01` — detection cannot be talked out of, because it never asks the model. |
| **LLM02 Sensitive Information Disclosure** | `guardrails.redact_secrets` runs locally **before** any API call: AWS access keys, GitHub/Slack tokens, private key blocks, JWTs, and generic credential assignments become `[REDACTED:*]` placeholders. Hits are reported as deterministic `critical` findings. Raw diff text is never echoed into PR comments. |
| **LLM03 Supply Chain** | Two pinned Python dependencies (`anthropic`, `requests`). Marketplace actions referenced by major tag in samples with explicit guidance to pin full commit SHAs in production deployments. No install scripts, no dynamic code loading. |
| **LLM04 Data & Model Poisoning** | No fine-tuning, no training on repo data, no persistent state; each run is stateless against the vendor's hosted models. |
| **LLM05 Improper Output Handling** | Model output must parse as a balanced JSON object matching a strict schema; invalid entries are dropped, invalid responses raise (`guardrails.extract_json` / `validate_*`). Nothing from the model is executed, eval'd, or shell-interpolated. Every model-derived string rendered into the PR comment passes `escape_md`: HTML entity encoding, markdown metacharacter escaping, `https://` → `hxxp://` defanging (kills link/image exfil beacons), and zero-width-broken `@` (kills mention spam). |
| **LLM06 Excessive Agency** | The model receives **no tools**. The workflow token is least-privilege (`contents: read`, `pull-requests: write`). The action's only side effects: one upserted comment, optional SARIF file, exit code. |
| **LLM07 System Prompt Leakage** | Prompts are public in `/prompts` by design and contain no secrets — leakage is a non-event. |
| **LLM08 Vector & Embedding Weaknesses** | Not applicable: no RAG, no vector store. |
| **LLM09 Misinformation** | Findings carry a `confidence` field; `low`-confidence findings never fail the gate. Every comment carries an AI-assisted disclaimer instructing human verification. Temperature 0 for reproducibility. |
| **LLM10 Unbounded Consumption** | PRs-to-main-only trigger, concurrency cancellation, diff-only analysis, noise filters, `max-files` / `max-patch-bytes` / per-request character caps, 15-minute job timeout. These bound both cost and denial-of-wallet. |

## NIST AI RMF mapping

| Function | Practice in this tool |
|---|---|
| **GOVERN** | Documented purpose, owner, and license; severity gate (`fail-on`) and failure-mode policy (`fail-open`) are explicit, version-controlled configuration; all behavior changes ship through PRs that this tool itself reviews (dogfooding). |
| **MAP** | Context bounded: input is diff-only, classified untrusted; secrets identified and redacted pre-transmission; security-critical surfaces enumerated (`DEEP_PATH_RE`) and routed to the deepest analysis tier. |
| **MEASURE** | Deterministic guardrail unit tests run in CI on every change; structured run-summary logs (files, tiers, findings, errors, gate result) enable false-positive/negative tracking; temperature-0 calls make behavior reproducible for evaluation. |
| **MANAGE** | Fail-open/fail-closed is an operator decision, not an accident; model versions are pinned inputs that can be rolled back independently of code; the tool can be demoted from required to advisory instantly via branch-protection settings; SARIF export integrates findings into existing vuln-management workflows. |

## Residual risks (stated honestly)

1. **False negatives.** An LLM reviewer is a layer, not a replacement for SAST/SCA/secret-scanning or human review. Run it alongside them.
2. **Model availability.** Default `fail-open: true` favors developer velocity; high-assurance repos should set `fail-open: false` and accept occasional blocked merges.
3. **Novel injection phrasing.** Regex detection is a tripwire, not a guarantee; the nonce-boundary + schema-validation layers are the load-bearing controls.
4. **Data residency.** Redacted diff content is transmitted to Anthropic's API. Confirm this fits your data-handling policy ([Anthropic privacy/commercial terms](https://www.anthropic.com/legal)) before onboarding repos with restricted code.
5. **Fork PRs.** Secrets are unavailable to fork-originated PRs; the job skips them (satisfying branch protection). Internal-only repos are unaffected; public repos should pair this with mandatory human review for external contributions.

## Production hardening checklist

- [ ] Pin `actions/checkout` and `actions/setup-python` to full commit SHAs
- [ ] Scope the Anthropic API key to this use case with a spend limit
- [ ] Set `fail-open: false` on high-assurance repositories
- [ ] Enable SARIF upload to centralize findings in code scanning
- [ ] Add an egress-control runner policy (allow `api.anthropic.com`, GitHub API only)
- [ ] Review `SKIP_BASENAMES` / `DEEP_PATH_RE` against your stack (see [ONBOARDING.md](ONBOARDING.md))
