# Claude Security Reviewer

[![Security Review](https://github.com/CyberFvde/claude-security-reviewer/actions/workflows/security-review.yml/badge.svg)](https://github.com/CyberFvde/claude-security-reviewer/actions/workflows/security-review.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An automated pull-request security reviewer that runs as a **required CI check** and routes findings through **tiered Claude models** to balance cost against depth of analysis. Built with guardrails against prompt injection and data exfiltration, and mapped to the [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/) and the [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) so the tool itself stays governed and safe to onboard in an enterprise.

## How it works

```
PR opened against main
        │
        ▼
┌─────────────────────────────┐
│ Pre-LLM (deterministic)     │  diff-only fetch · noise filters · size caps
│                             │  secret REDACTION before any API call
│                             │  prompt-injection pattern detection
└──────────────┬──────────────┘
               ▼
┌─────────────────────────────┐
│ Tier 1 · Haiku (triage)     │  classifies each file: skip / standard / deep
└──────┬───────────────┬──────┘  path heuristics force auth/crypto/IaC/CI → deep
       ▼               ▼
┌─────────────┐ ┌─────────────┐
│ Tier 2      │ │ Tier 3      │
│ Sonnet      │ │ Opus        │  standard app code vs. security-critical
│ (standard)  │ │ (deep)      │  surfaces (authn/z, secrets, payments, CI/IaC)
└──────┬──────┘ └──────┬──────┘
       └───────┬───────┘
               ▼
┌─────────────────────────────┐
│ Output guardrails           │  strict JSON schema validation (fail-closed)
│                             │  markdown neutralization + URL defanging
└──────────────┬──────────────┘
               ▼
   One upserted PR comment · optional SARIF · pass/fail gate (fail-on: high)
```

## Drop-in install (3 steps)

**1.** Add the secret `ANTHROPIC_API_KEY` (repo or org level): *Settings → Secrets and variables → Actions*.

**2.** Add `.github/workflows/security-review.yml`:

```yaml
name: Security Review
on:
  pull_request:
    branches: [main]            # PRs to main only — cost control
    types: [opened, synchronize, reopened, ready_for_review]
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: claude-security-review-${{ github.event.pull_request.number }}
  cancel-in-progress: true      # new pushes cancel in-flight reviews
jobs:
  claude-security-review:
    name: Claude Security Review
    if: ${{ !github.event.pull_request.draft && !github.event.pull_request.head.repo.fork }}
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v5
      - uses: CyberFvde/claude-security-reviewer@v1
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

**3.** Make it a required check: *Settings → Branches → Add branch protection rule for `main` → Require status checks to pass → select `Claude Security Review`.* From then on, PRs cannot merge with unresolved findings at or above the `fail-on` threshold.

Full rollout, tuning, and developer onboarding guidance: **[docs/ONBOARDING.md](docs/ONBOARDING.md)**.

## Cost controls

Cost is bounded by design, not by hope:

1. **Trigger scope** — runs only on PRs targeting `main`; never on pushes, other branches, or schedules.
2. **Concurrency cancellation** — a new commit to the PR cancels the in-flight review, so rapid pushes don't stack spend.
3. **Diff-only analysis** — only changed patches are sent, never the repository.
4. **Noise filters** — lockfiles, minified/generated/vendored/binary content are dropped before any token is spent.
5. **Hard caps** — `max-files` (default 40) and `max-patch-bytes` (default 300 KB) bound the worst case per run.
6. **Tiered routing** — the cheapest model (Haiku) reads everything once; the mid-tier model (Sonnet) reviews ordinary code; the most expensive model (Opus) runs **only** on files triaged as security-critical. A typical PR costs pennies; current per-model pricing: [Anthropic docs](https://docs.claude.com/en/docs/about-claude/models/overview).

## Configuration

| Input | Default | Purpose |
|---|---|---|
| `anthropic-api-key` | — (required) | Anthropic API key |
| `github-token` | `github.token` | Reads the diff, upserts one PR comment |
| `triage-model` | `claude-haiku-4-5-20251001` | Tier 1 classifier |
| `review-model` | `claude-sonnet-4-6` | Tier 2 standard review |
| `deep-model` | `claude-opus-4-8` | Tier 3 deep review |
| `fail-on` | `high` | Min severity that fails the check (`critical`/`high`/`medium`/`low`/`none`) |
| `fail-open` | `true` | Behavior when the AI pipeline itself errors |
| `max-files` | `40` | Cost cap: files per run |
| `max-patch-bytes` | `300000` | Cost cap: total diff bytes per run |
| `sarif-file` | `""` | Optional SARIF 2.1.0 output for code-scanning upload |

## Security of the tool itself

The reviewer assumes every diff is hostile. Highlights (full mapping in **[docs/GOVERNANCE.md](docs/GOVERNANCE.md)**):

- **Prompt injection (LLM01):** diffs are wrapped in per-request random-nonce boundaries and declared untrusted data; injection patterns are *also* detected deterministically and reported as findings — an attacker who writes "ignore previous instructions" in a comment gets flagged, not obeyed.
- **Sensitive information disclosure (LLM02):** known secret formats (AWS keys, GitHub/Slack tokens, private key blocks, JWTs, credential assignments) are redacted locally **before** the diff ever leaves the runner; redaction hits surface as deterministic `critical` findings.
- **Improper output handling / exfiltration (LLM05):** model output must parse as a strict JSON schema or it is discarded; everything rendered into the PR comment is markdown-neutralized, HTML-entity-encoded, URL-defanged, and @mention-broken — no link/image beacons, no HTML, no pings.
- **Excessive agency (LLM06):** the model is given zero tools, the job token has `contents: read` + `pull-requests: write` only, and the action's sole side effects are one comment and an exit code.
- **Unbounded consumption (LLM10):** the cost caps above double as denial-of-wallet protection.

## Local development

```bash
pip install -r requirements.txt pytest
pytest tests/ -q          # guardrail suite — no API key or network needed
```

## License

MIT © Tony Fadayomi ([@CyberFvde](https://github.com/CyberFvde))
