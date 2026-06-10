# Rollout, Tuning & Developer Onboarding

A practical playbook for taking the reviewer from pilot to required check across an organization.

## Phase 1 — Advisory pilot (week 1–2)

Goal: build trust and a baseline before anything can block a merge.

1. Pick 1–3 active repositories with engaged owners.
2. Install the workflow from the [README](../README.md) but **do not** mark the check required yet, and set:
   ```yaml
   with:
     anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
     fail-on: none        # comment-only: never blocks during pilot
   ```
3. Track for two weeks: findings per PR, developer-confirmed true positives, false positives, run duration, and API spend (Anthropic console → usage).
4. Exit criteria: false-positive rate the team tolerates (target < ~20% of `high`+ findings) and median runtime under ~5 minutes.

## Phase 2 — Soft gate (week 3–4)

1. Raise the bar: `fail-on: critical`. Only deterministic secret hits and confirmed critical findings block.
2. Make the check required: *Settings → Branches → protection rule for `main` → Require status checks → `Claude Security Review`*.
3. Publish the developer FAQ below to the pilot teams.

## Phase 3 — Standard gate (week 5+)

1. Move to the recommended `fail-on: high`.
2. Decide the availability posture: keep `fail-open: true` for velocity, or set `fail-open: false` on high-assurance repos (payments, auth services, infra).
3. Roll out org-wide via a reusable workflow or repository template; store `ANTHROPIC_API_KEY` as an **organization** secret with a spend limit.
4. Complete the production hardening checklist in [GOVERNANCE.md](GOVERNANCE.md).

## Tuning

| Symptom | Knob | Direction |
|---|---|---|
| Too noisy / blocking on debatable issues | `fail-on` | Raise to `critical`; low-confidence findings already never block |
| Missing depth on your crown-jewel paths | `DEEP_PATH_RE` in `src/review.py` | Add your service names/paths (e.g. `billing-svc`, `internal/auth`) to force Opus-tier review |
| Spend higher than expected | `max-files`, `max-patch-bytes` | Lower caps; verify the `branches: [main]` trigger and concurrency cancellation are intact |
| Generated files getting reviewed | `SKIP_BASENAMES` / `SKIP_DIRS` in `src/review.py` | Add your codegen patterns |
| Monorepo with huge PRs | `max-request-chars` env (`MAX_REQUEST_CHARS`) | Lower per-request size; more, smaller batches |
| Need findings in your vuln pipeline | `sarif-file` input | Set a path and add a `codeql-action/upload-sarif` step |
| New model generations | `triage-model` / `review-model` / `deep-model` | Swap via inputs — no code change, instant rollback |

Prompt changes (`/prompts/*.md`) are configuration too: review them like code, because they are control-plane for the gate.

## Developer onboarding (FAQ for engineers)

**What just commented on my PR?** An automated security review. It reads only your diff, triages each file with a small model, and escalates security-critical files to a stronger one. One comment per PR, updated in place on every push.

**It blocked my merge — now what?** Fix the finding, or if it's a false positive, say so in a reply and have a reviewer with merge rights use the normal bypass/override path your org configured. Each finding includes file, line, category (CWE/OWASP), and a concrete fix.

**Why did it flag "prompt-injection content"?** Text in your change matched patterns that try to manipulate AI tools (e.g. "ignore previous instructions"). If it's legitimate (say, you're writing tests *for* injection), note that in the PR — the reviewer flags it precisely because it refuses to obey it.

**It says I committed a secret but it's a dummy value.** The detector is pattern-based and intentionally paranoid; the value was redacted before any AI saw it. Use clearly fake placeholders (`EXAMPLE`, `xxx…`) or move test fixtures to paths your repo skips.

**Does my code get used to train models?** Diffs (with secrets redacted) are sent to Anthropic's API for inference. See your org's data agreement and [Anthropic's commercial terms](https://www.anthropic.com/legal) — API inputs are governed there, and this tool stores nothing itself.

**Why didn't it run on my PR?** It only runs on non-draft PRs targeting `main` from non-fork branches. Mark the PR ready-for-review to trigger it.

**Can I re-run it?** Push a commit or use *Re-run jobs* in the Actions tab. A new push cancels any in-flight run first.

## Operating notes

- **Audit trail:** every run prints a structured summary line (`analyzed/standard/deep/skipped/findings/errors/gate_failed`) to the job log — scrape it for metrics.
- **Incident lever:** to take the AI out of the merge path immediately, untick the required check in branch protection; the workflow keeps commenting in advisory mode.
- **Key rotation:** rotate `ANTHROPIC_API_KEY` like any production credential; the action reads it per-run, so rotation needs no redeploy.
