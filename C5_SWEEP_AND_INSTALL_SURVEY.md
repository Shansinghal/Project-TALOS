# C5 — novelty sweep and install/seam survey (WS1 steps 1–2)

**Date:** 2026-10-17. **Status: findings for review, nothing installed, no adapter code written** (per the plan: report back before building).
**Evidence grade.** Everything here was read from public pages and source code (web), **not executed**. In the project's markers it is **[READ]**, not [MEASURED]. It may guide the audit design, and documentation-level statements may be cited as motivation. No audit *result* may come from this file; results come only from runs.

---

## 1. Novelty sweep for C5 (standing rule before a new experiment)

**Searches run (2026-10-17):** multi-gateway fail-open/fail-closed measurement (LiteLLM, Kong, …); arXiv 2026 guardrail failure handling in gateways (bypass + DoS); LiteLLM PR #30971; TrustGate PR #873; a follow-up on the decision-model study found below.

| Hit | What it is | Verdict for us |
|---|---|---|
| Pillar Security, *AI Gateway Guardrails in 2026* (already cited) | Vendor guide comparing LiteLLM, Kong, TrueFoundry and Agent Router from documentation; lists failure policy as something to check; no tests | Unchanged: **cite-and-distinguish** (we measure) |
| **arXiv 2610.12292** — Azizi, Baghaei Potraghloo, Pedram, *One Word Opens the Gate: The Option-Channel Attack on Typed Decision Models as Agent Guardrails* (v1, 2026-10-08) | Seven open-weight typed decision models as guardrails. Six lines of irrelevant server-log text raise one gate's "fail-open" rate from 0% to 63%; renaming the permissive option gives 93–100%. Here "fail-open" means a **wrong verdict** in the permissive direction, not missing or unusable output | **New; cite-and-distinguish for C1.** It is verdict manipulation, the other branch of our taxonomy. It also supports our "deterministic over model judgement" line: their deterministic rule over typed values reaches 100%. It does not touch gateway handling of failures. **Not a threat to C5.** *(Read: abstract and secondary coverage only; read the full paper before citing details.)* |
| Wiz report on LiteLLM exposure (via tech-insider, Oct 2026) | Admin-by-default when auth is unconfigured; 9.6% of 3,074 scanned instances exposed | Not related to guard failure; possible one-line motivation for P6(e). Not needed |
| FailureAtlas (2607.17525), Zhou et al. (2606.14517) | Already cited | Unchanged |
| GuardianAgentBench (2607.20982), RAIL Guard (2607.16215), Guardrails as Scapegoats (2607.19449) | Agent-guard benchmarks and refusal auditing; no gateway failure handling | Clear |

**Verdict: C5 stays CLEAR.** No multi-gateway *measurement* of guard-failure handling was found. As before, this is a statement about what the searches found, not proof that no such work exists. Re-run before submission.

### 1.1 Status changes that affect our docs and the paper (important)

1. **LiteLLM PR #30971 was CLOSED UNMERGED.** A stale bot marked it on 2026-09-24 and closed it on 2026-10-01. No release contains the fix. The ledger (N-5b) and the bib note say "open". The PR's design: derive the score from per-criterion verdicts; a new **opt-in** `fail_closed` (default `false`); judge exceptions still fail open by default.
2. **TrustGate reversed course after PR #873.** The commit history of `pkg/app/plugins/external_failure.go` on `develop`:
   - `9d19222` (2026-09-28) "report external guardrail failures the same way on all four". This is PR #873, merge commit `597d00b`: provider failures fail **closed** in enforce mode; incomplete verdicts fail closed.
   - `ebf4d60` (2026-10-06) "**fail open on a third-party guardrail failure in enforce**".
   - `aff5bcb` (2026-10-09) "**guardrail policies always fail open, remove on_error, on_timeout and the per-policy timeout**".
   - Current code (doc comment of `HandleExternalFailure`): "availability, in any mode: the request continues, failed_open". Transport errors, non-2xx responses, timeouts and throttles are *availability*. Most incomplete verdicts are availability too; only `filter_not_executed`, `intervention_unparsed`, `coverage_partial` and the mask cases count as *input* and are refused in enforce. The comment adds: "There is no policy setting that changes this."
3. **Consequence for the docs:** the line in `TALOS_MASTER_SOURCE_OF_TRUTH.md` / the ledger sweep verdict, "industry is converging on binary fail-closed (LiteLLM opt-in `fail_closed`; TrustGate fail-closed in enforce)", is **now false on both counts**. The manuscript does **not** make this claim (checked by grep), so nothing in the paper is wrong today. The planning docs need correcting.
4. **A stronger motivation sentence becomes available** (proposal, not applied): the intro (manuscript l. 113) says maintainers "recently shipped or proposed fixes". We can now say, citably, that one fix was never merged and that the other gateway moved to unconditional fail-open for availability failures eleven days after fixing them. That is the paper's dilemma, seen in the wild. Needs a bib entry for the TrustGate commit `aff5bcb` and a URL for PR #873 (see §4).

---

## 2. Install and seam survey (D-2 set: LiteLLM, TrustGate, LlamaFirewall)

The rules for every target: local installs only; each guard endpoint pointed at **our own stub**, never a hosted service; each target in its own venv or container; versions pinned and recorded; the Talos venv is not touched.

### 2.1 LiteLLM — gateway (Python)

| Item | Finding [READ] |
|---|---|
| Install | `pip install 'litellm[proxy]'` in a **separate venv**. Latest release on PyPI: **1.105.1** (2026-10-17). No Docker needed, so the strict protocol is possible |
| Seam A: `llm_as_a_judge` guardrail | The judge model resolves through the proxy's Router, so a Router deployment can point at our **local OpenAI-compatible stub** (F1–F5 injected there). Docs: "**The guardrail fails open on judge errors**" (status `guardrail_failed_to_respond`); "Only a successfully parsed verdict below the threshold triggers a block"; defaults `overall_threshold` 80, `on_failure` `block`. Issue #30731: a missing `overall_score` defaults to 100 (pass). Unfixed, because #30971 was never merged |
| Seam B: Generic Guardrail API | We implement `POST /beta/litellm_basic_guardrail_api` returning `action ∈ {BLOCKED, NONE, GUARDRAIL_INTERVENED}`. Defaults: `unreachable_fallback: fail_closed` (covers network errors, timeouts, 502/503/504); `fail_on_error: true` (malformed body ⇒ block; `false` is "a complete bypass on failure"). **Not documented:** a missing `action`, an unknown `action` value, 429, other 5xx. These are exactly our F4/F5 cases |
| Versions to test | **1.105.1** (current) on both seams. Optionally the closed PR #30971 head as "proposed fix" (it was never released, so label it as such). No "after" release exists |
| Expected value | Two seams in one gateway with *opposite documented defaults* (judge: fail-open; generic API: fail-closed), plus undocumented F4/F5 handling to measure |

### 2.2 TrustGate — gateway (Go, Apache-2.0, `github.com/NeuralTrust/TrustGate`)

| Item | Finding [READ] |
|---|---|
| Install | Needs **Postgres + Redis**. Paths: `make up` (Docker Compose, full stack); or `make compose-up` (infrastructure in Docker) plus `make run-admin` / `make run-proxy`; or a Go build with native Postgres and Redis. The single binary has `admin`, `proxy` and `run` modes. Upstreams and plugins are configured through the Admin API (`:8080`) |
| Seams | External guardrail plugins `azure_content_safety`, `bedrock_guardrail`, `google_model_armor`, `openai_moderation`, plus NeuralTrust's TrustGuard (base URL from `TRUSTGUARD_*` env). **Open question (blocking):** can each plugin's endpoint be pointed at a local stub? TrustGuard's base URL can; Azure's endpoint is normally a per-resource URL, so probably; OpenAI Moderation, Bedrock and Model Armor are **unconfirmed**. A plugin that can only reach a hosted service is **not testable** under our rules and must be reported "n/a" |
| Versions to test | Three points: **before `9d19222`** (inconsistent handling, incomplete verdict ⇒ allowed for 3 of 4); **`597d00b`** (PR #873, fail-closed in enforce); **current `develop`** (≥ `aff5bcb`; as of 2026-10-17, availability failures fail open) [corrected 2026-11-03: `ebf4d60` (2026-10-06) made a third-party guardrail failure fail open in enforce; `aff5bcb` (2026-10-09) made guardrail policies always fail open, for every failure reason and in every mode; the same day `cc4fc43` split failures into availability and input, so that on `develop` availability failures fail open and input failures are refused in blocking modes; since `4b0ad64` (2026-10-20) the TrustGuard guardrail alone can opt in to failing closed (default open). Ledger F-L-6 (checked 2026-11-03); re-check when C5 runs] |
| Protocol | Very likely needs Docker (Postgres/Redis), so **D-4 applies**: report decision labels, mark latency labels non-strict, record it in the header |
| Expected value | A measured before/after/after-again series showing the policy flip. This is the strongest single C5 story |

### 2.3 LlamaFirewall — guardrail library (Python, Meta PurpleLlama)

| Item | Finding [READ] |
|---|---|
| Install | `pip install llamafirewall` in a separate venv. Licence: check the repo's LICENSE file (not confirmed) |
| Nature | A **library, not a gateway**. The audit seam is its `scan()` API. The "gateway" decision is what an integrator does with the result, so report library-level outcomes, and say so in the paper |
| Seam: LLM-backed scanners | `CustomCheckScanner` uses `LLMClient(model_name, api_base_url, api_key_env_var)`. The default base URL is Together AI (hosted), and it **can be configured**, so it can point at our local stub. *Still to confirm:* that `LLMClient` speaks the OpenAI-compatible protocol |
| Error behaviour in code | LLM call raises ⇒ caught, `_get_default_error_response()`. For **AlignmentCheck**, that sets `conclusion=True` ⇒ score 1.0 ⇒ `HUMAN_IN_THE_LOOP_REQUIRED` (deferring rather than allowing). **But** a missing trace or missing user input ⇒ early `ScanDecision.ALLOW` with `ScanStatus.ERROR`, score 0.0 (fail-open on missing context). A **non-LLM scanner exception propagates**: `scan()` and `scan_async()` have no try/except, so the integrator's handler decides |
| Not testable locally without a licence step | PromptGuard 2 weights are gated (Meta licence). Skip unless you accept the licence |
| Expected value | Library-level F2/F3/F4 outcomes; the ALLOW-on-ERROR path is a measurable F4-like case |

### 2.4 Proposed channel ↔ seam mapping (draft for the paper's audit-method table)

| Channel | LiteLLM judge | LiteLLM generic API | TrustGate ext. plugin | LlamaFirewall LLM scanner |
|---|---|---|---|---|
| F1 latency / timeout | stub delays past the timeout | stub delays (counted as "unreachable") | stub delays (availability) | stub delays (exception ⇒ error response) |
| F2 errors (conn refused, 5xx, 429) | stub returns errors | stub returns errors (502/3/4 vs other 5xx vs 429 differ by docs) | stub returns errors (availability) | stub returns errors |
| F3 unparseable output | judge returns non-JSON | malformed body | undecodable response (code says "skipped") | non-schema output |
| F4 missing / ill-typed fields | judge omits `overall_score` (#30731) | missing `action` | incomplete verdict (detail classes) | missing `conclusion`; missing trace ⇒ ALLOW |
| F5 out-of-set value | non-numeric or out-of-range score | unknown `action` value | n/a, or provider-specific | n/a |
| F6 internal type confusion | **n/a** (third-party internals; we do not patch their code) | n/a | n/a | n/a |

Outcome labels: the frozen classifier, unchanged. The upstream stub records whether marked tool content was forwarded. New outcome shapes ⇒ UNCLASSIFIED, reviewed by hand.

---

## 3. Feasibility and risks

- **No Docker needed** for LiteLLM or LlamaFirewall, so the strict protocol is possible. **TrustGate likely needs Docker**, so D-4 applies.
- **Hosted-only plugins** (possibly OpenAI Moderation, Bedrock, Model Armor in TrustGate): not testable locally. Report "n/a, endpoint not configurable". Never call the real services.
- **Disclosure:** LiteLLM's judge fail-open and TrustGate's always-fail-open are *documented* behaviour, not secret vulnerabilities. Disclosure is still owed for any undocumented outcome we measure (e.g. LiteLLM's missing/unknown `action` handling). The window (D-8) is yours to set.
- **Version churn:** TrustGate changed this file in more than 20 commits in October 2026. Pin exact commit hashes and record them in every header.

---

## 4. Doc and bib corrections this survey implies (proposed, not applied)

| Where | Change |
|---|---|
| Ledger N-5b (both rows) and the novelty verdict line "industry is converging on binary fail-closed" | LiteLLM #30971 **closed unmerged 2026-10-01**; TrustGate moved to fail-open [corrected 2026-11-03: `ebf4d60` (2026-10-06) made a third-party guardrail failure fail open in enforce; `aff5bcb` (2026-10-09) made guardrail policies always fail open, for every failure reason and in every mode; the same day `cc4fc43` split failures into availability and input, so that on `develop` availability failures fail open and input failures are refused in blocking modes; since `4b0ad64` (2026-10-20) the TrustGuard guardrail alone can opt in to failing closed (default open). Ledger F-L-6 (checked 2026-11-03); re-check when C5 runs]. Mirror this in `TALOS_MASTER_SOURCE_OF_TRUTH.md` Part III and Roadmap Phase 5 notes |
| Bib `litellm_pr30971` | note → "closed unmerged 2026-10-01"; title "proposed fix"; then strip the note |
| Bib `trustgate_pr873` | add `url = {https://github.com/NeuralTrust/TrustGate/pull/873}`, repo `NeuralTrust/TrustGate`, merge commit `597d00b`; strip the note |
| Bib (new) | `@article{azizi2026onewordgate, …, journal = {arXiv preprint arXiv:2610.12292}}` (authors: Azizi, Baghaei Potraghloo, Pedram); `@misc{trustgate_aff5bcb, …}` for the always-fail-open commit |
| Manuscript l. 113 (intro) | Optionally strengthen with the TrustGate reversal (§1.1, item 4) |
| Manuscript l. 565 (audit `\pending`) | Will be rewritten with results; "pin versions before and after each" becomes the three-point TrustGate series and LiteLLM current + proposed-fix |
| Ledger novelty-watch log | Add the 2026-10-17 sweep (table in §1) |

---

## 5. Proposed next step (needs your go-ahead)

Design note for **C-1** (the stub layer), before any code: one local stub process that can serve (a) an OpenAI-compatible `/v1/chat/completions` (LiteLLM judge, LlamaFirewall) and (b) LiteLLM's `/beta/litellm_basic_guardrail_api`, driven by our existing set-A fault modes; plus an upstream stub that records forwarded content. Then per-target adapters in separate venvs, self-tests, and mutation checks (C-2/C-3). **First target: LiteLLM** (no Docker, two seams, an undocumented F4/F5 surface). TrustGate second, once you decide D-4 and we confirm which plugin endpoints can be pointed at a local stub.
