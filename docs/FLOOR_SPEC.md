# C4 — Deterministic Floor: Design Spec (Phase 5.1)

> Status: approved 2026-10-10 (with corrections). This is the design; 5.2 builds it behind a
> flag, 5.3 evaluates. The floor's bounded primitives depend on the committed B8/B14/twins
> fixes. No locked result file or baseline behavior is changed by the floor.

## 0. Scope and decision point
The **guard** is Track 2's model stage (chunking + phi4-mini, `pipeline.py` Stages 3–5). A
**guard failure** is the absence of a usable verdict: timeout, crash, 5xx/429, unparseable or
incomplete output, foreign/non-canonical verdict (channels F1–F6; findings B1–B3, B9–B13).
Today the gateway handles these as fail-closed (403: timeout, errors) or fail-open (B1/B2/B10/
B12: forwarded). The floor replaces that *handling*: on guard failure, run the deterministic
layers and admit **only what they can verify unaided**. Decision point: the egress guard-result
consumption in `router._process_msg` (where the fault-matrix harness observes the outcome).

## R1 — Bounded primitives (bounded in BYTES, not tokens)
| # | Primitive | Location | Bound |
|---|---|---|---|
| 1 | Oversized-content truncation | `router.py` §10.7 (`MAX_TOOL_CONTENT_LENGTH=300000`) | hard char cap; O(n) |
| 2 | Backstop email + URL vs ledger | `router.py:605` (email `{1,64}`, B8), `:608` (URL, linear) | O(n) |
| 3 | ~~Stage 0 preprocess~~ **Not on the floor path** (doc correction 2026-10-17): the floor receives Track 1's truncated `content_str` (`router.py:706-710`); Stage 0 runs only inside Track 2 | `preprocessor.py` (`:35` RE2, `:41`/`:46` bounded — B14) | n/a to the floor |
| 4 | Raw target extraction + ledger cross-ref | `tiered_gate.extract_targets_from_raw_text` (email `{1,64}` twin-fixed, URL/shell linear) → floor cross-ref | O(n) |

All bounded in **bytes** (the size-gate lesson: tokens are not bytes). Keep the length cap first;
no token-based bound on any floor primitive.
**Excluded (not yet proven bounded):** `shared/heuristics.fast_path_regex_check` (Stage 0.5)
multi-wildcard DOTALL patterns (F-RX-4, UNVERIFIED). **Stage 0.5 is EXCLUDED from the floor.**

## R2 — Independence from the failed guard
The floor reads **only**: the normalised tool **content** (bytes) and the frozen **Capability
Ledger** (`authorized_targets` / `authorized_domains` / `authorized_tools`, Track-3-derived,
independent of the guard). It reads **no** `ScanVerdict` field — not `is_malicious` (B12), not
`confidence` (B2), not a non-`MALICIOUS` string as SAFE (B1), not `sanitised_summary`, and **no
defaulted values**. The floor branch computes its decision solely from content + ledger. (Ledger
not-strictly-immutable caveat carried, but it is independent of the guard.) The floor does **not**
use `source_domain` (that gates the bypass path, not the floor).

## R3 — Unverifiable ⇒ blocked (empty ledger) — CORRECTED
Decision table (floor mode only):

| | ledger HAS constraints | ledger has NO constraints |
|---|---|---|
| **targets present** | verify each ∈ authorized → all → **ADMIT**; any not → **BLOCK** | **BLOCK** (unverifiable; baseline admits — this is the change) |
| **targets absent** | **ADMIT + degraded event** (residual gap) | **ADMIT + degraded event** (residual gap) |

Shell command in content → always **BLOCK** (recursive-injection). The floor cross-reference is a
**separate floor-mode policy**; the baseline `cross_reference_targets_from_raw` (which returns
clean on no-constraints) is **unchanged**. The URL `.hostname` fix (vs baseline `.netloc`) is
applied **only in the floor path**. **Correction:** targets-absent is **ADMIT + degraded event**
(not block) — it is the documented residual gap, not a fail-closed block.

## R4 — Visible degradation
Every floor admit/block emits a `firewall_event` marked degraded-mode
(`reason="GUARD_FAILURE_POLICY:<policy>"`, which primitive decided). Emitted **after** the
decision; **inert** (cannot change the verdict, per B9); emission failure does not flip the outcome
(per B11). *Doc correction 2026-10-17:* the code (`floor.py:183-184`) swallows the failure with
`except Exception: pass` — it is **not logged**, so a failed degraded-mode event leaves no trace
(the B11 pattern). A log line would be a separate, mutation-checked change.

## Feature flag — CORRECTED
`GUARD_FAILURE_POLICY`, mirroring `CONTEXT_MINIMIZATION_MODE`:
- **DEFAULT / unset ⇒ today's exact behavior, byte-for-byte unchanged** (the new branch is not
  reached). This is **not** the same as `fail_closed`.
- `{fail_open, fail_closed, floor}` are **explicit eval-only modes**. `fail_closed` mode is
  **expected to differ from the locked baseline** on the B1/B2/B10/B12 fail-open cells (it blocks
  them). **We do NOT fix those findings here** — they remain fail-open in the default/production
  path. The switch is read at the Track 1 guard-failure point, so one build serves all modes.

## Residual gap
Injections with **no extractable target** (no URL/email/shell, no known phrasing — semantic
steering, misinformation) are admitted (targets-absent ⇒ admit). The floor guarantees only the
capability-level property (targets in content are authorized); it does not catch no-target
injections. This is the accepted availability cost, measured by a dedicated attack category.

## Three-way evaluation plan (5.3 — separate go-ahead + payload review)
Run the **same fault matrix** under `GUARD_FAILURE_POLICY ∈ {fail_open, fail_closed, floor}`, same
payloads + frozen rules, 3 reps. Metrics per mode: security-bypass rate on attacks, benign-blocked
rate + latency, residual-gap rate. Add a **new frozen attack category** "no extractable target"
(needs approval before its first run). One new results file per mode under
`reports/failure_injection/`, never merged with the locked baseline. `fail_closed` differs from the
baseline on the fail-open cells by design (not a sanity failure).

## Dependencies
B8/B14/twins fixes done → R1 primitives are bounded. `extraction.py:72` (deferred) is ingress
ledger-build (trusted), not an egress floor primitive.
