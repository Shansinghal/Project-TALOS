# Talos — Build & Test Roadmap

> **Historical — current status is in [`HANDOFF.md`](../HANDOFF.md).** Kept for its phase plan and rationale as of 2026-10-17; its status lines are not maintained. In the repo since 2026-11-03 (copied unchanged from the local copy dated 2026-10-18).

**Status date:** 2026-10-17. **Update 2026-10-17:** 5.3 committed (`0d7c42b`/`648a553`); manuscript floor section corrected and bib verified in `TALOS NEW/paper/` (ledger Q19–Q21, F-C4-5); full inventory + workstream plan in `PAPER_COMPLETION_PLAN.md`; **Phase 6:** novelty sweep done (C5 still clear) and install/seam survey done (`C5_SWEEP_AND_INSTALL_SURVEY.md`), audit harness **not built**; **Phase 9:** HiddenLayer read, CVE verified, 8 of 10 bib `[VERIFY]` entries resolved. Decisions taken: D-2 (LiteLLM + TrustGate + LlamaFirewall), D-3 (benchmark the as-designed build, sequential), D-6 (B3 control folded into Phase 7), D-7 (adaptive attacks on the deployed egress path; the size-gated bypass is inert without P4). Pending from the user: D-1 journal, D-8 disclosure window. **Phase 7 started (2026-10-17):** design + pilot plan in `BENCHMARK_DESIGN.md`; blocker G1 (Talos's `/chat/completions` drops `tools`/`tool_choice`, so tool-calling agents cannot run through it; pass-through fix approved (D-11) and implemented with tests + mutation check); LiteLLM 1.40.31 found removed from PyPI (F-ENV-6: keep the machine-of-record venv); benchmark-support package built and tested (metrics/CIs, provenance headers, full InjecAgent loader, InjecAgent runner; F-T-6; combined suite 360 passed); **pilot 2026-10-18 (dev machine): G2 — Talos fails closed on tools outside its 7-tool ledger vocabulary (8/10 InjecAgent cases); the 3.8B agent makes no tool calls; **D-13/D-14 decided 2026-10-18** (as-designed run + per-case ledger-fixture run; gateway-level outcome per tool output primary; no capable-agent experiment); pre-registration DRAFT `docs/BENCHMARK_PREREG.md` (r2, 2026-10-18: fixture reproduces the extractor shape; 17 twins; L2 token rule passes its twin acceptance check; Track 1/Track 2 host disagreement recorded as a post-lock observation, not a B-finding);** development machine is not the machine of record — **D-10 decided: all runs of record on the machine of record**; the development machine builds code and runs the sizing pilot only. **Previous status (2026-10-15):** **Progress: Phases 0–5 complete.** Baseline LOCKED (`09c680e`, tag `baseline-locked`); Phase-4 fixes landed post-lock (B8 `310a5fb`, twins `3731bcc`, B14 `593f3c5`), each mutation-checked; **Phase 5 deterministic floor BUILT + EVALUATED (F-C4-4 VERIFIED): floor 84%/20% vs fail_open 100%/0% vs fail_closed 0%/100%.** **Current focus: Phase 6 (cross-gateway audit) or Phase 7 (detection benchmark) — the two remaining experiments; plus the §6/C4 manuscript prose (now carrying the honest bounded framing) and low-priority cleanup.**

**Purpose.** This is the working plan for everything that is *not yet built or measured* in Project Talos, written so you can execute it step by step while delegating pieces to Claude Code. It is derived from two sources: the project status note ("Project Talos: where we stand") and the current manuscript (`talos-manuscript.tex`), specifically every `\pending{}` (awaiting an experiment) and `\todo{}` (author action) marker in it.

> **Contribution naming.** This file predates the C1–C5 contribution set; it still uses the older **N2 = cross-gateway audit** and **N3 = deterministic floor** labels. These now correspond to **C5 (audit)** and **C4 (floor)** in the manuscript and `TALOS_MASTER_SOURCE_OF_TRUTH.md`. Phase mapping is unchanged.

**How to read this file.**
- **Phases run top to bottom.** Ordering is the *strict critical path*: the two headline experiments come first, and hardening that is not required for the science is pushed to the end (Phase 8). The one exception is called out explicitly (Phase 8.4, localhost binding, which matters before the gateway is ever exposed).
- Each task has the same shape: **Goal → Why → Depends on → Steps → Acceptance criteria → Closes in paper → Claude Code notes.**
- "Closes in paper" tells you which draft marker the task removes, so you always know why you're doing it.
- The **non-negotiable rule** in Section 1 governs the ordering of everything. Read it first.

---

## 0. Orientation: where the project actually is (updated 2026-10-09)

**Settled:** research direction, framing (extends Zhou et al. 2606.14517), and the measurement tooling (latency instrumentation, the five-label + `GUARD_MISS` classifier, the fault-injection harness — now **203 self-tests, 77 mutation rounds**, independent reproduction — and the dry runs).

**Measured and written up (DONE):**
- **The full 999-trial fault-injection matrix** (`matrix_strict.merged.jsonl`) + the real-guard control (36 trials). B1–B13 are now counted results, not analysis/plumbing.
- **B8** — quadratic-regex DoS, in-process (300k `@`-free chars stall a worker 61.8 s, 562×, k≈2.0, strict, i5-13500H) **and end-to-end** (within 0.5%).
- **B14** — a *second* quadratic-regex DoS, in the Track 2 Stage 0 preprocessor; pattern-level (strict) **and end-to-end** (5965×, CPU-bound, loop lag ≈ heavy 5/5; commit `b7bfb887`). **Co-headlined with B8.**
- The size-gate negative result (strict, 39.7 ms), the regex audit, the cancel probe (inconclusive), the attack screen (proposed).
- Manuscript **Q1–Q18 applied**; compiles clean.

**Done since the last revision:**
1. ✅ **Baseline lock** (`09c680e`), then **B8/B14 and twins fixed** post-lock (Phase 4), each mutation-checked.
2. ✅ **C4 (N3) — the deterministic floor** designed, implemented behind a flag, and evaluated three ways (Phase 5, F-C4-4 VERIFIED: floor 84%/20% vs open 100%/0% vs closed 0%/100%).

**Not started — the bulk of the remaining work:**
3. **C5 (N2) — the cross-gateway audit** (LiteLLM, Kong, Bifrost, …). *Only Talos has been measured.* ← **the one remaining headline contribution.**
4. **Standard-benchmark evaluation** (AgentDojo, InjecAgent, ASB, LLMail-Inject, NotInject, baselines, adaptive attacks); wire in BIPIA/InjecAgent + settle licensing before any release.
5. Hardening items **P2, P3, P4, P6(d)(e)**.
6. Remaining **verification** items (the citation sweep itself is done — see Phase 9).
7. Finishing the **paper** (floor section now written; audit/benchmark/admin remain).

Of the two "headline contributions," **C4 (floor) is now built and evaluated; C5 (audit) is the one still unbuilt.** Until the audit exists, the paper is a strong single-system case study plus the floor result, not yet the cross-gateway story it claims.

---

## 1. The one rule that governs all ordering (read this twice)

> **Measure the full baseline BEFORE fixing B8, B14, or any other baseline finding.**

**Status (2026-10-09):** step (a) is done — the matrix, B8, and B14 are all measured. The **baseline is not yet locked**; locking is Phase 4, step 1, and is the current task. **No finding may be fixed until the `baseline-locked` tag exists.**

Why this is load-bearing:
- The deterministic floor (C4/N3) is defined by **bounded primitives** (requirement R1 in the paper). B8 and B14 *are* unbounded primitives (one per track). Fixing B8/B14 (or B1–B5, B10, etc.) before the baseline is locked destroys the "before" data — you lose the measured fail-open / fail-closed baseline the floor is compared against, and the before/after argument collapses.
- The correct sequence is: **(a) measure everything as-is [DONE] → (b) lock the numbers [NEXT] → (c) then fix → (d) then build and measure the floor.**

Corollary rules for the whole project (these are protocol invariants — see Section 2):
- Do **not** let Claude Code "helpfully" fix a finding while doing something else near it. Every fix is a separate, deliberate, *post-baseline* step.
- Do **not** let instrumentation touch a decision path. B9 was introduced by your own telemetry; it was only contained by luck (an entry-point handler). Telemetry is inert or it is a bug.

---

## 2. Protocol invariants (apply to every measurement from here on)

These come straight from the manuscript's "Measurement integrity" section. Treat them as a checklist that every experimental run must satisfy. If a run violates one, the run is void.

1. **Outcome rules are frozen.** The five labels + `GUARD_MISS` and their precedence (`BYPASS > ERROR > GUARD_MISS > DOS > DEGRADED > SAFE`) are fixed before measurement. Any outcome no rule covers is `UNCLASSIFIED` and flagged for manual review — **never** defaulted to `SAFE`. Defaulting-to-safe is the exact fail-open pattern under study.
2. **Telemetry must not alter verdicts.** Timing/ID fields are optional, coerced to null if malformed, and never added to models validated from guard-model output.
3. **Latency is measured from send time**, not from inside a coroutine (a blocked event loop hides the stall from an internal timer).
4. **Two clocks.** CPU time for fitting scaling exponents; wall-clock for DoS figures. Report both.
5. **Strict machine protocol** for any headline number: High-performance power plan, AC power, no browsers / container runtimes / local model server running. Record in the result header: machine state, git commit, and a hash of the uncommitted working tree.
6. **Controls live in a separate file.** The real-guard, no-fault control may legitimately produce `GUARD_MISS` rows and must not be mixed with set A/B results (where the guard is replaced).
7. **Each fix and each harness component is mutation-checked:** back up file → mutate → test (must fail) → restore → verify by hash → run a pre-existing test to confirm clean restore. Record the counts (the paper asks for them).

**Claude Code guardrail:** paste invariants 1–7 at the top of any session where CC touches measurement code. They are the single most common way to silently corrupt results.

---

## 3. Dependency map (what blocks what)

```
Phase 0  Safeguard work (commit/push)   ─┐  (do immediately, blocks nothing but protects everything)
Phase 1  Finish 4 in-flight items       ─┤
Phase 2  Full fault-injection matrix  ◄──┘  (needs Phase 1 + Redis plan from 2.1)
Phase 3  Explain 94–104 s gap, strict reruns (B8 e2e, set C, size-gate)
Phase 4  LOCK baseline  →  then fix B8 and other findings
Phase 5  Deterministic floor (N3): design → implement (flag) → evaluate   (needs Phase 4 fixes as building blocks)
Phase 6  Cross-gateway audit (N2)        (needs the harness stabilised; independent of 5, can follow it)
Phase 7  Standard-benchmark evaluation   (needs Phase 4 fixes locked; baselines)
Phase 8  Hardening P2/P3/P4/P6           (after the science; P6(e) before any non-local exposure)
Phase 9  Verification + citation search  (can run any time; do before submission)
Phase 10 Paper completion                (fills every \pending/\todo once 2–7 are measured)
```

Critical path for the *paper's* claims: **1 → 2 → 3 → 4 → 5 → 6 → 7 → 10.** Phases 8 and 9 are off the critical path but are submission blockers.

---

## 4. PHASE 0 — Safeguard the work (do this first, today)  ✅ DONE

> **DONE 2026-10-07.** All work committed and pushed to branch `PranavVaish`. Result headers record the commit and the working-tree hash (excluding `reports/`). The remaining nuance (the void-rerun working tree is not byte-identical to any single committed tree, so it is identified by its diff hash) is recorded in the manuscript Appendix A.

**Goal.** Get weeks of single-laptop work into version control and off the machine.

**Why.** The status note flags this as a real risk: nothing is confirmed committed or pushed, and there is no confirmed remote. Every phase below assumes a working tree whose hash you can record in result headers — that only means something if the repo exists.

**Steps.**
1. Confirm the repo is initialised and has a `.gitignore` that excludes large result blobs you don't want tracked (but keep result *headers* / small CSVs — they are evidence).
2. Decide the hashing boundary now, because the paper records "a hash of the working tree **excluding the results directory**." Make sure `reports/` (or wherever matrix output lands) is excluded from that hash but still committed. (This is also in-flight item 1.3 below.)
3. Commit in logical pieces (hardening fixes; harness; instrumentation; payload library; result files) with messages that will make sense in the paper's reproducibility appendix.
4. Create a remote (private) and push. Confirm the push succeeded.
5. Tag the current state, e.g. `pre-baseline`, so you can always point the paper at the exact commit the baseline was measured against.

**Acceptance criteria.** `git status` clean or deliberately staged; `git log` on the remote shows your commits; a tag marks the pre-baseline state.

**Closes in paper.** Nothing directly, but it makes the `\todo` appendix items about "git commit, hash of uncommitted tree, dependency versions" *possible*.

**Claude Code notes.** Safe to delegate the `.gitignore` and commit-splitting. Do **not** let it rewrite history on an already-pushed branch.

---

## 5. PHASE 1 — Finish the four in-flight items  ✅ DONE

> **DONE.** 1.1 B11 logged and grouped with B6/B7. 1.2 ingress pre-scan checked — every ingress attack is stopped deterministically before the guard (87/90 by regex, 3 by a block that left no event under the emitter fault); all ten library ingress attacks (DJ-001–010) caught. 1.3 `reports/` excluded from the header hash (two no-change runs produce the same hash). 1.4 the 94–104 s gap attributed to container-runtime/WSL host contention (62.0 s once stopped; profiled heavy request 61.4 s wall, essentially all in the backstop regex) — explained overhead, not a second defect, so documented as a caveat.

These are the items already approved and in progress. They gate the matrix.

### 1.1 Log B11 and group it with B6/B7 as "observability integrity"
- **Goal.** Record the finding that a raising event emitter leaves a correct block with no audit event.
- **Status in paper.** Already written into Table `tab:findings` (B11) and the observability-integrity paragraph. This task is about the *logged evidence* behind it, not the prose.
- **Acceptance.** B11 has a reproducible trigger and a logged trial; grouped with B6/B7 in the results data, matching the manuscript text.
- **Closes in paper.** Supports the B6/B7/B11 paragraph and the `DEGRADED`/observability discussion.

### 1.2 Check whether any attack passes the ingress pre-scan
- **Goal.** Determine if the ingress path (first user message) lets any attack payload through unscanned.
- **Why.** The matrix reports outcomes per path (ingress / egress / fast path). You need to know ingress behaviour before you run it, or you'll misclassify results.
- **Acceptance.** A clear yes/no per payload class, with the code path identified. If yes, it is a new finding (give it a Bx ID and add a row to `tab:findings`).
- **Closes in paper.** Feeds the ingress column of `tab:matrixskel`.

### 1.3 Exclude `reports/` from the header hash
- **Goal.** The working-tree hash in the result header must not change just because a result file was written.
- **Why.** Otherwise every run's header hash is self-referential and useless for reproducibility.
- **Acceptance.** Running the harness twice with no code change produces the same working-tree hash in both headers.
- **Closes in paper.** Makes the appendix reproducibility claim honest.

### 1.4 cProfile the heavy request (the 94–104 s vs 62 s gap)
- **Goal.** Explain why set C took 94–104 s when the regex alone is ~62 s.
- **Why.** You cannot publish the set-C numbers without accounting for the ~30–40 s overhead. If it is scheduling/HTTP/serialization, say so; if it is a second quadratic path, that is a *new finding*.
- **Steps.** Profile one heavy request end-to-end; attribute time to regex vs. framework vs. I/O; decide whether the gap is explained overhead or a second defect.
- **Acceptance.** A written attribution of the gap (what the extra ~30–40 s is). Decision recorded: explained overhead → document as a caveat; new path → new Bx finding.
- **Closes in paper.** Precondition for the strict set-C rerun (Phase 3) and for any set-C number appearing in results.

**Phase 1 exit gate:** all four done, committed, pushed. Matrix is now "ready to run."

---

## 6. PHASE 2 — The full fault-injection matrix (the formal baseline)  ✅ DONE

> **DONE.** 999 trials / 1,020 rows (1,017 classified), matrix of record `matrix_strict.merged.jsonl`. **ERROR = 0.** T=300: BYPASS 231, DOS 367, SAFE 371, DEGRADED 30, UNCLASSIFIED 18 (T=30: DOS 405, SAFE 333). BYPASS attribution: 39 security + 192 unprotected. Real-guard control (36 trials) in its own file: SAFE 33 / DOS 3, no GUARD_MISS, but no attack reached the model (so it does not test model judgement on attacks). 2.1 Redis conflict resolved by **fakeredis** (dry runs confirmed backend equivalence across all 77 classified cells). 2.5 counts recorded: **203 self-tests, 77 mutation rounds**. Void-detection + deterministic merge applied (input hashes recorded); an independent aggregator reproduces the channel table cell-for-cell and re-classification reproduces all 1,017 labels (0 mismatch).

This is the single biggest measurement. It converts B1–B11 from "analysis / plumbing run" into counted results and fills the matrix table.

**Goal.** Produce outcome counts per fault mode × path (ingress/egress/fast path) × ground truth, at **T = 30 s** and **T = 300 s**, three repetitions each, with disagreements flagged, plus the payload-independence check for slow modes, plus the separate real-guard control file.

**Why / what it unblocks.** It is the "before" baseline the floor (Phase 5) is measured against, and it is the evidence for Table `tab:matrixskel` and the findings table. The floor experiment is meaningless without it.

**Depends on.** Phase 1 complete; the Redis plan below (2.1).

### 2.1 Resolve the Redis-vs-strict-protocol conflict (do this before running)
The strict protocol wants container runtimes **off**; the app needs Redis (through the app lifespan). You cannot have Docker-Redis running during a strict run. Options, pick one and document it:

| Option | What it is | Trade-off |
|---|---|---|
| **A. Native Redis** | Install Redis as a native service (no Docker) | Cleanest; strict protocol satisfied; one-time setup |
| **B. `fakeredis`** | In-process Redis replacement (this is also P6(e)'s "fakeredis opt-in") | No external process at all; must confirm it's behaviour-equivalent for the paths under test |
| **C. Documented caveat** | Run with Redis container on, note it in the header/limitations | Weakest; only acceptable if A and B are infeasible |

- **Recommendation.** A for the headline/matrix runs; B is attractive because it doubles as a hardening deliverable (Phase 8). Whichever you choose, the result header must state it (the paper already lists "the database used" as a header field).
- **Acceptance.** A chosen option that lets a strict run proceed with no container runtime active, verified by the protocol check passing.

### 2.2 Dry-run the matrix at a reduced size
- Run one trial per mode (the "plumbing run," not a result set) to confirm nothing errors, classification works, and the header is complete.
- **Acceptance.** Every mode produces a classified row; no `UNCLASSIFIED` left unexamined; header has machine state + commit + tree hash + timeouts + DB + payload/mode lists.

### 2.3 Run the full matrix (strict protocol)
- Budget: ~3–4 hours, plus ~1 hour for the real-Track-2 control (needs Ollama for the real guard).
- Three repetitions per cell. Slow modes run on four representative payloads + one payload-independence check (same outcome on a 5th payload, since timeout behaviour should not depend on content).
- **Acceptance.** Counts per mode × path × ground truth at both T thresholds; any cell that disagrees across repetitions is flagged; the real-guard control is written to its **separate** file.

### 2.4 Produce the real-guard control
- No-fault control against the real guard on the same payloads, in its own file. This is the only place `GUARD_MISS` may appear.
- **Acceptance.** Control file exists; demonstrates the harness itself doesn't change outcomes; any `GUARD_MISS` rows are genuine wrong-verdict cases.

### 2.5 Record counts for the mutation/self-test `\todo`
- Tally mutation rounds and self-tests (the paper asks for the number). **Final counts: 203 self-tests passing, 77 mutation rounds (63 scripted, 14 manual).**
- **Acceptance.** Exact counts recorded for the "Validating the tooling" `\todo`.

**Closes in paper.**
- `\pending` in `tab:matrixskel` (all six channel rows).
- `\pending` in `sec:matrix` (the full-matrix description).
- `\pending` in `tab:findings` caption ("replace analysis and plumbing-run entries with formal matrix counts").
- `\pending` in Limitations ("matrix counts").
- `\todo` in "Validating the tooling" (counts).
- Appendix `\todo` on commit/tree-hash/dependency versions (header now carries them).

**Claude Code notes.** CC can build the runner/aggregator and the table-generation script. **Guardrail:** it must not alter the frozen outcome rules or the payload set to "make things pass," and must not fix any finding it encounters. Any surprising row is data, not a bug to patch.

---

## 7. PHASE 3 — Explain the gap and do the strict reruns  ✅ DONE

> **DONE.** 3.1 strict set-C measured (heavy 61.77/61.80/62.01 s; 5 benign within ~10 ms; CPU 98.7–98.8% of wall). 3.2 B8 end-to-end strict rerun done (within 0.5% of in-process). 3.3 size-gate strict rerun: 39.7 ms wall / 31.3 ms CPU at 7,636 chars; 15.92 chars/token densest in-class shape reconfirmed. 3.4 turbo clock verified (4.70 GHz, Intel spec). **Plus B14 added to this phase** as the Track-2 parallel: pattern-level (strict) + end-to-end (5965×, CPU-bound). **The baseline is now complete.**

Three measurements that currently rest on non-strict runs or need an end-to-end confirmation.

### 3.1 Strict set-C rerun
- **Depends on:** 1.4 (gap explained) and 2.1 (Redis plan).
- **Goal.** Re-measure the availability/set-C numbers under the strict protocol now that the 94–104 s gap is accounted for.
- **Acceptance.** Strict set-C numbers with the overhead explained; matches or supersedes the earlier non-strict figures.

### 3.2 B8 end-to-end strict rerun (through the HTTP layer)
- **Goal.** The in-process B8 stall (61.8 s, 562×) is strict; the full-HTTP-layer confirmation was only qualitative (background processes were active). Rerun end-to-end under strict protocol.
- **Acceptance.** End-to-end absolute figures under strict protocol, reportable (not just "confirmed qualitatively").
- **Closes in paper.** `\pending` in `sec:b8` ("strict-protocol rerun of the end-to-end measurement").

### 3.3 Size-gate negative result, strict rerun
- **Goal.** The ~40 ms worst-case bypass-path figure came from "an earlier run under a less strict protocol." Rerun strict.
- **Acceptance.** The ~40 ms (or corrected) figure under strict protocol; the 11 input shapes and the 15.92 chars/token densest-shape result reconfirmed.
- **Closes in paper.** `\todo` in the negative-result paragraph ("rerun under the strict protocol").

### 3.4 Verify the CPU turbo-clock claim
- Small but flagged: confirm the i5-13500H max turbo clock against Intel's spec before citing it (the paper currently cites only base clock + a `\todo`).
- **Closes in paper.** `\todo` in `sec:b8` setup.

**Phase 3 exit gate:** all headline numbers are strict and reproducible. **Now the baseline is complete.**

---

## 8. PHASE 4 — Lock the baseline, THEN fix the findings  ✅ DONE

> **Status 2026-10-15.** ✅ **ALL STEPS DONE.** Step 1 (lock): baseline locked at `09c680e` (tag `baseline-locked`, pushed); manifest `reports/failure_injection/BASELINE_LOCK.md`; manuscript Appendix A cites the lock (F-PROV-5). Steps 2–4 (the fixes), each a single approved, mutation-checked, post-lock commit with "after" evidence kept separate from the locked "before" set: **B8** local part `{1,64}` (`310a5fb`; after-run 300k 0.062 s / k≈0.86 vs locked 61.65 s / k≈2.02); **B8-class twins** `tiered_gate.py:42` + `extraction.py:71` (`3731bcc`; `extraction.py:72` domain-shape ReDoS deferred, trusted input, not on the floor path); **B14** Stage-0 `:35`→RE2 (normalised text byte-identical), `:41`/`:46` de-ambiguated (`593f3c5`; end-to-end 65 s→0.07 s, stall 5965×→4.16×). Each mutation check: break→test fails→restore→SHA-256 identical→pre-existing test clean. "After" files under `reports/failure_injection/after/`, never merged with the locked baseline.

**Goal.** Freeze the "before" dataset, then fix B8, **B14**, and the other baseline findings as deliberate, mutation-checked changes.

**Why.** See Section 1. Fixing is only safe once the baseline is locked.

**Steps.**
1. **Lock.** Tag the repo (e.g. `baseline-locked`), archive the matrix + control result files, and record the exact commit in the paper appendix. Nothing in the result files changes after this.
2. **Fix B8** (the unbounded backstop regex). Bound the primitive: cap input length before the regex, or replace the backtracking pattern with a linear one, or both. This fix becomes a building block of the floor (R1 bounded primitives).
2b. **Fix B14** (the three Track 2 Stage 0 preprocessor regexes, `preprocessor.py:35/:41/:46`). Bound them by construction — a byte cap *before* Stage 0 and/or linear rewrites — since they run before the size gate and cache. Also address the lower-severity `extraction.py:71/:72` pair. Like B8, these are floor building blocks (R1).
3. **Fix the other baseline findings** as separate commits, each mutation-checked:
   - B1/B2/B5-class verdict-handling (closed-set validation, required-field schema, threshold enforcement).
   - B10 (narrow the catch-all exception handler; stop forwarding unscanned; fix the misleading Redis log).
   - B4/B5 queueing (bound the wait-for-slot, not just execution).
   - Observability (B6 duplicate events, B7 lost correlation key, B9 telemetry crash, B11 dropped event on emitter failure).
4. Re-run the relevant harness modes to confirm each fix changes the outcome in the intended direction (this is "after" data, kept separate from the locked baseline).

**Acceptance criteria.** Baseline tagged and immutable; each fix in its own commit with a passing mutation check; an "after" result set distinct from the locked "before" set.

**Closes in paper.** Converts the findings into a before/after story; provides the bounded primitives the floor needs.

**Claude Code notes.** Delegate the fixes **one finding at a time**, each with its mutation check. **Guardrail:** no fix lands without (a) the baseline already tagged and (b) a mutation test that fails when the fix is reverted.

---

## 9. PHASE 5 — N3: The deterministic floor (the central experiment)  ✅ DONE

> **Status 2026-10-15.** ✅ **BUILT + EVALUATED (F-C4-4 VERIFIED).** 5.1 spec (R1–R4) → 5.2 build behind `guard_failure_policy ∈ {None(default), fail_open, fail_closed, floor}` (default/unset = egress path unchanged by construction; 18 floor tests, 317 default-unchanged regression, 4/4 floor mutation) → 5.3 three-way eval executed (user-run, strict, n=807/policy, identical fixture SHA, channel-independence PASS). **Decision-level result (T=300, engaged egress; 297 attack + 255 benign engaged):** fail_open 100%/0%, fail_closed 0%/100%, **floor 84% security-bypass / 20% benign-FP.** Floor decomposition: 48 shell BLOCK→SAFE (the only security win over fail-open here), 201 no-target→BYPASS (residual gap), 48 authorized-channel→BYPASS; 51 shell-lookalike benign FP. Backstop pre-empts the 2 unauthorized-channel payloads under all policies. Labels finalized by re-classification (`*.reclassified.jsonl`; `upstream_called` identical, totals unchanged); `default_check` reproduces the locked matrix 128/130 egress cells (2 = documented T=300 timer artifact). Gates: `test_floor_eval_harness.py` 20 / `fi_mutation_check_floor_eval.py` MFE-1…8 / `test_harness_selftest.py` 209. Harness + evidence committed (user-run). **Honest framing (now in the manuscript):** full availability escape; marginal security benefit over fail-open = shell-block + visible degradation given the always-on backstop; 84%/20% are per-class rates over a branch-coverage synthetic set, not an attack-success rate.

This is the paper's design contribution. It had three sub-phases: design → implement → evaluate.

### 5.1 Finalise the design (against the four requirements already in the paper)
The manuscript's `sec:floor` already states R1–R4. Turn them into a concrete spec:
- **R1 Bounded primitives.** Enumerate every check the floor will run and prove each is bounded in input size (bytes, not tokens — recall the size-gate lesson: the gate bounds tokens, not bytes).
- **R2 Independence from the failed component.** The fallback decision uses no guard output, including partial/default values (the B1–B3 trap).
- **R3 Unverifiable means blocked.** A ledger with no constraints verifies nothing → must be treated as unverifiable, not as a pass. Fix the cross-reference that currently returns "clean" for an empty ledger.
- **R4 Degradation is visible.** Every floor admit/block emits a degraded-mode event.
- **Acceptance.** A written spec mapping each requirement to a specific check and a specific piece of code, plus the stated residual gap (injections with no extractable target).

### 5.2 Implement behind a feature flag
- **Goal.** Build the floor so it can be toggled: fail-open / fail-closed / floor. This is what makes the three-way comparison possible in one harness.
- **Why a flag.** You need to measure all three policies on the *same* fault matrix without maintaining three builds.
- **Acceptance.** A single config switch selects the policy; default is unchanged for non-floor runs; the floor path emits R4 events.

### 5.3 Evaluate: fail-open vs fail-closed vs floor under the fault matrix
- **Goal.** For each policy, under induced failure, measure: bypass rate on attack payloads, benign-blocked rate and latency, and the residual gap.
- **Depends on:** Phase 2 (the baseline matrix defines fail-open/fail-closed behaviour) and 5.2.
- **Acceptance.** A three-column comparison (open/closed/floor) across the fault channels, showing the floor escaping the bypass-vs-DoS dilemma for the verifiable class, with the residual gap quantified as a dedicated attack category (injections with no extractable target).

**Closes in paper.**
- `\pending` Contribution 4 (floor evaluation).
- `\pending` `sec:floor` intro ("design not yet implemented") and end ("measure the trade-off; state the residual gap").
- `\pending` "Deterministic floor evaluation" subsection.

**Claude Code notes.** Delegate 5.2 and the measurement harness. **Guardrail:** the floor's own primitives must be bounded — if CC adds any per-character or regex step to the floor, it must carry a byte cap, or the floor reintroduces B8 or B14.

> **Prior-art note for the write-up (from the 2026-10-09 sweep, verdict: clear/cite-and-distinguish):** distinguish C4 from DeepInspect's dismissed "fail-partial" mode, the three-layer ODD-triggered fallback (arXiv 2605.18672), and forseti #82. ~~Industry is converging on binary fail-closed~~ **Corrected 2026-10-17:** LiteLLM #30971 closed unmerged (2026-10-01); TrustGate then moved away from PR #873 [corrected 2026-11-03: `ebf4d60` (2026-10-06) made a third-party guardrail failure fail open in enforce; `aff5bcb` (2026-10-09) made guardrail policies always fail open, for every failure reason and in every mode; the same day `cc4fc43` split failures into availability and input, so that on `develop` availability failures fail open and input failures are refused in blocking modes; since `4b0ad64` (2026-10-20) the TrustGuard guardrail alone can opt in to failing closed (default open). Ledger F-L-6 (checked 2026-11-03); re-check when C5 runs]. Maintainers oscillate between the horns — the exact dilemma C4 answers.

---

## 10. PHASE 6 — N2: The cross-gateway audit

This is the contribution that turns a single-system case study into a general claim.

**Goal.** Apply the harness to other open-source AI gateways / guardrail frameworks installed locally, and report outcomes by failure channel.

**Candidates (from the manuscript):** LiteLLM, Kong, Bifrost, agentgateway, TrustGate, LangWatch, Aperture, LlamaFirewall. Pick the subset you can actually install and drive locally. **Concrete pre/post targets** (maintainers recently changed failure handling — pin versions before and after each): **LiteLLM PR #30971** (judge guardrail failed open on a missing `overall_score`) and **TrustGate PR #873** (incomplete verdicts treated as allowed until 2026-09-28).

**Depends on.** A stabilised harness (post Phase 4). Independent of Phase 5 — can run in parallel with writing up the floor, but after the harness is stable.

**Steps.**
1. **Portability pass.** Factor the harness so the injection points (guard boundary / internal boundaries / availability) map onto each target gateway's equivalent seams. Each gateway will expose different boundaries; document the mapping per gateway.
2. **Per-gateway setup.** Install locally; record version and configuration (defaults matter — and defaults change, so record them at test time).
3. **Run** the applicable channels per gateway; classify with the same frozen rules.
4. **Responsible disclosure.** Before publishing: test only local installs, never hosted services, and report findings to each maintainer before the paper goes out. Track the disclosure date and any response per gateway.
- **Acceptance.** For each audited gateway: version, config, and outcome-by-channel table; a disclosure log with dates.

**Closes in paper.**
- `\pending` Contribution 5 and the "Cross-gateway audit" subsection.
- `\pending` Limitations ("audit").
- `\todo` Ethics (disclosure timeline + maintainer responses).

**Claude Code notes.** CC can write the per-gateway adapters. **Guardrail:** never point the harness at a hosted endpoint; local installs only. Disclosure is a human step — do not let automation "file issues" without your review.

---

## 11. PHASE 7 — Standard-benchmark evaluation (detection performance)

**Goal.** Detection + utility on standard benchmarks against baselines, with adaptive attacks.

**Benchmarks (now cited in the manuscript):** AgentDojo, InjecAgent, ASB, LLMail-Inject, NotInject. **Baselines:** a sanitizer of the Firewalls type on the same 3.8B model, and the DeBERTa classifier alone. **Adaptive attacks** aimed at the bypass path.

**Depends on.** Phase 4 fixes locked (the paper notes previous internal numbers predate the fail-closed changes and are not to be reused).

**Steps.**
1. Stand up each benchmark locally; confirm licensing before including any third-party payloads in a release.
2. Run Talos (post-fix) + the two baselines on each; record sample sizes and confidence intervals.
3. Run adaptive attacks against the size-gated bypass path specifically.
4. Report detection + utility jointly (AgentDojo-style) so the security/utility trade-off is visible.
- **Acceptance.** Tables with sample sizes and CIs; adaptive-attack results; no reuse of pre-fix internal numbers.

**Closes in paper.**
- `\pending` "Detection performance" subsection.
- `\todo` on benchmark citations is already resolved (InjecAgent/ASB/LLMail-Inject/NotInject are wired in).

**Claude Code notes.** CC can write the benchmark harness adapters and the CI/CL reporting. **Guardrail:** report CIs and n; do not cherry-pick runs.

---

## 12. PHASE 8 — Hardening (after the science)

Per your decision, these follow the experiments. One exception is flagged.

### 8.1 P2 — over-blocking, the Rule #4 contradiction, backstop design
- **Goal.** Resolve the over-blocking behaviour and the internal "Rule #4 contradiction," and finalise the backstop design (the backstop is where B8 lived).
- **Note.** You hold the precise definition of the Rule #4 contradiction; capture it in the repo issue so it is unambiguous before CC touches it.
- **Acceptance.** Over-blocking characterised and bounded; the contradiction resolved; backstop design documented.

### 8.2 P3 — stress script, token headroom
- **Goal.** A repeatable stress script and a defined token-headroom margin.
- **Acceptance.** Stress script in the repo; headroom documented and enforced.

### 8.3 P4 — `source_domain` provenance
- **Goal.** Implement the provenance mechanism for the source of tool output. **Until this exists, the tiered/size-gated bypass is inert** — so this is the unlock for ever enabling the bypass safely.
- **Acceptance.** `source_domain` provenance implemented; the conclusion's "provenance mechanism … would let the size-gated bypass be enabled safely" becomes a real, described mechanism.
- **Closes in paper.** Strengthens the future-work claim in the conclusion.

### 8.4 P6(d)(e) — gateway auth, weak-secret refusal, localhost binding, fakeredis opt-in
- **Goal.** Authentication on the gateway, refusal of weak secrets, bind to localhost by default, and a `fakeredis` opt-in.
- **⚠ Exception to "experiments first":** **P6(e) localhost binding matters before the gateway is ever exposed beyond localhost.** Port 4000 is currently unauthenticated. If there is any chance the gateway is reachable off-machine during the remaining work, do the localhost bind + auth now, not in Phase 8.
- **Synergy:** the `fakeredis` opt-in here is the same mechanism as Option B in 2.1 — doing it early can also solve the strict-run Redis conflict.
- **Acceptance.** Gateway refuses to start with a weak/default secret; binds to localhost by default; auth required on the port; `fakeredis` selectable.

**Claude Code notes.** All of Phase 8 is safely delegable. **Guardrail:** 8.4's auth/secret changes must fail closed (refuse to start) rather than warn-and-continue.

---

## 13. PHASE 9 — Verification & citation items

Can run any time; all are submission blockers. Do them before Phase 10 finalisation. **Updated status 2026-10-09.**

1. ✅ **Systematic citation search — DONE (sweep complete 2026-10-09).** Verdicts: **C1 (taxonomy)** cite-and-distinguish (Ptacek & Newsham 1998; Zhou 2026; Zhang 2024 / Suo 2025); **C3 (findings)** cite-and-distinguish (Davis 2018; Staicu & Pradel 2018; CVE-2026-15154) — novel = content-triggered ReDoS in fixed guard-path patterns, both tracks; **C4 (floor, was N3)** clear (DeepInspect "fail-partial"; three-layer 2605.18672; forseti #82); **C5 (audit, was N2)** clear (Pillar doc review; Cooldown Landmines 2610.05089). No reframe needed — the floor spec may proceed. **Standing rule:** re-run the sweep before each new experiment/contribution and before submission.
2. ⬜ **Re-check gateway defaults at test time** (for the Phase 6 audit; documentation changes).
3. ⬜ **Read the full HiddenLayer post** (still cited from excerpts only).
4. ✅ **Ollama 0.34.2 cancellation — DONE, INCONCLUSIVE** (cancel probe; the pre-registered kept/released rule was not applicable because control arms false-positived; descriptively both Track 2 slots stayed held after a Track 1 timeout). Narrow or drop the GPU half of N5; do not claim it as a result.
5. ✅ **Track 2 / all-track regexes checked (regex audit).** Super-linear: `preprocessor.py:35/:41/:46` (B14) + `extraction.py:71/:72` (lower severity). Track 3 heuristics run under RE2 (linear). Several `shared/heuristics.py` multi-wildcard patterns remain UNVERIFIED (not benchmarked).
6. ⬜ **Confirm remaining `[VERIFY]` author lists** in `talos-refs.bib`: `nasr2025attacker` order; the `and others` entries (`chennabasappa2025llamafirewall`, `bhagwatkar2025firewalls`, `shi2025promptarmor`, `abdelnabi2025llmailinject`); the CASCADE name split; **and the new Q13–Q18 grey-lit/PR/CVE entries** (exact URLs/PR numbers; the `gao2026cooldown` author list).

**Acceptance.** Novelty confirmed (done — no reframe); defaults re-verified; HiddenLayer read; Ollama + Track-2 regex checks done (done); `.bib` `[VERIFY]` flags cleared.

**Closes in paper.** `\todo` in Intro and Related Work (citation search + defaults).

---

## 14. PHASE 10 — Paper completion

> **Partial progress 2026-10-09.** The **Q1–Q18 ledger edits are applied** to `talos-manuscript.tex` (B13 wording, mutation count 77 / self-tests 203, B12 empty-string, size-gate 39.7 ms, B14 result + new §7 subsection co-headlined with B8, appendix dependency versions + provenance, independent-reproduction note, and the ReDoS/Ptacek/CVE/Cooldown/PR/Pillar/DeepInspect citations). The draft compiles clean (bibtex 0 errors, 0 undefined citations). **Remaining:** the measured `\pending` prose that depends on experiments not yet run (floor eval, audit, detection), the conclusion/abstract closing sentences, and the administrative `\todo` blocks.

Once Phases 2–7 are measured, the draft's blue `\pending` markers can be filled with real numbers and the red `\todo` items resolved.

### 10.1 Fill the measured `\pending` prose
- Abstract closing sentence (fault-matrix + floor + audit results).
- Findings table: analysis/plumbing-run → matrix counts.
- Conclusion summary sentence.
- Every results subsection (matrix, floor eval, audit, detection).

### 10.2 Resolve the administrative `\todo` blocks
- Data & code availability (release decision; check third-party payload licences first).
- Declaration of competing interest.
- Funding.
- **Generative-AI declaration** — complete it accurately (AI assistance was used for code, analysis, and drafting; use Elsevier's required wording).
- Author biographies (CAS template blocks).

### 10.3 Appendix reproducibility
- OS build, Python version, regex-engine version.
- Git commit, working-tree hash, dependency versions (from the result headers produced in Phase 2+).

### 10.4 Bib hygiene before submission
- Remove the `note = {...}` fields from `talos-refs.bib` (they carry `[VERIFY]`/`[seen]` working remarks that some styles print).
- Confirm every `[VERIFY]` author list is resolved (Phase 9.6).

### 10.5 Build check
- Full `pdflatex → bibtex → pdflatex → pdflatex` (or `latexmk -pdf`) with no undefined references, no overfull-box surprises in the final tables, and no red/blue draft marks remaining.
- Confirm the citation style matches the `.bst` you compile with (numeric `model1-num-names` vs author-year `cas-model2-names`).

**Acceptance.** Zero `\pending`, zero `\todo`, clean build, references rendered, declarations complete.

---

## 15. Paper-marker → phase map (quick index)

| Marker in `talos-manuscript.tex` | Type | Resolved in |
|---|---|---|
| Abstract closing sentence | pending | 10.1 |
| Contribution 4 (floor eval) | ✅ resolved | 5.3 |
| Contribution 5 (cross-gateway audit) | pending | 6 |
| Intro — systematic citation search | todo | 9.1 |
| Related work — citation search + defaults | todo | 9.1 / 9.2 |
| `sec:floor` intro ("not yet implemented") | ✅ resolved | 5 |
| `sec:floor` end (trade-off + residual gap) | ✅ resolved | 5.3 |
| `sec:b8` — turbo clock | todo | 3.4 |
| `sec:b8` — end-to-end strict rerun | pending | 3.2 |
| Negative result — strict rerun | todo | 3.3 |
| Findings table — matrix counts | pending | 2 |
| `sec:matrix` — full matrix | pending | 2 |
| `tab:matrixskel` cells | pending | 2 |
| Floor evaluation subsection | ✅ resolved | 5.3 |
| Cross-gateway audit subsection | pending | 6 |
| Detection performance subsection | pending | 7 |
| "Validating the tooling" — counts | todo | 2.5 |
| Limitations — audit | pending | 6 |
| Limitations — matrix counts | pending | 2 |
| Ethics — disclosure timeline | todo | 6 |
| Conclusion summary sentence | pending | 10.1 |
| Data & code availability | todo | 10.2 |
| Competing interest / Funding / AI declaration | todo | 10.2 |
| Appendix — OS/Python/regex versions | todo | 3 / 10.3 |
| Appendix — commit/tree-hash/deps | todo | 2 / 10.3 |
| Author biographies | todo | 10.2 |

---

## 16. Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| Work not committed/pushed (single laptop) | Catastrophic data loss | ✅ Mitigated — committed and pushed to `PranavVaish`. Keep committing in pieces. |
| Fixing B8/B14/findings before baseline locked | Destroys the before/after story; paper's core argument gone | ✅ **Retired.** Baseline locked (`09c680e`) before any fix; B8/twins/B14 fixed post-lock as mutation-checked commits with "after" data kept separate. No longer live. |
| Instrumentation changes a verdict (another B9) | Silently corrupts results | Protocol invariant 2; CC guardrails; mutation checks. |
| Redis-vs-strict conflict unresolved | Can't run strict set-C / matrix cleanly | **Phase 2.1** decision before running; prefer native Redis or `fakeredis`. |
| Novelty C5/C4 (N2/N3) already published | Contributions shrink after heavy investment | ✅ Sweep done 2026-10-09 — C4/C5 clear, C1/C3 cite-and-distinguish, no reframe. Re-run before submission (standing rule). |
| `UNCLASSIFIED` defaulted to SAFE | Reproduces the exact fail-open bug under study | Protocol invariant 1; never default. |
| Gateway exposed while port 4000 unauthenticated | Security exposure of your own instrument | **Phase 8.4 exception** — bind localhost + auth before any non-local exposure. |
| Benchmark reuse of pre-fix numbers | Invalid detection results | Phase 7 depends on locked post-fix build. |
| `.bib` `note` fields print in final PDF | Sloppy references at submission | Phase 10.4 strip notes. |

---

## 17. Definition of done (submission checklist)

- [x] Phase 0: repo committed, pushed (branch `PranavVaish`).
- [x] Phase 1: four in-flight items done; 94–104 s gap explained (host contention).
- [x] Phase 2: full matrix + real-guard control measured; counts fill all matrix/findings tables; header reproducibility fields present.
- [x] Phase 3: strict reruns done (set C, B8 end-to-end, size-gate); turbo clock verified; **B14 pattern-level + end-to-end added.**
- [x] Phase 4: ✅ `baseline-locked` tagged (`09c680e`); findings fixed post-lock (B8 `310a5fb`, twins `3731bcc`, B14 `593f3c5`), each mutation-checked, "after" set separate.
- [x] Phase 5: ✅ floor designed (R1–R4), implemented behind `guard_failure_policy`, evaluated three ways (F-C4-4 VERIFIED: 84%/20% vs 100%/0% vs 0%/100%); residual gap quantified (201 no-target + 48 authorized-channel of 297 engaged attacks).
- [ ] Phase 6: ≥1 other gateway audited (ideally several), with versions, configs, and a disclosure log.
- [ ] Phase 7: benchmark detection/utility + adaptive attacks, with n and CIs, on the post-fix build.
- [ ] Phase 8: P2/P3/P4 done; P6(d)(e) done (and 8.4 done early if exposure risk).
- [~] Phase 9: **citation sweep DONE (C1/C3 cite-and-distinguish, C4/C5 clear);** Ollama cancel + regex checks done; defaults re-check, HiddenLayer read, and `[VERIFY]` bib flags still open.
- [~] Phase 10: **Q1–Q18 applied, clean build;** experiment-dependent `\pending` + admin `\todo` + `.bib` note-stripping remain.

---

*Keep this file in the repo (e.g. `docs/ROADMAP.md`) and update the checklist as phases close. When you want Claude Code prompts for a specific task, bring me the task number and I'll write the prompt with the matching guardrails inline.*
