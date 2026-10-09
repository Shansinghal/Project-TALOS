# Implementation/Project_Flow.md — Project Talos: Development Plan & Execution Workflow

> **Placement:** `.claude-code/Implementation/Project_Flow.md`. Phase ordering follows `TALOS_BUILD_AND_TEST_ROADMAP.md` (authoritative for order); this file is the execution tracker and records **current verified status**. Status flags: ✅ done (evidence) · ⬜ not started · 🔒 blocked (waiting on a prerequisite). Do not advance a phase until its prerequisites and acceptance criteria are met. Do not duplicate the roadmap's full prose — reference its sections.

---

## 0. The one rule that governs ordering

**Measure the full baseline before fixing B8, B14, or any finding.** The deterministic floor (C4) is defined by *bounded primitives* (R1); B8 and B14 are the unbounded primitives. Fixing before the `baseline-locked` tag destroys the before/after comparison. Sequence: **measure as-is → lock → fix → build & measure the floor.** Corollaries: no "helpful" fix while doing something nearby; instrumentation never touches a decision path.

## 1. Status snapshot (2026-10-09)

- **Done & verified:** harness (C2), full matrix (C3 baseline), real-guard control, B8 (in-process + end-to-end), size-gate strict, regex audit, **B14 pattern-level + end-to-end**. Manuscript Q1–Q18 applied; B14 co-headlined.
- **Immediate next (unblocked):** **baseline lock** (roadmap Phase 4 step 1) — B14 end-to-end was the last pre-lock blocker and is now done.
- **Not started:** C4 floor (spec→flag→eval), C5 audit, benchmark evaluation, Phase 8 hardening, remaining Phase 9 verification, Phase 10 assembly.

## 2. Dependency order (critical path for the paper)

`Phase 0 → 1 → 2 → 3 → 4(lock→fix) → 5(floor) → 6(audit) → 7(benchmarks) → 10(assembly)`; Phases 8 (hardening) and 9 (verification) are off-path but are submission blockers (8.4 localhost/auth before any non-local exposure).

---

## 3. Phases (objective · paper ref · prereqs · files · steps · I/O · verification · tests · evidence · research implication · risks · deps · completion gate)

### Phase 0 — Safeguard the work ✅
Objective: all work in version control on a remote. Paper ref: Appendix A reproducibility. Prereqs: none. Status: ✅ committed and pushed to branch `PranavVaish` (F-PROV-4). Completion gate: `git log` on remote shows commits; pre-baseline state identifiable. **User runs all git.**

### Phase 1 — In-flight items ✅ (gate the matrix)
Objective: B11 logged/grouped; ingress pre-scan checked; `reports/` excluded from header hash; the 94–104 s gap explained. Paper ref: §5, §7.3, Tables 5/7. Status: ✅ — gap attributed to container/WSL host contention (62.0 s once stopped; F-B8-4); header hash excludes results dir; ingress deterministic-stop confirmed (F-M-11/12). Completion gate: all four done, committed → matrix ready.

### Phase 2 — Full fault-injection matrix ✅ (C3 baseline)
Objective: outcome counts per mode × path × ground truth at T=30 and T=300, 3 reps, with the real-guard control in a separate file. Paper ref: §7.3, Tables 5–9. Prereqs: Phase 1; Redis plan (chose **fakeredis**, which doubles as hardening P6(e)). Files: `tests/failure_injection/*`. Verification: ERROR=0; dry-run equivalence; void-detect + merge; independent reproduction. Evidence: `matrix_strict.merged.jsonl`, `control_real_track2.jsonl`. Tests: §3–§4 of Test.md. Completion gate: ✅ counts fill all matrix/findings tables; header reproducibility fields present.

### Phase 3 — Gap explained & strict reruns ✅
Objective: strict set-C, B8 end-to-end, size-gate, turbo-clock. Paper ref: §5, §7.2, Appendix. Status: ✅ — set-C strict (F-B8-2); B8 end-to-end strict (within 0.5%); size-gate 39.7 ms strict (F-SG-1); turbo clock 4.7 GHz cited (F-ENV-1). **Plus B14 pattern-level + end-to-end (F-B14-*), added to this phase as the Track-2 parallel.** Completion gate: ✅ all headline numbers strict and reproducible → **baseline is complete.**

### Phase 4 — Lock baseline, THEN fix 🔒→⬜ (NEXT)
Objective: freeze the before-set, then fix B8/B14 and the other findings as deliberate, mutation-checked, post-lock changes. Paper ref: before/after story; provides C4's bounded primitives. Prereqs: Phases 2–3 ✅ (now met). Steps: (1) **tag `baseline-locked`**, archive matrix + control, record the commit in Appendix A; (2) fix B8 (cap input length before the regex and/or replace the backtracking pattern); (3) fix B14 (bound the three Stage 0 patterns — byte cap or linear rewrite; by construction, not assumed); (4) fix B1/B2/B5-class verdict handling, B10 catch-all, B4/B5 queueing, observability B6/B7/B9/B11 — **each its own commit with a mutation check**; (5) re-run affected modes as "after" data, kept separate from the locked baseline. Verification/acceptance: baseline tagged and immutable; each fix in its own commit with a passing mutation check. Tests: mutation + targeted re-runs (Test.md §2, §4). Risks: fixing before lock (forbidden); a fix that adds an unbounded primitive. Deps: blocks Phase 5. **Completion gate + approval checkpoint:** `baseline-locked` tag exists; the user has run and pasted each mutation check. **User runs all git/commands.**

### Phase 5 — C4 deterministic floor ⬜ (central experiment)
Objective: spec (R1–R4) → implement behind a feature flag (fail-open / fail-closed / floor) → evaluate three ways under the fault matrix. Paper ref: §6 + the two `\pending` floor blocks. Prereqs: Phase 4 fixes (bounded primitives). Steps: finalize the spec mapping each R to a concrete check and code; implement the flag (default unchanged); measure bypass rate on attacks, benign-blocked rate + latency, and the residual gap (injections with no extractable target) as a dedicated attack category. Guardrail: the floor's own primitives must be bounded (byte caps) or it reintroduces B8/B14. Acceptance: a three-column comparison showing the floor escaping the dilemma for the verifiable class, residual gap quantified. Evidence: none yet — **do not report until measured.** Completion gate: floor evaluated; `\pending` floor blocks fillable.

### Phase 6 — C5 cross-gateway audit ⬜
Objective: apply the harness to local installs of other gateways; outcomes by channel. Paper ref: §7 audit `\pending`, Limitations, Ethics. Prereqs: stabilized harness (post Phase 4); independent of Phase 5. Steps: portability pass (map injection seams per gateway); per-gateway install + record version/config; run applicable channels with the frozen rules; **responsible disclosure before publication** (local only; track dates). Concrete targets with recent fail-open fixes: LiteLLM PR #30971, TrustGate PR #873 (test pre/post). Acceptance: per-gateway version/config + outcome-by-channel table + disclosure log. Completion gate: ≥1 (ideally several) audited; disclosure logged.

### Phase 7 — Benchmark evaluation ⬜
Objective: detection + utility vs baselines, with adaptive attacks. Paper ref: §7 detection `\pending`. Prereqs: Phase 4 locked post-fix build (pre-fix numbers unusable). Steps: stand up AgentDojo/InjecAgent/ASB/LLMail-Inject/NotInject locally (check licences); run Talos + baselines (Firewalls-type sanitizer on the same 3.8B; DeBERTa alone); adaptive attacks on the bypass path; report jointly with n and CIs. Completion gate: tables with n/CIs; no pre-fix reuse.

### Phase 8 — Hardening ⬜ (after the science; 8.4 earlier if exposure risk)
P2 over-blocking/Rule-#4/backstop design; P3 stress script/token headroom; P4 `source_domain` provenance (unlocks the size-gated bypass; option (a) signed stamp); P6(d)(e) auth, weak-secret refusal, **localhost bind**, fakeredis opt-in. Guardrail: auth/secret changes fail closed (refuse to start). **8.4 is a blocker before any non-local exposure.**

### Phase 9 — Verification & citation ⬜ (any time; submission blocker)
Systematic citation search to confirm C1/C3 distinctions and C4/C5 novelty (novelty-watch sweep complete 2026-10-09; repeat before each step and before submission); re-check gateway defaults at test time; read the full HiddenLayer post; re-test Ollama 0.34.2 cancellation; clear `[VERIFY]` bib authors (nasr2025attacker order; the "and others" lists; CASCADE name split; the new grey-lit/PR/CVE URLs added this pass).

### Phase 10 — Paper completion ⬜
Fill measured `\pending` prose (abstract close, findings table, conclusion, floor/audit/detection subsections); resolve admin `\todo` (data/code availability, competing interest, funding, generative-AI declaration, author bios); appendix reproducibility; strip `note=` fields from the bib; final `latexmk` clean build with the correct `.bst`; zero `\pending`/`\todo`.

## 4. Approval checkpoints

Phases 4 (lock + each fix), 5 (spec sign-off before implementing), 6 (disclosure), and any architecture change require an explicit approval checkpoint per `AGENTS.md` §7 and the change-management procedure. The agent prepares; **the user executes and approves.**
