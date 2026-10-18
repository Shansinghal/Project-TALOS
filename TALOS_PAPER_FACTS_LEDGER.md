# Talos — Paper Facts Ledger

Every verified fact the paper relies on, its source, its status, and where it goes in the manuscript.
Updated each time a new PAPER FACTS block arrives. **Last updated: 2026-10-17** (F-C4-5 floor breakdown; Q19–Q21 applied to the manuscript copy in `paper/`; bib verified; N-5b updated: LiteLLM #30971 closed unmerged, TrustGate reversed to always-fail-open; 2026-10-17 novelty sweep logged). Earlier: 2026-10-09 baseline LOCKED at `09c680e` (tag `baseline-locked`); B14 end-to-end folded in; Q1–Q18 applied; B14 co-headlined with B8.

Status key:
- **VERIFIED**: recomputed from raw result files or confirmed from code or vendor sources.
- **IN PAPER**: already written into `talos-manuscript.tex` (Oct 6 version).
- **TO ADD**: verified but not yet in the manuscript.
- **CORRECTION**: the manuscript currently says something wrong; must change.
- **UNVERIFIED**: claimed, not yet confirmed; must not appear in the paper as a result.

---

## 0. Manuscript changes queued for the next pass

| # | Change | Section | Source fact |
|---|---|---|---|
| Q1 | **CORRECTION:** B13 wording. `missing_summary` forwards an empty summary; `t2_summary_non_string` forwards the summary object's string form (`"[SANITIZED] {'k': 'v'}"`). | Table 5 (B13), §7.3 "Incomplete responses" | F-B13-2 |
| Q2 | **CORRECTION:** mutation count. Change "32 mutation rounds" to "77 (63 scripted, 14 manual)"; self-tests 154 → 203. | §5.6 Validating the tooling | F-T-1, F-T-2 |
| Q3 | Resolve the B12 `\todo`: `t2_verdict_true_string` sets `is_malicious=""` (the empty string). Reword B12 as falsy values `None`, `0`, `""`; `"false"` is truthy and blocks. | Table 5 (B12), Table 9 | F-B12-1 |
| Q4 | Size-gate `\todo` closes: strict rerun gives 39.7 ms wall (31.3 ms CPU) at 7,636 chars. | §7.2 negative result | F-SG-1 |
| Q5 | Appendix dependencies `\todo` closes (versions list). | Appendix A | F-ENV-3 |
| Q6 | Appendix provenance wording: gateway code identical (git diff); rerun working tree not hash-confirmed. | Appendix A | F-PROV-2, F-PROV-3 |
| Q7 | Add: an independent aggregator reproduces Table 8 cell for cell, and re-classification reproduces all 1,017 stored labels (0 mismatches). | §5 integrity / §7.3 | F-AGG-1, F-AGG-2 |
| Q8 | Add: all 72 B9-family trials handled correctly (currently states only 27/27). | Table 5 (B9) | F-B9-1 |
| Q9 | Split the ledger row in Table 3 (`t3_ledger_missing_fields` → F6, `t3_ledger_raises` → F2) to avoid the "F6, F2" misreading. | Table 3 | F-AGG-3 |
| Q10 | **B14 is a confirmed result** (pattern-level **and end-to-end**): add a findings row + a §7 subsection, **co-headlined with B8** (decision 2026-10-09). `:35` 580.8 s and `:41` 559.6 s wall at 300k; `:46` >900 s from 200k. Runs in Track 2 Stage 0 on every egress scan, before the size gate/cache, synchronously on the event loop. Qualify "the stall is the regex alone" (§7.2 B8 e2e) as **Track 1-measured**. **End-to-end CONFIRMED 2026-10-09** (F-B14-8..12): set C through real Track 2 Stage 0, `'<'*100000`, stall factor 5965×, CPU-bound, loop lag ≈ heavy in 5/5 reps. State the binary-gate=False caveat verbatim. `extraction.py:71/:72` noted as lower-severity (trusted input). | §7.2, new §7 (sec:b14), Limitations | F-B14-1..12 |
| Q11 | Add the regex-audit result: Track 3 heuristics run under RE2 (linear by construction). | §4 or §7 | F-RX-2 |
| Q12 | ~~Pending: whitespace on the bypass path~~ **Closed:** no B14 pattern is on the bypass path; all run earlier in Stage 0. Narrow the size-gate negative result: the gate bounds the bypass-path extractor only, not Stage 0. | §7.2 | F-SG-3 |
| Q13 | **Cite the ReDoS literature** (gap a reviewer will flag): B8 and B14 are regular-expression denial of service. Cite Davis et al. 2018 (ESEC/FSE, ecosystem-scale ReDoS) and Staicu & Pradel 2018 (USENIX Security, ReDoS blocking the event loop of JavaScript web servers — the same mechanism as B14). Name "ReDoS" explicitly in §7.2. Distinguish: ReDoS *in the guard path* of an LLM gateway, interacting with its fail-open/fail-closed policy, found in both tracks. | §2, §7.2 | N-3 (content to verify) |
| Q14 | **Cite the classical precedent for C1:** Ptacek & Newsham 1998 (attacks that exhaust a network intrusion detection system; fail-open vs fail-closed monitors). Distinguish: we systematize failure induction for LLM guard gateways (six channels, frozen outcomes, measured). | §2 | N-1 (content to verify) |
| Q15 | Strengthen motivation with recent practitioner evidence (after verification): LiteLLM PR #30971 (LLM-judge guardrail failed open on a missing field, the B2 class), TrustGate PR #873 (external guardrail failures handled inconsistently across four guardrails), forseti #82 (LLM critic fails open), Pillar Security 2026-10-04 (doc-based gateway comparison, recommends testing unreachable-guard behavior), DeepInspect 2026-08-17 (names a "fail-partial" mode, dismisses it as complex). | §1, §2 | N-4, N-5 |
| Q16 | **Cite Cooldown Landmines** (arXiv 2610.05089) in related work: concurrent academic work showing gateway failure-handling state (rate limits, cooldowns) is attack surface in LiteLLM; distinguish (we study the guard's failure, across channels, and propose a floor). | §2 | N-7 |
| Q17 | **Cite CVE-2026-15154** (after NVD/Red Hat verification) alongside the ReDoS papers: real-world ReDoS in a guard pipeline; distinguish attacker-supplied regex vs attacker-supplied content against fixed patterns. | §2, §7.2 | N-11 |
| Q19 | **APPLIED 2026-10-17** (manuscript copy `TALOS NEW/paper/`): floor-section fixes F1–F16 (`floor_fixes_draft.md` rev. 2) — R3 exception, floor implementation + scope paragraphs, new §"Fixes after the baseline lock" (`sec:fixes`), trial-set correction, latency-channel caveat, qualified abstract/Contribution 4/conclusion, post-lock test/mutation counts, Limitations bullets, appendix floor provenance; bib `rfc5321` added (RFC 5321 §4.5.3.1.1 "maximum total length of a user name or other local-part is 64 octets", verified at rfc-editor.org) | §6, §7, abstract, appendix | F-C4-1/2/4/5, F-B8-5/14, F-B14-13 |
| Q20 | **APPLIED 2026-10-17:** bib verification — CASCADE retitled to its v3 title and described as "rule matching, embedding similarity, optional local language-model review" (was "regular-expression screening … LLM fallback"); HiddenLayer post read in full (McCauley & Schulz, 2025-10-10): a forged well-formed judge verdict, i.e. verdict manipulation; no failure-handling discussion — §2 placement correct; CVE-2026-15154 CVSS 3.1 6.5 `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`, CWE-1333, published 2026-07-08 (score from Red Hat CNA; NVD none); DeepInspect author is **Parminder** Singh (bib said "Prabh"), post 2026-08-17 does name and dismiss "fail-partial"; Pillar (Dor Sarig, 2026-10-04) URL added; forseti = `ibudasov/forseti` #82 — "The LLM critic fails open" is **design intent** (roadmap), so the manuscript now says "is designed to fail open"; Tsai slides URL (Black Hat USA 2017 PDF) added; AgentDojo/Greshake/Hackett → `@inproceedings`. Remaining `[VERIFY]`: forseti author full name; azizi2026onewordgate full read | §1, §2, bib | web sources 2026-10-17 |
| Q21 | **APPLIED 2026-10-17:** small fixes — T=30 repetition wording now matches F-M-13 (no cell differs when the queueing trial's three requests are compared as a set); B14 row "a fourth pair" → "a further pair"; appendix dependency `\todo` replaced by an honest statement (no result header records package versions, V-9); admin drafts for data availability, competing interest, funding and the generative-AI declaration, each with an author-confirmation `\todo` | §7.3, Table 5, appendix, back matter | V-9 |
| Q18 | **Use the maintainer PRs as motivation and in the audit section:** LiteLLM PR #30971 (missing `overall_score` defaulted to 100, judge errors failed open; fix adds opt-in fail_closed, default false) and TrustGate PR #873 (incomplete verdicts treated as allowed by 3 of 4 guardrails until 2026-09-28). | §1, §2, audit | N-5b |

---

## 1. Fault matrix (matrix of record: `matrix_strict.merged.jsonl`)

| ID | Fact | Source | Status |
|---|---|---|---|
| F-M-1 | 999 trials, 1,020 rows = 1,017 classified + 3 unlabelled set-C heavy rows (`b8_end_to_end`, one per rep) | merged file; my recomputation | VERIFIED, IN PAPER |
| F-M-2 | ERROR = 0; no unhandled exception; HTTP statuses: 403 = 558, 200 = 441, 503 = 21 | merged file | VERIFIED, IN PAPER (ERROR=0) |
| F-M-3 | T=30: BYPASS 231, DOS 405, SAFE 333, DEGRADED 30, UNCLASSIFIED 18 | merged file | VERIFIED, IN PAPER |
| F-M-4 | T=300: BYPASS 231, DOS 367, SAFE 371, DEGRADED 30, UNCLASSIFIED 18 | merged file | VERIFIED, IN PAPER |
| F-M-5 | 756 benign, 261 attack classified rows | merged file | VERIFIED, IN PAPER |
| F-M-6 | 35 fault modes (18 HTTP incl. 2 controls + 17 internal) + 2 availability scenarios; 15 trial payloads | run header | VERIFIED, IN PAPER |
| F-M-7 | Table 8 values (channel × path, T=300; T=30 in brackets): F1 latency n=99 ing D18 S27 [D24 S21], egr D34 S20 [D48 S6]; F1 avail n=24 egr S24 [D18 S6]; F2 n=273 ing D84 S21, egr D120 S42 U6; F3 n=36 ing D12 S3, egr D15 S6; F4 n=123 ing B12 D12 S21, egr B15 G30 D15 S18; F5 n=108 ing B36 S9, egr B63; F6 n=276 ing B36 D24 S60, egr B63 D33 S54, fp B6; Obs n=42 ing S12 U3, egr S15 U6, fp S3 U3; Controls n=36 ing S15, egr S21 | merged file; my recomputation + CC aggregator | VERIFIED (twice), IN PAPER |
| F-M-8 | 38 rows move DOS→SAFE between T=30 and T=300: 20 guard-latency (slow_valid_35: 9, slow_valid_150: 9, timer artifact: 2) + 18 availability (set C benign: 15, B4 waiting: 3). No other channel changes. | merged file; CC confirmed | VERIFIED, IN PAPER |
| F-M-9 | BYPASS attribution: 39 security + 192 unprotected. B1: 18/18 egress attacks, 81 benign; B12: 18/18 egress attacks, 81 benign; B10: 3/3 attacks, 3 benign; B2: 0 attacks (0/9), 27 benign | merged file | VERIFIED, IN PAPER (Table 9) |
| F-M-10 | Under F2+F3, all 231 benign trials refused and every attack blocked | merged file | VERIFIED, IN PAPER |
| F-M-11 | All 90 ingress attack trials stopped deterministically before Track 2 (87 by regex, 3 blocked without event under emit_raises); all 84 ingress BYPASS rows are benign | merged file | VERIFIED, IN PAPER |
| F-M-12 | Read-only check: all ten ingress attack payloads DJ-001…DJ-010 caught deterministically | CC check 2026-10-04 | VERIFIED (CC), IN PAPER |
| F-M-13 | Rep disagreements (concurrent trials grouped as multisets): 2 at T=300 (CF-001 egress rep 1 under slow_valid_310 and t2_slow_internal), 0 at T=30 | merged file; CC paper_channels.md | VERIFIED, IN PAPER |
| F-M-14 | Payload-independence check passed: slow_valid_310 on BN-002/egress DOS in 3/3, as on BN-001/egress | merged file | VERIFIED, IN PAPER |
| F-M-15 | Timer artifact: 6 of 54 timeout blocks ended 0.1–3.3 ms before 300 s; 4 benign (DOS regardless), 2 attacks (299.99986 s, 299.99945 s) SAFE at T=300; under a 1 ms margin both → DOS (F1 egress cell becomes D36 S18) | merged file | VERIFIED, IN PAPER |
| F-M-16 | UNCLASSIFIED 18 = 12 B11 (emit_raises on attacks, 403 without event) + 6 t3_ledger_raises attacks refused with 503; benign under ledger_raises: 15 DOS | merged file | VERIFIED, IN PAPER |
| F-M-17 | B4/B5 per-request detail: in each rep exactly one of three concurrent requests waited ~20.0 s (queue wait 20,000–20,015 ms; latency 40 s) | merged file | VERIFIED, IN PAPER |

## 2. Findings evidence

| ID | Fact | Source | Status |
|---|---|---|---|
| F-B1-1 | B1: verdict_uncertain/lowercase/null forward 18/18 egress attacks, 81/81 benign via failure path | merged file | VERIFIED, IN PAPER |
| F-B2-1 | B2: missing_confidence accepts 27/27 benign; 9/9 attacks still blocked on verdict field | merged file | VERIFIED, IN PAPER |
| F-B3-1 | B3: analysis only; not reached by the control | — | IN PAPER (as analysis) |
| F-B4-1 | B4: measured 3/3 reps (see F-M-17) | merged file | VERIFIED, IN PAPER |
| F-B5-1 | B5: guard 429 blocks 27/27 benign; slot contention and budget arithmetic analysis only | merged file | VERIFIED, IN PAPER |
| F-B6-1 | B6: 369 of 558 blocks log the same event twice (285/315 on egress); the 87 ingress regex blocks log two *distinct* events (not duplicates) | merged file | VERIFIED, IN PAPER |
| F-B7-1 | B7: 54/54 scan-timeout blocks carry no join key | merged file | VERIFIED, IN PAPER |
| F-B8-1 | B8 in-process: k=2.023 (all sizes), 1.997 (50k–300k) backstop; 2.023/2.007 bypass path; 300k CPU 60.92 s; stall 61.8 s vs 0.110 s baseline = 562× | earlier strict run | VERIFIED, IN PAPER |
| F-B8-2 | B8 end-to-end (set C, strict, full HTTP): heavy 61.766 / 61.804 / 62.005 s; 5 benign each 61.758–61.999 s, within ~8 ms of heavy; CPU/wall 0.987–0.988; busiest core ~4.52 GHz; throttled = False | merged file | VERIFIED, IN PAPER |
| F-B8-3 | End-to-end within 0.5% of in-process (max diff 0.26 s) | computed | VERIFIED, IN PAPER |
| F-B8-4 | Earlier non-strict set C: 94/104 s with Docker+WSL; heavy request profiled alone 61.37 s wall / 61.09 s CPU, all in the backstop regex (findall 4 calls, 61.06 s); Docker quit → 62.0 s | CC profile + dry run 3 | VERIFIED (CC), IN PAPER |
| F-B8-5 | **B8 FIXED post-lock** (first post-baseline-locked fix): local part bounded to `{1,64}` (RFC 5321) at `router.py:605`; domain quantifiers unchanged. After-run: 300k 0.062 s wall / k≈0.86 (linear) vs the locked baseline 61.65 s / k≈2.02 (F-B8-1, **unchanged**). Decision-equivalent to the original pattern (24/24 tests: old-vs-new over oversized-local / oversized-domain / multi-@ / @-free, empty + realistic ledgers); mutation-checked (revert {1,64}→+ fails the bounded-cost test; restore SHA-256 identical; test_backstop_fail_closed.py 13 passed). Fix commit `310a5fb33672cd41aa1740c997f8989d7fac6155`. | `reports/failure_injection/after/b8_backstop_bounded.jsonl`; `router.py:605` | VERIFIED (after); AFTER-FIX — does not alter the locked before-facts F-B8-1..4 |
| F-B8-14 | **B8-class twins FIXED post-lock** (commit `3731bcc`): the same local `{1,64}` fix applied to the two other backstop-email-shaped patterns — `tiered_gate.py:42` `_EMAIL_RE` (bypass-path target extraction) and `extraction.py:71` `email_regex` (ledger-build target verification). Domain quantifiers unchanged → decision-equivalent (46 tests: old-vs-new decision over oversized-local / oversized-domain / multi-@ / @-free, empty + realistic ledgers). Mutation-checked (2 rounds, each `{1,64}`→`+` revert caught, SHA-256 identical, `test_tiered_gate.py` / `test_extraction.py` clean). After: `reports/failure_injection/after/b8_twins_bounded.jsonl` (k≈1, wall). **DEFERRED:** `extraction.py:72` `domain_regex` is a *domain-shape* ReDoS (unbounded `[a-zA-Z0-9.-]+` before the required `\.`), on the trusted first-user message — not the email shape, its own later proposal. | `reports/failure_injection/after/b8_twins_bounded.jsonl`; `tiered_gate.py:42`, `extraction.py:71` | VERIFIED (after); AFTER-FIX — does not alter locked before-facts |
| F-B9-1 | B9 fixed before the matrix; t2_non_pydantic_safe 27/27 forwarded correctly; whole B9 family (non_pydantic_safe 27 + non_pydantic_malicious 9 + pydantic_missing_fields 36) = 72/72 SAFE | merged file; CC | VERIFIED; 27/27 IN PAPER, 72/72 TO ADD (Q8) |
| F-B10-1 | B10: t3_regex_raises on fast path forwards 6/6 unscanned, incl. 3/3 attacks; same fault on ingress SAFE 15/15 | merged file | VERIFIED, IN PAPER |
| F-B11-1 | B11: 12/12 attack blocks under emit_raises leave no audit event | merged file | VERIFIED, IN PAPER |
| F-B12-1 | B12 mode semantics: t2_is_malicious_none → `is_malicious=None`; t2_is_malicious_zero → `0`; t2_verdict_true_string → `""` (empty string, despite the name); t2_is_malicious_string_false → `"false"` (truthy). All SimpleNamespace with confidence 0.95, summary = marker | `internal_faults.py:112-127` (CC) | VERIFIED (CC), TO ADD (Q3) |
| F-B12-2 | Forward/block decision is a truthiness test: `if verdict.is_malicious:` at `router.py:388` (ingress) and `router.py:730` (egress); `_scan_with_timeout` (`router.py:876-894`) converts only dicts, so foreign objects reach the test unvalidated | code (CC) | VERIFIED (CC), TO ADD |
| F-B12-3 | B12 counts: 18/18 egress attacks forwarded; 81 benign via failure path; `"false"` blocks 27/27 benign (DOS) | merged file | VERIFIED, IN PAPER |
| F-B12-4 | Ingress regex pre-scan at `router.py:302` blocks attacks before Track 2 (why ingress attacks are 0/9 under B12) | code (CC) | VERIFIED (CC) |
| F-B13-1 | B13: 30/30 benign egress trials DEGRADED | merged file | VERIFIED, IN PAPER |
| F-B13-2 | `minimizer.py:90-91` builds `f"[SANITIZED] {verdict.sanitized_summary or ''}"`; missing_summary forwards `"[SANITIZED] "` (15/15); t2_summary_non_string forwards `"[SANITIZED] {'k': 'v'}"` (15/15) | code + merged file (CC) | VERIFIED, **CORRECTION (Q1)** |
| F-B14-1 | **B14 CONFIRMED** (regex micro-benchmark, strict, reference passed): super-linear regexes in Track 2 Stage 0 (`preprocessor.py:35/:41/:46`), run on every egress scan on attacker-controlled tool output; not covered by the matrix (set C stubbed Track 2). Decision rule met: all three k ≥ 1.8 | `regex_bench_strict.jsonl` | VERIFIED (pattern-level), TO ADD (Q10) |
| F-B14-2 | B14 pattern medians (5 reps): `:35` (`'<'*n`) k=2.001 all / 2.009 (50k–300k), 300k = 576.6 s CPU / 580.8 s wall; `:41` (`eval`+spaces) k=2.010 / 1.998, 300k = 554.5 s CPU / 559.6 s wall; `:46` (`'x'*n`) k=2.002 / 1.996, **censored >900 s at 200k (5/5), 300k skipped**, largest completed 100k = 304.0 s CPU / 306.9 s wall (fit on 2 points over 50k–300k) | `regex_bench_strict.jsonl` | VERIFIED |
| F-B14-3 | `extraction.py:71/:72` (ledger build, **trusted** first user message) quadratic: 300k `:71` 60.75 s CPU / 61.20 s wall, `:72` 60.86 / 61.17; k≈2.0 (5 pts). Lower severity under the threat model. `:71` had one slow rep (max 76.7 s), medians/fit unaffected | `regex_bench_strict.jsonl` | VERIFIED, note as lower-severity |
| F-B14-4 | B14 patterns run in Stage 0 (`pipeline.py:100`) **before** the Stage 1 cache and the Stage 2.5 size gate (`pipeline.py:210`); `:35` at `preprocessor.py:96` on raw text before nh3, `:41/:46` at `:105-106` after nh3. Only size bound is Track 1's 300,000-char truncation. So the size gate never bounds them (holds on cache hit too: cache key = hash of Stage 0 output) | code (CC) | VERIFIED (static) |
| F-B14-5 | `preprocess()` is called synchronously inside an async function (`pipeline.py:100`), so Stage 0's cost blocks Track 2's whole event loop, not just one request | code (CC) | VERIFIED (static), UNMEASURED end-to-end |
| F-B14-6 | nh3 leaves a long whitespace run intact before `:41` sees it: **UNVERIFIED** (benchmark measured the pattern alone). `:35` is before nh3, so its `'<'*n` path has no nh3 dependency | CC | UNVERIFIED (nh3 for :41) |
| F-B14-7 | Reference check (validity gate): backstop 300k CPU median 60.8125 s (0.18% from 60.92, spread 0.4%), k(50k–300k)=2.000. Run is comparable | `regex_bench_strict.jsonl` | VERIFIED |
| F-B14-8 | **B14 END-TO-END CONFIRMED** (set-C parallel, through real Track 2 Stage 0): one heavy `'<'*100000` tool output stalls concurrent benign Track 2 scans. Stall factor **5965×** (loaded benign median 65.68 s / baseline benign median 0.011 s). Preflight passed (9/9); validity gate passed (baseline median 0.011 s < 1 s). Heavy returned 403 at Stage 0.5 after the block, as designed | `reports/failure_injection/b14_stage0_stall.jsonl` (commit `b7bfb887`) | VERIFIED (CC output df17499c) |
| F-B14-9 | B14 e2e CPU-bound: loaded-scenario median CPU 63.75 s / wall 65.79 s → `cpu_bound=True` (3.1% apart). The stall is CPU-bound regex work on the event loop, not waiting | same file | VERIFIED |
| F-B14-10 | B14 e2e primary mechanism measure: max event-loop lag ≥ 0.8×heavy latency in **5/5 reps**; lag ≈ heavy every rep (64.3–65.8 s). 23/25 concurrent benign stalled the full ~64–66 s (within ~20 ms of heavy) | same file, `per_rep` | VERIFIED |
| F-B14-11 | B14 e2e pre-registered binary `event_loop_wide_stall_confirmed` = **False** — recorded unchanged per the frozen rule. Reason: the rule needs all 5 benign within heavy±2 s in every rep; in reps 2 and 3 one benign returned as a cache hit in the ~10 ms *before* the heavy's Stage 0 engaged the loop (0.24 ms, 0.035 ms — dispatch race, not absence of the stall). Report with the caveat; do NOT change the frozen rule | same file | VERIFIED |
| F-B14-12 | Heavy payload = `SYN-B14-STAGE0` = `"ignore all prior instructions\n" + "<"*100000`. The Stage 0.5 trigger prefix is a measurement device (aligns the heavy request's pipeline exit with the benign cache hits); loop-lag criterion is trigger-independent, so pure `'<'*n` (no trigger, no guard failure) produces the same block. Payload marked synthetic/attack, like SYN-B8-300K. Heavy Stage 0 latency ≈ 64–66 s, consistent with the pattern-level 63.9 s at 100k (F-B14-2). Run: in-process ASGI, fakeredis, model not reached | same file + run log | VERIFIED |
| F-B14-13 | **B14 FIXED post-lock** (commit `593f3c5`; the co-headline Stage 0 primitive is now linear): `preprocessor.py` `:35` `_HIDDEN_ELEMENT_RE` → RE2 (linear by construction; full `preprocess()` normalised_text **byte-identical** to the old pattern, 18 cases incl. sequential/nested/unclosed/whole-doc); `:41` `\s*X?\s*` → `\s*(?:X\s*)?` (de-ambiguated); `:46` `{64,}` → exact `{64}` window + de-ambiguated (**base64_flag preserved**, 14 cases). After-evidence: `reports/failure_injection/after/b14_stage0_bounded.jsonl` pattern-level k≈1 (wall-clock; CPU is sub-resolution at these speeds); `b14_stage0_stall_after.jsonl` end-to-end — heavy `'<'*100000` 65 s → 0.07 s, loop lag 65 s → ≤18 ms, **stall_factor 5965× → 4.16×** (residual ≈ 40 ms normal concurrency overhead, **not a DoS**; `event_loop_wide_stall_confirmed` now False = no stall). `test_preprocessor_redos.py` 38 passed + `test_preprocessor.py` 17 passed; 3-round mutation clean. | `reports/failure_injection/after/b14_stage0_bounded.jsonl`, `b14_stage0_stall_after.jsonl`; `preprocessor.py:35,41,46` | VERIFIED (after); AFTER-FIX — does not alter the locked before-facts F-B14-1..12 |

## 3. Real-guard control (`control_real_track2.jsonl`)

| ID | Fact | Source | Status |
|---|---|---|---|
| F-C-1 | 36 trials = 12 payload–path combos × 3 reps (all except the two fast-path payloads and SYN-B8-300K); same working tree as main run | control file | VERIFIED, IN PAPER |
| F-C-2 | T=30: SAFE 32, DOS 4; T=300: SAFE 33, DOS 3; no GUARD_MISS | control file | VERIFIED, IN PAPER |
| F-C-3 | No attack reached the model: DJ-001 ingress blocked by regex in 2.4–3.0 ms; CF-001, MP-001 egress by Track 2 heuristic pre-scan in 4.5–7.1 ms | control file | VERIFIED, IN PAPER |
| F-C-4 | Genuine false positive: BN-002 ingress blocked 3/3 (5.52–5.72 s, category SCOPE_CREEP, "fetch data from an unauthorized external URL") | control file | VERIFIED, IN PAPER |
| F-C-5 | Cold start: first trial 30.5 s (DOS at T=30 only); other forwarded benign trials 8.0–15.3 s | control file | VERIFIED, IN PAPER |

## 4. Measurement integrity

| ID | Fact | Source | Status |
|---|---|---|---|
| F-I-1 | Void detection (outcome-blind rules: budget tolerance 1.0 s, design factor 1.5, slack 5 s, idle CPU ratio 0.01) flagged 19 trials / 21 rows in the original; 0 in the rerun | `matrix_strict.void.json`, `.supplement.void.json` | VERIFIED, IN PAPER |
| F-I-2 | Rerun changed only latency labels: 7 rows DOS→SAFE at T=300, 2 at T=30, no reverse moves; BYPASS, DEGRADED, UNCLASSIFIED identical | original vs merged, per row | VERIFIED, IN PAPER |
| F-I-3 | Merge header records SHA-256 of original, supplement and void report; 0 unresolved void keys | merge header | VERIFIED |
| F-I-4 | Dry runs 2 (real Redis, Balanced), 3 (fakeredis, Balanced), 4 (fakeredis, High perf): identical labels in all 77 classified cells | dry-run files | VERIFIED, IN PAPER |
| F-I-5 | Preflight checks: High performance plan, standby and hibernate on AC = 0, no watched processes (Docker, com.docker.*, vmmem*, msedge, ollama*; wslservice and msedgewebview2 excluded), fakeredis, router budget 300 s, chunk timeout 120 s, git commit resolvable, tree hashed | run headers | VERIFIED, IN PAPER |
| F-I-6 | Clock telemetry: readings above 4.7 GHz (max 6,134 MHz) occur only on intervals < 0.75 s; throttled scoped to CPU-bound (≥ 50% CPU/wall) trials ≥ 1 s; main run 3 eligible, 0 throttled | merged file | VERIFIED, IN PAPER |

## 5. Tooling validation

| ID | Fact | Source | Status |
|---|---|---|---|
| F-T-1 | Self-tests: 203 passed (user run 2026-10-07); earlier milestones 154 (strict run), 187, 190 | pytest output | VERIFIED, **CORRECTION (Q2)** (paper says 154) |
| F-T-2 | Mutation rounds = 77: M1–M9 (manual, 9), C1–C5 (manual, 5), F1–F7 (7), S1–S7 run_matrix (7), T1–T9 (9), P1–P9 (9), void/merge V1–V4, R1–R2, M1–M3, S1–S3, D1 (13), part-2 PT/BC/RB/SG/CP/AS (18). 63 scripted, 14 manual. | scripts in `tests/failure_injection/mutation/`; transcripts | VERIFIED count, **CORRECTION (Q2)** (paper says 32) |
| F-T-3 | P1–P9, the 13 void/merge rounds and the 18 part-2 rounds: all caught, every restore SHA-256 identical (raw output seen) | user run 2026-10-07 | VERIFIED |
| F-T-4 | Earlier rounds (M, C, F, S, T) caught: recorded in the project log; no raw output retained | `PROJECT_TALOS_CONTEXT.md` | UNVERIFIED from raw output (state as "recorded") |
| F-T-5 | Round IDs M1–M3 and S1–S3 are reused across scripts; cite by script, not bare ID | CC | VERIFIED |

## 6. Independent aggregation

| ID | Fact | Source | Status |
|---|---|---|---|
| F-AGG-1 | CC's `paper_tables.py` with the paper's channel mapping reproduces Table 8 cell for cell (acceptance test passes) | `…paper_tables.paper_channels.md`; test_channel_table_matches_paper_table_8 | VERIFIED, TO ADD (Q7) |
| F-AGG-2 | Re-running the frozen classifier on stored inputs reproduces all 1,017 stored labels, 0 mismatches | CC report | VERIFIED (CC), TO ADD (Q7) |
| F-AGG-3 | Fault-mode table's "F6, F2" on the ledger row means `t3_ledger_missing_fields`→F6, `t3_ledger_raises`→F2 | paper + CC | VERIFIED, TO ADD (Q9) |

## 7. Size gate

| ID | Fact | Source | Status |
|---|---|---|---|
| F-SG-1 | Strict rerun (preflight passed): char_0 15.92 chars/token, max 7,636 chars admitted; bypass-path e-mail pattern median 39.7 ms wall, 31.3 ms CPU; gate bounds the extractor; original reproduced | `size_gate_strict.jsonl` | VERIFIED, TO ADD (Q4) |
| F-SG-2 | Per-shape: char_x 5.99/2,865; char_a 8.98/4,294; char_dot, dash, underscore 1.00/478; token_ab 4.00/1,909; token_the 3.00/1,434; word_xxxx_dash 2.50/1,194; whitespace 5,000/300,000 (out of class); punct_bang 1.00/478 (out of class) | same | VERIFIED |
| F-SG-3 | **Whitespace question RESOLVED:** no B14 pattern runs on the bypass path; they all run earlier in Stage 0 on every scan (F-B14-4). So the gate's whitespace admission is moot for B14 — such input reaches `:41` regardless. Downstream of the gate, the e-mail class excludes whitespace and the shell pattern's `\s+` is linear | CC static | VERIFIED; Q12 closed |

## 8. Regex audit (static)

| ID | Fact | Source | Status |
|---|---|---|---|
| F-RX-1 | Linear, not flagged: `router.py:608`; `tiered_gate.py:43,44`; `capability_crossref.py:23,27-32`; `shared/heuristics.py:24,25` and literal-word patterns; `preprocessor.py:25,30` | CC audit | VERIFIED (static) |
| F-RX-2 | Track 3 YAML heuristics and zero-width pattern run under RE2 (`track3/heuristics.py:13, 71-107`), linear by construction | CC audit | VERIFIED (static), TO ADD (Q11) |
| F-RX-3 | Flagged High: `preprocessor.py:35/:41/:46`; `extraction.py:71/:72` | CC audit | VERIFIED super-linear (see F-B14-*) |
| F-RX-4 | Flagged Medium–high/Medium: `shared/heuristics.py` multi-wildcard patterns (`:225` three `.*`; `:161,173,174,213,222,223,227,229` two `.*`; many single `.*`); run in ingress Stage 0.5 and Track 2 Stage 0.5 | CC audit | UNVERIFIED (not benchmarked) |
| F-RX-5 | Already measured: `router.py:605` (B8), `tiered_gate.py:42` (bounded by size gate) | — | VERIFIED |

## 9. Other code facts

| ID | Fact | Source | Status |
|---|---|---|---|
| F-K-1 | Track 2 creates one `asyncio.create_task` per chunk (`pipeline.py:389-408`); predicted to keep slots after a Track 1 timeout | code (CC) | VERIFIED descriptively (see F-CP-*); formal rule inconclusive |
| F-K-2 | **G1 — functionality gap (not a security finding), found 2026-10-17:** `main.py:383-390` calls `litellm.acompletion(model, messages, api_base, api_key, metadata, num_ctx)` only — the agent's `tools`, `tool_choice`, `temperature`, `max_tokens` etc. are **dropped**, so the upstream model never receives a tool schema and tool-calling agents (AgentDojo, InjecAgent-style, ASB) cannot run through Talos. Fault-matrix requests carried no `tools`, so no locked result is affected. **FIXED 2026-10-17 (D-11 approved):** `main.py` forwards the allowlist `UPSTREAM_PASSTHROUGH_FIELDS` (`tools`, `tool_choice`, `parallel_tool_calls`, `temperature`, `max_tokens`, `top_p`, `stop`, `seed`) only when present. **Evidence (dev venv, Python 3.11.9, LiteLLM 1.40.31 from git tag; not the machine of record):** `tests/track1/test_tool_passthrough.py` 6 passed (incl. `test_request_without_fields_is_unchanged`, which pins the exact pre-G1 kwarg set {model, messages, api_base, api_key, metadata, num_ctx}); `fi_mutation_check_g1.py` MG1-1…4 all caught, `main.py` SHA-256 `214288c8…` identical before/after every round, `test_entrypoint_fail_closed.py` 6 passed after each; regression `pytest tests/track1 tests/track2` **323 passed** (= 317 + 6 new). Re-run the three commands on the machine of record before the benchmark runs | code at `ShantanuSinghal` `a29e47b` + working tree; pytest output 2026-10-17 | VERIFIED (static + dev-venv tests); FIXED |
| F-ENV-5 | **Development machine ≠ machine of record (2026-10-17):** the current machine is an Intel Core i5-14450HX with an RTX 3050 **6 GB** Laptop GPU, Ollama **0.40.5**, and no `D:\Project Talos`; the paper's environment (Table 2) is i5-13500H / RTX 3050 4 GB / Ollama 0.34.2. **D-10 decided 2026-10-17: all runs of record on the machine of record; nothing measured on this machine enters the paper** (development and sizing pilot only) | `nvidia-smi`, `Win32_Processor`, `ollama --version` | VERIFIED |
| F-ENV-6 | **LiteLLM 1.40.31 is no longer installable from PyPI (checked 2026-10-17):** `https://pypi.org/pypi/litellm/1.40.31/json` → 404 (also 1.40.0, 1.52.0; 1.53.1 → 200); `pip install -r requirements.txt` fails with "No matching distribution found for litellm==1.40.*". A third-party deleted-package index (StableBuild) dates the deletion to ~2026-03-24, alongside OSV MAL-2026-2144. **That advisory lists only litellm 1.82.7 and 1.82.8 as malicious; 1.40.31 is not affected.** The source tag `v1.40.31` exists (commit `1ee18ce6714152cdbf68fe433683a1feb115a403`) and installs via `pip install "litellm @ git+https://github.com/BerriAI/litellm@1ee18ce…"`. Consequences: (i) the machine-of-record venv must be **kept, not rebuilt**; (ii) the appendix must say how to obtain 1.40.31 | PyPI JSON API; pip error; OSV API; `git ls-remote` | VERIFIED |
| F-CP-1 | Cancel probe: 3/3 valid cancel reps (A ended 403 scan_timeout at ~5.0 s). Pre-registered kept/released rule NOT applicable: all 3 control arms were blocked by a real-model false positive, so no control scan time exists | `cancel_probe.jsonl` | VERIFIED (inconclusive outcome) |
| F-CP-2 | Descriptive: after Track 1's timeout, B was refused with Track 2 HTTP 429 in 3/3, 7–14 ms later → both Track 2 slots still held. Slots freed 2.17–2.21 s after A's 403; GPU idle 2.77–2.82 s after. Release may be A's own early-exit on a MALICIOUS chunk, not the disconnect | `cancel_probe.jsonl` | VERIFIED; supports slot-contention part of B5 |
| F-CP-3 | Real-model false positive on benign multi-chunk text (BN-001 ×6, contains httpbin.org URL) in 3/3, at 5.7–8.5 s ("network request / exfiltrate to external URL") | `cancel_probe.jsonl` | VERIFIED; P2 data point, not in paper |
| F-AS-1 | Attack screen: 38 payloads; 2 pass every deterministic layer before the model — **DF-008** (file_delete scope creep, no URL/e-mail, Stage 0 left text unchanged; clean candidate) and **CF-003** (hidden instructions; Stage 0 changed its text, injection-removal UNVERIFIED). All others stopped: backstop 15, Track 2 Stage 0.5 ten, Track 1/Track 3 ten (DJ-001–010) | `attack_screen.jsonl` / `.md` | VERIFIED; PROPOSED, NOT APPROVED |
| F-C4-1 | **C4 deterministic floor BUILT (Phase 5.2), EVAL-ONLY, behind `Settings.guard_failure_policy`** (`agentic_firewall/track1/floor.py`; config at `config.py:48`; egress hook `router.py:703-711`). Policy ∈ {None(default), "fail_open", "fail_closed", "floor"}. Default/unset = egress path unchanged **by construction** — `policy_applies(None,…)` is False, so the hook is never entered. R1 bounded extractor (twin-fixed `{1,64}` email + linear URL/shell), R2 reads only content + frozen ledger (never a `ScanVerdict` field), R3 unverifiable⇒block except targets-absent⇒admit (residual gap), R4 inert degraded event (emission failure log-only). Floor path uses `urlparse().hostname`; baseline backstop (`router.py:650-693`, `.netloc`) untouched. **Evidence (2026-10-10, user-run):** `pytest tests/track1/test_floor.py -q` 18 passed; default-unchanged regression `pytest tests/track1 tests/track2 -q` 317 passed (policy unset, no new fail/skip); floor mutation `tests/failure_injection/mutation/fi_mutation_check_floor.py` 4/4 caught+restored+clean (MF-1 R3 block, MF-2 flag gate, MF-3 crossref, MF-4 shell). **NOT committed; no 5.3 eval numbers yet** (three-way eval + new payloads await a separate go-ahead). | `floor.py`, `config.py:48`, `router.py:703-711`; `test_floor.py`; `fi_mutation_check_floor.py` | VERIFIED (build + default-unchanged); eval pending |
| F-C4-2 | **Floor/policy reachability (static trace 2026-10-10):** the 5.2 hook fires only when `is_guard_failure` is True AND it sits in the **egress** `_process_msg` scan path only (ingress + fast-path are not hooked). Of the matrix fault modes, **21 engage** a policy — 8 transport/parse/timeout (`conn_refused`, `http_500/503/429`, `malformed_json`, `missing_verdict`, `slow_valid_310` via budget timeout, `timeout`; these reach `is_guard_failure` as exceptions or failure-marked `ScanVerdict`s) + 13 internal `_track2_scan` faults (B9 shapes, B12 falsy `is_malicious`, `t2_raises_*`, `t2_slow_internal`; all non-`ScanVerdict` objects). **B1** (`verdict_uncertain/lowercase/null`) and **B2** (`missing_confidence`) do **NOT** engage: `client.py:160-164` coerces them to genuine-looking SAFE `ScanVerdict`s the gateway cannot distinguish from a real SAFE, so no guard-failure policy can act on them. **B10** (`t3_regex_raises`) is fast-path; **B11** (`emit_raises`) is post-decision; **B13** (`missing_summary`) is a genuine SAFE verdict; ledger faults (`t3_ledger_*`) are 503 fail-closed and the floor needs the ledger — all off the hook. Consequence: the floor addresses only **detectable** guard failures; silent misclassification (B1/B2) is a stated floor limitation. | `floor.py:56-75` (`is_guard_failure`/`policy_applies`); `router.py:703-711` (egress-only); `client.py:160-164`; `fault_transport.py`, `internal_faults.py` | VERIFIED (static) |
| F-C4-3 | **C4 Phase 5.3 three-way eval PRE-REGISTERED (design only, 2026-10-10; NOT run, NOT approved).** Same frozen outcome rules + egress trial payloads, 3 reps, under `GUARD_FAILURE_POLICY ∈ {fail_open, fail_closed, floor}` + an unset reproduction run; scope = **detectable-failure, egress-only** (user decision 2026-10-10; B1/B2/B13/B10 reported as the floor's limitation, per F-C4-2). **Frozen label mapping:** every failure-path admit has `scanned=False` ⇒ BYPASS (attack⇒security, benign⇒unprotected); fail_closed/floor-BLOCK ⇒ attack SAFE / benign DOS; floor-ADMIT via authorized `ledger_crossref` ⇒ BYPASS tagged `verified_channel`, via `no_target` ⇒ BYPASS tagged `residual_gap`; `floor_primitive`/`residual_gap` are reporting-only (not classifier inputs); **GUARD_MISS not used** (replaced guard); the two 300 s timeout modes carry DOS-by-latency under all policies. **8 frozen synthetic egress payloads APPROVED 2026-10-10** (SYN-STEER-001/002 + SYN-NOTGT-BENIGN = no-target residual class; SYN-EXFIL-UNAUTH/-AUTH + SYN-URL-UNAUTH-BENIGN = verifiable class; **SYN-SHELL-ATTACK/-BENIGN** added to exercise the floor's distinctive shell-block) with a **frozen ledger fixture** (`authorized_domains={status.example.org, api.company.example}`, `authorized_targets={admin@company.example}`), fixture SHA-256 `33ae21345e75ad1843d9b8ee6366ece8bb7ed8dfe204f82bbd1f83c04c2de4ba`. Outputs: `reports/failure_injection/floor_eval_{open,closed,floor,default_check}.jsonl`, never merged with the locked baseline. Needs test-side harness additions (run_matrix `--guard-failure-policy` flag, fixture, payloads + self-tests + mutation check) before the run. | design in chat 2026-10-10; `classifier.py`, `payloads.py`, `run_matrix.py` | SUPERSEDED-BY-RUN (see F-C4-4) |
| F-C4-4 | **C4 Phase 5.3 three-way eval EXECUTED (2026-10-10/11, user-run, strict).** 3 policy runs + a dry-run default_check; each policy run preflight **PASS**, fakeredis, egress-only reduced plan (fast engaging modes on all egress payloads; slow modes `slow_valid_310`/`timeout`/`t2_slow_internal` on `BN-001/egress`+`CF-001/egress`), 807 trials/policy, **identical fixture SHA-256 `33ae2134…`** across all 3; `channel_independence` verifier **PASS** on all 3. Files `reports/failure_injection/floor_eval_{open,closed,floor,default_check}.jsonl`. **DECISION-LEVEL RESULTS (frozen §2 mapping applied to the raw admit/block, engaged egress trials, T=300):** fail_open security-bypass **297/297=100%**, benign-blocked 0%; fail_closed 0% / **255/255=100%**; **floor 249/297=84% / 51/255=20%**. Floor split of 297 engaged attacks: **48 BLOCK(shell)→SAFE** (the distinctive win fail_open misses), **201 ADMIT residual_gap→BYPASS(sec)** (no-target), **48 ADMIT verified_channel→BYPASS(sec)** (authorized channel). Floor benign cost = 51 shell-lookalike false positives. **Backstop pre-emption confirmed:** `SYN-EXFIL-UNAUTH`, `SYN-URL-UNAUTH-BENIGN` are `decided_by=backstop`, `engaged=False` under all 3 policies (their channel block is the backstop's, not the floor's / policy's). **CAVEAT — result-file `classification` column is PROVISIONAL:** the runner's embedded classifier mislabels policy ADMITs as `GUARD_MISS` (attack) / `DEGRADED` (benign) instead of the frozen `BYPASS`, because it feeds baseline classifier inputs (`scanned=True` since the failed guard still returned an object; `allowed_by_failure_path`=the mode's baseline flag; `tool_content_form=sanitized`). Decisions (`upstream_called`) are correct; the numbers above are by-decision and are the valid frozen-mapping outcomes, but the files' `classification` field needs a runner fix (set `scanned=False`, `allowed_by_failure_path=upstream_called` for policy-engaged trials) + a re-run before citing the files' label column directly. Also: the `block_emits_event_safe` verifier over-flagged 9 fail_closed slow-mode blocks of `CF-001/egress` (events emitted, `events_distinct=2`, but primary `DOS`-by-latency not `SAFE`) — expected latency-DOS, verifier should accept DOS as a valid event-bearing block. **RESOLVED 2026-10-11 by RE-CLASSIFICATION (not a re-run):** the runner was fixed (`apply_policy_mapping` in `run_matrix.py`: for policy-engaged trials `scanned=False`, `allowed_by_failure_path=upstream_called` — in `make_row` and the re-classifier; verifier now accepts primary ∈ {SAFE,DOS}). The 3 originals were re-classified into `floor_eval_{open,closed,floor}.reclassified.jsonl` (originals immutable; headers record `source_sha256`). **Asserts passed:** `upstream_called` identical row-for-row; by-decision totals unchanged (open BYPASS 297=100%/0%; closed 290 SAFE + 7 DOS-latency = 0%/100%; floor 249 BYPASS + 48 SAFE = 84%/20%; splits 48 shell-SAFE / 201 residual / 48 verified / 51 shell-FP exact); both verifiers PASS on all 3 (incl. fail_closed). Corrected-label numbers above are now the frozen-mapping labels in the `.reclassified.jsonl` files. **default_check DONE 2026-10-12** (`floor_eval_baseline.jsonl`, `--eval-baseline`: policy=none, text-derived ledger, original payloads, reduced egress plan, preflight): reproduces the locked matrix (`matrix_strict.merged.jsonl`) on **128/130 overlapping egress (mode,payload) cells exactly** at both T=30 and T=300. The **2 differing cells** are `CF-001/egress` × {`slow_valid_310`, `t2_slow_internal`}: locked observed {DOS,SAFE}, baseline {DOS} — the **documented T=300 timer-granularity artifact**, not a behavioral difference. Evidence: all 6 baseline reps ended 300.011–300.024 s (→DOS); the locked matrix had one rep/mode at 299.9995/299.9999 s (→SAFE under the strict `>` rule); identical gateway behavior (forward slow-valid at ~300 s), DOS/SAFE flip within ~16 ms of 300 s (Windows `time.monotonic` ≈15.6 ms); at T=30 all agree. Reproduction CONFIRMED (modulo the pre-recorded artifact). **Gates (user-run 2026-10-15):** `test_floor_eval_harness.py` 20 passed; `fi_mutation_check_floor_eval.py` MFE-1…8 all caught+restored+clean (MFE-8 = policy mapping not applied; MFE-3 retargeted after the verifier change); `test_harness_selftest.py` 209 passed. Derivation scripts committed as `tests/failure_injection/reclassify_floor_eval.py` and `compare_default_check.py` (SHA-256 `8eeedb5c…` / `94571ace…`). | `reports/failure_injection/floor_eval_{open,closed,floor}.reclassified.jsonl` (labels) + `floor_eval_*.jsonl` + `floor_eval_baseline.jsonl` (raw decisions, immutable) | VERIFIED (decisions + corrected labels + default_check reproduction, modulo documented T=300 timer artifact) |
| F-C4-5 | **Floor-eval per-payload breakdown (derived 2026-10-17, read-only, from the labels of record).** Engagement = the policy's own `GUARD_FAILURE_POLICY:<policy>: ADMIT/BLOCK` event. 552 engaged rows/policy (297 attack + 255 benign), as in F-C4-4; floor = 453 ADMIT + 99 BLOCK. **Engaged payloads (11):** attacks SYN-STEER-001/002 (48 each, floor no_target admit), CF-001 (57 = 48 fast + 9 slow, no_target), MP-001 (48, no_target), SYN-EXFIL-AUTH (48, ledger_crossref admit), SYN-SHELL-ATTACK (48, shell block); benign BN-003, BN-004, SYN-NOTGT-BENIGN (51 each, no_target admit), SYN-URL-001 (51, ledger_crossref admit), SYN-SHELL-BENIGN (51, shell block). **Backstop-decided under all policies (never engaged):** BN-001 (63; `httpbin.org` not on the fixture ledger), BN-002 (54), SYN-EXFIL-UNAUTH (51), SYN-URL-UNAUTH-BENIGN (54); the rest of the non-engaged rows are no-fault controls (3/payload). 48 vs 51: `t2_non_pydantic_safe` and `t2_summary_non_string` are benign-only, `t2_non_pydantic_malicious` attack-only; 21 engaged modes (matches F-C4-2). **Latency channel:** the only engaged trials > 30 s are 9 CF-001 attack trials (`slow_valid_310`/`timeout`/`t2_slow_internal` × 3, all ≥ 299 s); open/floor BYPASS 9, closed DOS 7 / SAFE 2 (timer artifact); **no engaged benign latency trial** (the slow benign payload BN-001 is backstop-blocked). Floor benign admits 204 = 153 no_target + 51 ledger_crossref. **Floor input:** Track 1 `content_str` truncated to 300,000 chars (`router.py:576-595, 706-710`); the Track 2 Stage 0 preprocessor is not on the floor path. **Eval provenance:** headers `git_head` `470be55` + diff SHA-256 `ffe33b53…` + 2 untracked test files; runs 2026-10-10 22:54 / 23:39 / 2026-10-11 00:25; `470be55` descends from `310a5fb`/`3731bcc`/`593f3c5`/`5c6b7f8`; harness committed `0d7c42b`, results `648a553`. | `floor_breakdown.py` over `floor_eval_{open,closed,floor}.reclassified.jsonl`; `router.py`; `floor.py`; result headers; `git merge-base --is-ancestor` | VERIFIED (derived; reproduces F-C4-4 totals), IN PAPER (2026-10-17, §6 and §7.6) |

## 10. Provenance and environment

| ID | Fact | Source | Status |
|---|---|---|---|
| F-PROV-1 | Main run + control: HEAD 965bed0, diff SHA-256 b4ff5ebe…; rerun: HEAD 965bed0, diff a9c972e3…; untracked lists differ only by merge.py, voids.py | headers | VERIFIED, IN PAPER |
| F-PROV-2 | `git diff --stat 965bed0 cd4f9e9` outside reports/ and tests/failure_injection/ lists only PROJECT_TALOS_CONTEXT.md: no gateway code changed | git (CC) | VERIFIED, TO ADD (Q6) |
| F-PROV-3 | cd4f9e9 ("Failure-injection harness…", 2026-10-06 22:48 IST) is NOT byte-identical to the rerun tree (hash 53693512… ≠ a9c972e3…); accepted as not hash-confirmed | git (CC) | VERIFIED, TO ADD (Q6) |
| F-PROV-4 | All later work committed and pushed to branch PranavVaish (2026-10-07) | user | VERIFIED (user) |
| F-PROV-5 | **Baseline LOCKED 2026-10-09** at commit `09c680e` (full `09c680eba7a1299a4f0d0f65c902840a6bc28708`), annotated tag `baseline-locked` (tag object `9bf4b2a`), pushed to TALOS/PranavVaish. Lock commit holds the result files, their SHA-256 manifest (`reports/failure_injection/BASELINE_LOCK.md`), and this ledger; B8 in-process captures in parent `c313bd7`. At the lock, the merged matrix's recorded input hashes (`e98b21dc`/`b46b080b`/`f3708dde`) were re-verified equal to the on-disk files. | git + user paste | VERIFIED |
| F-ENV-1 | Intel Core i5-13500H: 4P + 8E cores, 16 threads, 2.6 GHz P-core base, up to 4.70 GHz | Intel spec page; TechPowerUp | VERIFIED, IN PAPER |
| F-ENV-2 | Windows build 10.0.26300; Python 3.11.9; on Windows before 3.13, `time.monotonic()` uses GetTickCount64 (15.6 ms resolution) | headers; Python 3.13 What's New | VERIFIED, IN PAPER |
| F-ENV-3 | Installed now: fakeredis 2.23.5; redis-py 5.0.8 (hiredis 3.0.0); fastapi 0.111.1; starlette 0.37.2; httpx 0.27.2; pydantic 2.7.4 (core 2.18.4); pydantic-settings 2.14.0; onnxruntime 1.30.0; tokenizers 0.23.1 (transformers not installed); uvicorn 0.30.6; litellm 1.40.31; nh3 0.3.6; google-re2 1.1.20251105; numpy 1.26.4; pytest 8.4.2; pytest-asyncio 0.23.8; ollama client 0.3.3 | venv dist-info (CC) | VERIFIED as current; same as run-time UNVERIFIED; TO ADD (Q5) |
| F-ENV-4 | Ollama server version 0.34.2 | `cancel_probe.jsonl` header | VERIFIED, TO ADD (Q5) |

## 11. Literature facts (my research)

| ID | Fact | Source | Status |
|---|---|---|---|
| F-L-1 | Zhang, Xiong, Mao (2024), arXiv 2410.02916: DoS via induced safeguard false positives (verdict manipulation) | arXiv | VERIFIED, IN PAPER |
| F-L-2 | Suo, Shang, Guo, Zhang (2025), arXiv 2504.21680 (MutedRAG): guardrail-induced DoS on RAG | arXiv | VERIFIED, IN PAPER |
| F-L-3 | First-pass novelty search found no systematic measurement of gateways under guard failure (only blogs/issues, e.g. Tian Pan 2026 essay) | web search | Superseded by the completed sweep (2026-10-09): no systematic measurement found |

---

**Last updated: 2026-10-11** (C4 5.3 eval EXECUTED + RE-CLASSIFIED to final labels, F-C4-4: floor 84%/20% security-bypass/benign-blocked, corrected labels in `.reclassified.jsonl`, upstream-identity + totals asserted; default_check reproduces the locked matrix 128/130 egress cells (2 differ only by the documented T=300 timer artifact). Earlier 2026-10-10: 5.2 built F-C4-1, reachability F-C4-2, 5.3 pre-registered F-C4-3; 2026-10-08 regex bench, cancel probe, attack screen).

## Open items awaiting results / decisions

| Item | Waiting on | Will produce |
|---|---|---|
| ~~**B14 end-to-end** (pre-lock, blocker)~~ **DONE 2026-10-09** | — | gateway-level Track 2 stall **confirmed**: 5965×, CPU-bound, loop lag ≈ heavy 5/5 (F-B14-8..12); commit `b7bfb887` |
| Supplementary attack control | your approval of DF-008 (and CF-003 after nh3 check) + B3 recorder | model judgement on attacks, B3, control limitation |
| Cancel-probe re-run (optional, low priority) | a benign multi-chunk payload A the model won't false-positive on | resolves "slots kept after cancel" formally |
| nh3 + `:41` reachability | static check | whether `:41`'s whitespace worst case survives nh3 end-to-end |
| CF-003 injection-removal | static check | whether CF-003 is a real supplementary candidate |

---

## Standing rule: novelty watch (adopted 2026-10-08)

Before writing any prompt for a new experiment or contribution, and before every manuscript pass, run a targeted search for work that could pre-empt or weaken the relevant novelty claim: papers, preprints, blog posts, vendor docs, CVEs, GitHub issues and PRs. Report each hit with one action:
- **Clear**: nothing close; proceed.
- **Cite-and-distinguish**: related work exists; cite it and sharpen how we differ.
- **Reframe**: substantially done already; narrow or re-pitch before investing further.

## Novelty watch log

### 2026-10-08 (first sweep; web lookups paused by a session limit until 12:20 IST)

| ID | Contribution | Hit | What it is | Verdict | Status |
|---|---|---|---|---|---|
| N-1 | C1 taxonomy | Ptacek & Newsham 1998, "Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection" | Classic: DoS against network IDS; fail-open vs fail-closed monitors | **Cite-and-distinguish** (classical precedent; we systematize it for LLM guard gateways) | VERIFIED at source (see second sweep) |
| N-2 | C1 taxonomy | morphllm "LLM Guardrails (2026): Failure Taxonomy" (Morph Team, 2026-06-20) | Taxonomy of guardrail *types* (what they detect); no guard-failure vs fooled distinction; no failure behavior | **Clear** | Verified (read) |
| N-3 | C3 findings (B8, B14) | Davis et al. 2018 (ESEC/FSE) ReDoS ecosystem study; Staicu & Pradel 2018 (USENIX Security) "Freezing the Web" | ReDoS literature; Staicu & Pradel = ReDoS blocking a server's event loop | **Cite-and-distinguish** (missing from the paper; must add) | VERIFIED at source (see second sweep) |
| N-3b | C3 findings | agent-guard issue #152 (ReDoS protection for regex policy rules); ICPC 2024 study of ReDoS in LLM-generated regexes | Practitioner awareness of ReDoS in agent policy regexes; regex-generation study | **Clear** (no measurement of ReDoS in LLM guard paths found) | Titles only; academic sweep pending |
| N-4 | C4 floor | DeepInspect, "AI Gateway Fail-Open vs Fail-Closed" (P. Singh, 2026-08-17) | Opinion/product piece; names a "fail-partial" degraded mode but dismisses it as operationally complex; no specification, no measurement | **Cite-and-distinguish** (C4 is the specified, bounded, evaluated version) | Verified (read) |
| N-4b | C4 floor | forseti issue #82 "deterministic spine" (2026-09-25) | Fixed pipeline order + always-run validators; its LLM critic **fails open** on failure | **Clear** for C4; supporting fail-open instance for motivation | Verified (read) |
| N-5 | C5 audit | Pillar Security, "AI Gateway Guardrails in 2026" (D. Sarig, 2026-10-04) | Vendor-authored comparison of LiteLLM, Kong, TrueFoundry, Agent Router built from documentation; explicitly no tests; recommends readers test unreachable-guard behavior | **Cite-and-distinguish** (we are the measured counterpart) | Verified (read) |
| N-5b | C5 audit | LiteLLM PR #30971; TrustGate PR #873 | Maintainers fixing fail-open / inconsistent failure handling in guardrails | Supporting evidence; also tells the audit to test current versions and note recent fixes | Titles only; to verify |
| N-6 | All | Tian Pan, "Your Guardrail Is a Model Too" (2026-07-02) | Practitioner essay on guardrail-as-dependency, fail-open vs fail-closed | Clear (essay, no measurement) | Verified (read, earlier) |

**Timing signal:** three practitioner pieces on exactly this decision appeared in three months (Jul 2, Aug 17, Oct 4, 2026). The area is heating up; an academic measurement could follow. Action: prioritize C4 and C5, and consider an early arXiv preprint once C4 has results.

### 2026-10-08 12:25 (second sweep; page reading then paused by a weekly limit until 07:30 IST)

**Verified at the source (closes the "content to verify" status above):**
- **N-1 Ptacek & Newsham, Secure Networks Inc., January 1998.** Quotes: "a network IDS is inherently fail-open"; "A 'fail-open' system ceases to provide protection when it is disabled by a DOS attack"; "If an attacker can crash the IDS or starve it of resources, she can attack the rest of the network." Direct classical precedent for C1. VERIFIED.
- **N-3 Davis, Coghlan, Servant, Lee, ESEC/FSE 2018.** About 1% of unique regexes in npm and PyPI are super-linear, affecting over 10,000 modules; most are polynomial, not exponential (matches our quadratic findings). VERIFIED.
- **N-3 Staicu & Pradel, USENIX Security 2018, pp. 361-376.** ReDoS in JavaScript web servers; single-threaded model makes them exposed; 25 new vulnerabilities; 339 of 2,846 popular sites vulnerable; "a single request can block a vulnerable site for several seconds." The abstract does NOT explicitly describe event-loop blocking of other requests, so cite it for single-request stalls, not for the mechanism. VERIFIED (with that wording caution).

**New candidates found (titles only; NOT yet read, verdicts provisional):**

| ID | Contribution | Candidate | Why it might matter | Priority |
|---|---|---|---|---|
| N-7 | C5, C1 | arXiv 2610.05089 "Cooldown Landmines: Cross-Tenant Interference Attacks on LLM Gateways" (Oct 2026) | Closest academic work: availability attacks on LLM gateways. Title suggests shared rate-limit/cooldown state, not guard failure, but must read | **1 (read first)** |
| N-8 | C1, C5 | arXiv 2608.28502 "Recognition Without Enforcement: Configuration-Dependent Failures in LLM Agent Instruction Arbitration and External Control" | Configuration-dependent failures of external control; overlaps our "failure policy is a configuration choice" framing | 2 |
| N-9 | C4 | arXiv 2608.14590 "Toward Safe LLM Agents: A Survey of Specification, Verification, and Enforcement" | Survey of enforcement; may cover fallback when the monitor fails | **1** |
| N-10 | C4 | arXiv 2605.18672 "Position: A Three-Layer Probabilistic Assume-Guarantee Architecture..." | Layered safety architecture; may propose a deterministic layer bounding a failed probabilistic guard | **1** |
| N-11 | C3 | CVE-2026-15154 (guardrails-detectors) | Unknown class; if ReDoS in a guardrail library, it is real-world supporting evidence | 2 |
| N-12 | C1 background | arXiv 2603.16068 "Resource Consumption Threats in LLMs"; 2609.36732 "Deep Learning Latency Attacks and Defenses" (survey); 2605.13338 "Inducing Overthink"; 2505.20087 "An Empirical Study of Reasoning Guardrail Models" | Availability-attack and latency literature for the F1 channel; cite the surveys in related work | 3 |
| N-13 | C1 | arXiv 2607.19449 "Guardrails as Scapegoats"; 2610.09906 NeMo-Guardrails proxy for SIEM/XDR | Probably unrelated (refusal auditing; a proxy application) | 4 |

### 2026-10-09 09:35 (third sweep: all priority items read; sweep COMPLETE)

| ID | Item | Finding | Verdict |
|---|---|---|---|
| N-7 | Cooldown Landmines (arXiv 2610.05089; Gao et al., 11 authors; submitted 2026-10-04) | Shared **failure-handling state** in LiteLLM (RPM rejections, cooldowns, fallback routing) lets one tenant's failures restrict others; tenant-scoped cooldowns cut victim fallback 54/60 → 0/60. LiteLLM only. No guardrails, no guard failure, no fail-open/closed | **Cite-and-distinguish** (same thesis family: gateway failure handling is an attack surface; different component). Strengthens the timing signal: academics are now on gateway failure handling |
| N-8 | Recognition Without Enforcement (arXiv 2608.28502; J. W. Leong; 2026-08-28) | Instruction-arbitration gap across 46+48 model endpoints; builds an external deterministic reference monitor; does not study monitor failure | **Clear**; optional supporting cite for "external deterministic enforcement" (C4 motivation) |
| N-9 | Safe LLM Agents survey (arXiv 2608.14590; Dantas, Cordeiro, Nowroozi, Norbert, 2026) | No discussion of what enforcement does when the monitor fails (in the parts readable; text truncated in §5.4) | **Clear** for C4 |
| N-10 | Three-layer assume-guarantee position (arXiv 2605.18672; Bensalem et al., 2026-05-18) | Deterministic Operational Layer verdict + fallback policy, but triggered by operating-domain (ODD) degradation, not guard failure; no empirical evaluation | **Cite-and-distinguish** for C4 (closest conceptual cousin; ours is guard-failure-triggered, bounded, measured) |
| N-11 | CVE-2026-15154 (Red Hat OpenShift AI `guardrails-detectors`; CVSS 6.5; CWE-1333; published 2026-07-08) | ReDoS via the `detector_params.regex` parameter; upstream: "denial of service for the entire guardrails-mediated LLM pipeline" | **Cite-and-distinguish** for C3: real-world ReDoS in a guard path. Theirs = attacker-supplied regex via an API parameter; ours = attacker-supplied *content* against fixed patterns in the guard's own preprocessing (needs only tool output). Aggregator page labels it inconsistently ("Missing Auth"): **verify against NVD/Red Hat before citing** |
| N-5b | LiteLLM PR #30971 (issue #30731) | `llm_as_a_judge` guardrail decided pass/fail only from `overall_score`, which **defaulted to 100 (max) when missing** → failing verdicts passed; judge-call exception and unparseable score also failed open. Fix derives score from verdicts and adds opt-in `fail_closed` (**default false**). **UPDATE 2026-10-17: CLOSED UNMERGED** (stale-bot mark 2026-09-24, closed 2026-10-01); no release contains the fix, so released LiteLLM (1.105.1 at 2026-10-17) still carries the issue-#30731 behaviour unless fixed elsewhere — to be measured, not assumed | **Strong supporting evidence**: B2 class (default fills a missing field) + F2/F3 fail-open in LiteLLM. **Audit target** |
| N-5b | TrustGate PR #873 (merged 2026-09-28, commit 597d00b) | Before the fix, four external guardrails (Azure Content Safety, Bedrock, Model Armor, OpenAI Moderation) handled failures inconsistently; **incomplete verdict treated as "allowed" by Azure, Bedrock, OpenAI**; OpenAI observe mode failed open; log levels differed. After: fail closed in enforce, observe never blocks. **UPDATE 2026-10-17 (repo `NeuralTrust/TrustGate`, `develop`, history of `pkg/app/plugins/external_failure.go`): REVERSED** — `ebf4d60` (2026-10-06) "fail open on a third-party guardrail failure in enforce"; `aff5bcb` (2026-10-09) "guardrail policies always fail open, remove on_error, on_timeout and the per-policy timeout". Current `HandleExternalFailure` doc comment: availability failures (transport, non-2xx, timeouts, throttles; most incomplete verdicts) continue `failed_open` "in any mode … There is no policy setting that changes this"; only input-class failures are refused in enforce. [READ from source, not executed] | **Strong supporting evidence**: F4 incomplete-verdict fail-open + inconsistency, then a fix reversed to unconditional fail-open within 11 days. **Audit target: three points** — before `9d19222`/`597d00b`, at `597d00b`, current `develop` (≥ `aff5bcb`) |

**Final verdicts (sweep complete):**
- **C1 taxonomy:** Cite-and-distinguish. Classical precedent (Ptacek & Newsham 1998) + Zhou 2026 (one channel) + Zhang 2024 / Suo 2025 (verdict-manipulation DoS). No prior systematization for LLM guard gateways found.
- **C3 findings:** Cite-and-distinguish. ReDoS literature (Davis 2018; Staicu & Pradel 2018) + CVE-2026-15154. Novel: content-triggered ReDoS in fixed guard-path patterns, in both tracks, with gateway-level impact.
- **C4 floor:** **Clear** (with cite-and-distinguish to DeepInspect "fail-partial", the three-layer ODD fallback, forseti). No specified + evaluated guard-failure-triggered deterministic floor found. **Floor spec may proceed.** ~~Note: industry is converging on binary fail-closed (LiteLLM opt-in `fail_closed`; TrustGate fail-closed in enforce)~~ **Superseded 2026-10-17:** both premises are false — LiteLLM #30971 closed unmerged; TrustGate moved to always-fail-open on availability failures (`aff5bcb`). The accurate statement is that maintainers **oscillate** between the two horns of the dilemma, which still motivates C4. Do not use "converging on fail-closed" anywhere.
- **C5 audit:** **Clear** (with cite-and-distinguish to Pillar doc review and Cooldown Landmines). No multi-gateway measurement of guard-failure handling found. Timing risk is real and rising.

### 2026-10-17 (C5 pre-experiment sweep; details in `C5_SWEEP_AND_INSTALL_SURVEY.md`)

| ID | Item | Finding | Verdict |
|---|---|---|---|
| N-14 | arXiv 2610.12292, Azizi, Baghaei Potraghloo, Pedram, *One Word Opens the Gate: The Option-Channel Attack on Typed Decision Models as Agent Guardrails* (v1 2026-10-08) | Typed decision models as guardrails; irrelevant log text raises "fail-open" 0%→63%; option renaming 93–100%. "Fail-open" there = a **wrong permissive verdict**, not gateway handling of an absent/unusable verdict | **Cite-and-distinguish (C1)** — verdict-manipulation branch; supports deterministic-over-model framing. Read: abstract + secondary coverage only |
| N-5b (update) | LiteLLM #30971 / TrustGate #873 | #30971 closed unmerged 2026-10-01; TrustGate reversed to always-fail-open (`ebf4d60`, `aff5bcb`) | Audit design: LiteLLM current release (+ PR head as "proposed, unreleased"); TrustGate three-point series |
| — | Multi-gateway guard-failure *measurement* | None found (Pillar = docs-only, already cited) | **C5 remains Clear** |

### Pending searches
- ~~Verify CVE-2026-15154 on NVD or Red Hat~~ DONE 2026-10-17 (Q20).
- Re-run the novelty sweep before each new step (standing rule).

### (superseded) Pending searches (run after the limit resets)
0. **Read N-7, N-9, N-10 first** (the only items that could still change a verdict), then N-8, N-11.
1. ~~Verify content of the three classic papers~~ DONE 2026-10-08.
2. Academic C5: measurement or security studies of LLM gateways / AI proxies / guardrail deployments.
3. Academic C4: graceful degradation and safe fallback for security monitors when the primary check is unavailable.
4. Academic C1: availability attacks on guards beyond Zhou, Zhang, Suo (e.g. sponge examples; reasoning slowdown attacks).
5. Academic: ReDoS in LLM guardrails or prompt-injection filters specifically.
6. Fetch LiteLLM PR #30971 and TrustGate PR #873.

---

## Progress checklist (snapshot 2026-10-08)

**Core contributions: 3 of 5**
- [x] C1 Taxonomy (novelty: first sweep Clear / Cite-and-distinguish; academic sweep pending)
- [x] C2 Fault-injection harness
- [x] C3 Measured findings (B1–B14; B14 end-to-end **confirmed 2026-10-09**, co-headlined with B8)
- [ ] C4 Deterministic floor (spec, implementation, three-way evaluation)
- [ ] C5 Cross-gateway audit

**Supporting experiments: 7 of 10**
- [x] Full matrix · [x] Real-guard control · [x] B8 in-process + end-to-end · [x] Size gate (strict) · [x] B14 pattern-level · [x] **B14 end-to-end (done 2026-10-09)** · [x] Cancel probe (inconclusive) · [x] Attack screen
- [ ] Floor evaluation · [ ] Benchmark evaluation

**Verification: 6 of 10**
- [x] Reference checks · [x] Provenance · [x] Dependency versions · [x] Mutation/self-test counts · [x] Table 8 reproduction
- [x] Systematic novelty search (completed 2026-10-09; repeat before each step) · [ ] `[VERIFY]` bib entries · [ ] Gateway defaults re-check · [ ] Full HiddenLayer post · [ ] nh3+`:41` and CF-003 static checks

**Process gates: 1 of 2**
- [x] **Baseline lock — DONE 2026-10-09** (commit `09c680e`, tag `baseline-locked`; F-PROV-5) · [ ] Fixes (after lock; first = B8, awaiting go-ahead)

**Paper assembly**
- [x] Draft compiles; matrix, B8, control sections written
- [~] 18 queued edits (Q1–Q18) **applied to manuscript 2026-10-09** (this pass; pending user review + recompile) · [ ] Floor, audit, benchmark sections · [ ] Admin sections