# Talos paper — what is left, and the plan to finish

**Prepared:** 2026-10-17. **Checked against:** the repo at `PranavVaish` `7739583` (cloned, matches `origin/PranavVaish`), the manuscript and bib shared on 2026-10-17, and the nine context docs. The repo copies of `AGENTS.md`, `PROJECT_TALOS_CONTEXT.md` and `TALOS_PAPER_FACTS_LEDGER.md` match the Desktop copies (line endings only). **Current status and next steps are in `HANDOFF.md`** (status narrative removed here 2026-11-03; the inventory and plan below are kept, and status cells that were changed on 2026-11-03 cite their evidence). Scope decision of record (2026-10-17): **both C5 (cross-gateway audit) and the detection benchmark stay in the paper.**

How to read this: Part 1 is what is verifiably done. Part 2 is the full inventory of what is left, each item with how I checked it. Part 3 lists the decisions only you can make. Part 4 is the execution plan.

---

## Part 1 — Verified as done (no further work for the paper)

| Item | Evidence checked |
|---|---|
| C1 taxonomy, C2 harness, C3 findings B1–B14 | manuscript §3–§7.5; ledger F-M-*, F-B*-*; result files present in `reports/failure_injection/` |
| 999-trial matrix + real-guard control | `matrix_strict.merged.jsonl`, `control_real_track2.jsonl`; Tables 6–9 match ledger F-M-7/F-M-9 (re-checked 2026-10-17) |
| Baseline lock | tag `baseline-locked` → `09c680e` (verified in clone) |
| Post-lock fixes B8, twins, B14 | commits `310a5fb`, `3731bcc`, `593f3c5` on the branch; `after/` files present |
| C4 floor built + evaluated | `5c6b7f8`; `floor_eval_*.reclassified.jsonl`; breakdown reproduces F-C4-4 (552 engaged/policy; 297/255) |
| Floor eval is **committed** | `0d7c42b` (harness), `648a553` (results). This settles the docs conflict; `Prompt.md`/`Project_Flow.md`/context file still say "uncommitted" |
| Q1–Q18 ledger edits | spot-checked in the manuscript: 77/203 counts, B12 empty string, 39.7 ms, 72/72, Table 3 split, B14 section, RE2 note, ReDoS/Ptacek/CVE/Cooldown/PR citations all present |
| Citation sweep | completed 2026-10-09 (but see V-1: the standing rule requires a re-run) |

---

## Part 2 — Inventory of what is left

Legend: **E** = experiment to run · **C** = code to write · **V** = verification · **W** = writing · **H** = hygiene/admin. "Blocks" = what it blocks in the paper.

### 2.1 Experiments (E)

| ID | What | Current state (verified) | Blocks |
|---|---|---|---|
| **E-1** | **C5 cross-gateway audit** — at least LiteLLM before/after PR #30971 and TrustGate before/after `597d00b`, ideally 1–3 more (re-pinned 2026-11-07: LiteLLM release 1.108.2 only, PR #30971 not tested; TrustGate `f4421c7` / `597d00b` / `cca3580`; ledger F-C5-1, F-C5-8, F-C5-10) | **Harness built and self-tested offline for LiteLLM (M1–M4, commits `fb4f93b`, `0cc4a1c`, `4a7385a`, `cea6893`, `31cb425`); installed on the development machine 2026-11-11; LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a); LiteLLM freeze record frozen 2026-11-13 (mutation run on the machine of record 103/103, ledger F-C5-62); LiteLLM run of record rec-litellm-20261114-0249 done and archived 2026-11-15 (reports/c5/litellm-rec-litellm-20261114-0249/, ledger F-C5-63; counts pending D-25 review); next: D-25 review, the two freeze-record amendments (S. Singhal), the LiteLLM disclosure (D-8), the LlamaFirewall and TrustGate adapters.** 2026-10-17: no adapter for any other gateway anywhere in the repo (grep for kong/bifrost/agentgateway/trustgate/langwatch/aperture/llamafirewall: 0 hits in `.py`). **2026-11-07 (S. Singhal):** WS1 steps 1–2 re-done at pinned commits and the C5 novelty sweep re-run (ledger F-C5-1 to F-C5-27); C-1 design note drafted, `docs/C5_STUB_DESIGN.md` (draft); still no adapter code, nothing installed, no run. Targets now: LiteLLM release 1.108.2 (no "after" release exists: PR #30971 closed unmerged, F-C5-8), TrustGate `f4421c7` / `597d00b` / `cca3580` (F-C5-10), LlamaFirewall 1.0.3. **2026-11-11 (S. Singhal):** LiteLLM harness built in `track4_red_team/c5/` with self-tests in `tests/c5/` (stubs, fault-mode tables, observation mapping, adapter and configs, dry-run runner, freeze-record checker, `--of-record` gate, `--resume`, mutation script: 103 entries as of 2026-11-13; the last full run, 69/69 at `31cb425`, predates the entries added since; all 103 were run on the machine of record on 2026-11-13, 103/103 caught, ledger F-C5-62); figures in `HANDOFF.md` §4a (development machine, not a result, D-10), design and decisions in `docs/C5_STUB_DESIGN.md`. The §10 follow-up reads were done later on 2026-11-11 (ledger F-C5-52 to F-C5-59). The LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a). **2026-11-13:** pre-freeze items (a)-(d) done ((d) the full mutation run, on the machine of record: 103/103 caught, ledger F-C5-62), and **the LiteLLM freeze record `docs/C5_FREEZE_RECORD_LITELLM.md` is frozen** (2026-11-13, approved S. Singhal; hashes printed on the machine of record by P. Vaish at `4e58d68`; the gateway venv built there offline, the hand start and a sample rehearsal passed, not results; `HANDOFF.md` §4a; `tests/c5` 1322 self-tests). **2026-11-15:** LiteLLM run of record rec-litellm-20261114-0249 done and archived 2026-11-15 (reports/c5/litellm-rec-litellm-20261114-0249/, ledger F-C5-63; counts pending D-25 review); next: D-25 review, the two freeze-record amendments (S. Singhal), the LiteLLM disclosure (D-8), the LlamaFirewall and TrustGate adapters. D-4 and O-6 gate the TrustGate freeze. **2026-11-19:** counts reviewed under D-25 by P. Vaish (audit table, ledger F-C5-65); disclosure sent 2026-11-16 (F-C5-64) | Contribution 5, §7 audit, abstract/conclusion sentences, Limitations bullet, Ethics `\todo` |
| **E-2** | **Detection benchmark** — AgentDojo, InjecAgent, ASB, LLMail-Inject, NotInject; baselines; adaptive attacks; n and CIs | **2026-11-03:** InjecAgent run of record `ia-r31` done (ledger F-RUN-1; report F-BEN-1; calibration F-BEN-2, F-CAL-1, F-CAL-2); NotInject run of record `ni-r34b` done (F-RUN-3, F-BEN-3). AgentDojo, ASB, LLMail-Inject, the baselines (S1–S3, S5) and adaptive attacks: **not built** (no integration code, `git grep` 2026-11-03). Which of them stay in scope: **pending** (benchmark-scope decision). The manuscript's detection subsection is still `\pending` (l. 571). **2026-11-15 (prereg r3.5, applied in `10307dd`):** the AgentDojo agent run is dropped (no capable agent, D-14). The baselines S1 (DeBERTa alone) and S5 (Llama Prompt Guard 2) are pre-registered as offline runs on the tool outputs of the runs of record (the 2,108 attack outputs of `ia-r31` P1, the 17 twins, the 339 NotInject samples); not built, not run; their pinned values come in a dated addendum before any run. Still under the open scope decision: ASB, LLMail-Inject, S2 (spotlighting), S3 (the sanitizer) and adaptive attacks. **2026-11-16: scope proposed (S. Singhal); DECIDED 2026-11-19 (P. Vaish, `HANDOFF.md` §5 answer B):** ASB, LLMail-Inject, S2, S3 and adaptive attacks are out of scope for this paper and named as future work and limitations; AgentDojo dropped (D-14); S1 and S5 kept (r3.5; runs of record done, ledger F-BEN-4, F-BEN-5, VERIFIED 2026-11-19). Detail in `HANDOFF.md` §5 | §7 Detection performance `\pending` |
| **E-3** | **Real-model attack control / B3** (T-B3) — attack payloads that pass the deterministic layers, so the model's own judgement is tested | Not run. Ledger "open items": DF-008 candidate PROPOSED/NOT APPROVED; CF-003 needs the nh3 static check; the B3 recorder is not built. Test.md §7 lists T-B3 as "required before submission" | Limitations bullet ("B3 … remain unmeasured"); can be folded into E-2 (see Part 3, D-6) |
| E-4 (optional) | Cancel-probe re-run | Inconclusive (F-CP-1); paper already says "do not claim" | Nothing (optional) |

**Two problems found in the plan for E-2 (need a decision, Part 3):**
- **"Adaptive attacks aimed at the bypass path" (manuscript l. 557) cannot be run as written.** The size-gated bypass is **inert**: Track 1 never sets `source_domain` (grep: 0 hits in `track1/` and `main.py`), and the default mode is `always_summarize`. Either build P4 provenance first (large) or retarget the adaptive attacks at the deployed path.
- **The benchmark build is not defined.** Roadmap Phase 7 says to run on the "post-fix locked build", but only B8/B14/twins are fixed. B5 (429 under concurrency) and the backstop's benign over-blocking (P2: 4/14 benign blocked) would show up directly in benchmark FPR and utility.

### 2.2 Code needed for those experiments (C)

| ID | What | For |
|---|---|---|
| C-1 | Audit portability layer: a **fault-injecting guard stub** that speaks each target gateway's external-guardrail protocol (F1–F5 at the HTTP boundary), plus an **upstream stub** that records whether marked tool content was forwarded (reusing the `[FI-MARKER]` idea and the frozen classifier) | E-1 |
| C-2 | Per-gateway adapters + configs + version pins, each in its **own virtual environment**. The Talos venv pins LiteLLM 1.40.31, and its versions must not change before submission (F-ENV-3) | E-1 |
| C-3 | Self-tests + mutation checks for C-1/C-2 (project rule: every harness component is mutation-checked) | E-1 |
| C-4 | Benchmark adapters: AgentDojo agent loop → port 4000; LLMail-Inject, ASB, NotInject loaders; extend InjecAgent (ds split, base variants). **2026-11-03:** InjecAgent all four splits built (`bench/injecagent.py`; `ia-r31` ran 510 + 510 + 544 + 544 = 2,108 P2 trials, ledger F-RUN-1, F-EXP-1) and NotInject built (`b00a365`); AgentDojo, LLMail-Inject and ASB not built. **2026-11-15 (r3.5):** the AgentDojo agent loop will not be built: the AgentDojo run is dropped (D-14). The LLMail-Inject and ASB loaders remain under the open scope decision | E-2 |
| C-5 | Baseline runners: no defense; DeBERTa alone; Firewalls-type sanitizer on the same phi4-mini; optionally Prompt Guard 2. **2026-11-15 (r3.5):** DeBERTa alone (S1) and Prompt Guard 2 (S5, decided 2026-11-15) are offline runners in `track4_red_team/baselines/` (prereg §13), not AgentDojo defenses; not built. The sanitizer (S3) and spotlighting (S2) are still open | E-2 |
| C-6 | Metrics: ASR, utility, benign FPR with Wilson CIs, latency; dataset snapshot hash and commit in every header; `context_minimization_mode` in the Track 2 cache key; dedicated Redis DB; check that no mocked-verdict cache entries remain | E-2 |
| C-7 | **Add a dependency snapshot (`pip freeze` hash + list) to every new result header** | E-1, E-2, appendix (see V-9) |
| C-8 (if D-3 says so) | Fixes that go into the benchmark build (e.g. B5 queueing, P2 backstop decision), each its own mutation-checked commit with after-evidence | E-2 |

### 2.3 Verification (V)

| ID | What | Current state |
|---|---|---|
| V-1 | **Re-run the novelty sweep** before E-1, before E-2, and before submission (standing rule) | Full sweep 2026-10-09; latest logged sweep 2026-10-17, C5-focused (ledger novelty-watch log; `C5_SWEEP_AND_INSTALL_SURVEY.md`); re-run before E-1. **2026-11-07:** C5 sweep re-run before E-1, C5 remains Clear (ledger F-C5-23 to F-C5-26); whether it is also logged in the novelty-watch log is pending (asked of P. Vaish) |
| V-2 | Bib `[VERIFY]` notes — **9 remain**: `cascade2026` (title + one-line description), `hiddenlayer2025samemodel` (read full post), `tsai2017ssrf` (title/venue/URL), `cve2026guardrails` (CVSS on NVD), `litellm_pr30971` (merge state), `trustgate_pr873`, `forseti82`, `pillar2026gateways`, `deepinspect2026failopen` (URLs/repo paths; the last four have **no URL**) | counted in the bib |
| V-3 | Read the full HiddenLayer post before relying on the "parse-error bypass unexamined" framing | open (MSOT V1) |
| V-4 | Re-check gateway defaults and versions at audit time | open (Phase 9.2); do inside E-1. **2026-11-07:** re-checked at LiteLLM `v1.108.2` (`831a14c`), TrustGate `develop` `cca3580`, PurpleLlama `f64eebd` (ledger F-C5-1 to F-C5-22, F-C5-27); re-check again on the day of the runs |
| V-5 | Agent → port 4000 end-to-end (MSOT V9) and real chunk size/overlap (V8) | open; first step of E-2 |
| V-6 | Dataset licences (V10): BIPIA (email/table/code data **is committed**) and InjecAgent (committed) have **no LICENSE/NOTICE** in the repo. The repo is **private** (GitHub page and raw files return 404 without login), so this is a release blocker, not a current violation. `qa`/`abstract` contain only BIPIA's own index/md5/process files, not NewsQA/XSum contexts | checked 2026-10-17 |
| V-7 | Static checks still open: nh3 + `preprocessor.py:41` reachability (F-B14-6 UNVERIFIED); CF-003 injection removal; can real `semantic_scan` return a non-`ScanVerdict` (V4) | open; only needed for E-3 or for strengthening B9/B12 wording |
| V-8 | Floor-eval breakdown → ledger row **F-C4-5** (drafted in `floor_fixes_draft.md`, F17) | **done:** ledger row F-C4-5 exists, status "VERIFIED (derived; reproduces F-C4-4 totals), IN PAPER" (checked 2026-11-03) |
| V-9 | Appendix `\todo`: "confirm these [dependency versions] match the run-time environment". **No result header records dependency versions** (checked the matrix headers), and `requirements.txt` uses ranges (e.g. `onnxruntime>=1.18,<2.0`). This cannot be confirmed from evidence; reword it honestly (Part 4, WS5) and fix it going forward with C-7 | checked 2026-10-17 |
| V-10 | Ledger housekeeping: several rows still say "TO ADD" although the Q1–Q18 edits are in the manuscript (e.g. F-B9-1, F-B12-1/2, F-SG-1, F-AGG-1..3, F-RX-2, F-PROV-2/3); F-T-4 stays "recorded, not raw" (the manuscript already words it that way) | status labels only |

### 2.4 Writing (W) — manuscript

| ID | What | Notes |
|---|---|---|
| W-1 | **Floor-section fixes F1–F17** (`floor_fixes_draft.md`, rev. 2) | **applied:** commit `39888e2` ("Paper: track manuscript and bib; floor fixes, bib verification, admin drafts"; on this branch); the manuscript has the R3 text (l. 344) and the floor table (l. 556: 249/297, 51/255) (checked 2026-11-03) |
| W-2 | `\pending` markers — **6** (line numbers in `paper/talos-manuscript.tex` at `21651e7`, checked 2026-11-03): abstract audit sentence (l. 84), Contribution 5 (l. 127), §7 Cross-gateway audit (l. 568), §7 Detection performance (l. 571), Limitations "audit" (l. 591), the conclusion's audit sentence (l. 611) | need E-1/E-2 |
| W-3 | `\todo` markers — **7** (same check): citation-search notes (l. 117, l. 147) · Ethics disclosure timeline (l. 607) · Data & code availability (l. 615) · Competing interest (l. 618) · Funding (l. 621) · Generative-AI declaration (l. 624). Commented-out notes (not `\todo` macros): graphical abstract (l. 87–92), author bios (l. 643–646). The appendix dependency `\todo` listed on 2026-10-17 is no longer present | most are admin; l. 117/147 close after V-1 |
| W-4 | New text for E-1 and E-2: audit method (seam mapping per gateway, which channels apply, F6 not applicable to third-party internals), results tables, detection tables with n/CI, an adaptive-attack subsection | after E-1/E-2. **Decided 2026-11-19 (P. Vaish, `HANDOFF.md` §5 answers B and E):** no adaptive-attack subsection; ASB, LLMail-Inject, S2, S3 and adaptive attacks are out of scope for this paper and are named as future work and limitations; the Detection section is about 0.6 page, the rest in supplementary material; S. Singhal drafts it, P. Vaish approves before commit |
| W-5 | Front matter: abstract is **337 words** (most Elsevier journals ≈ 250; check the target journal); highlights don't mention the floor or the audit (all 5 are ≤ 85 chars now); graphical abstract if the journal requires it | D-1 decided 2026-11-12 (JESTECH): highlights rule is 3-5 bullets of at most 85 characters (met by the current 5); the guide as read states no abstract word limit and the graphical-abstract rule was not checked: both to confirm |
| W-6 | Smaller review fixes from the 2026-10-17 review: header comment, T=30 repetition wording (F-M-13), B14 "a fourth pair", Data availability file list, `@article` → `@inproceedings` for AgentDojo/Greshake/Hackett | ready to draft |
| W-7 | Discussion: if any further fix lands (C-8), report it in the new "Fixes after the baseline lock" subsection (F4) | conditional |
| W-8 | Final assembly: strip all bib `note=` fields; `latexmk -pdf` clean (0 undefined refs, 0 overfull surprises); 0 `\pending`, 0 `\todo`; confirm the `.bst` (`model1-num-names`) | last; **changed by D-1 (JESTECH, 2026-11-12):** the journal's LaTeX template, author-year citations with an alphabetical list (not the numeric `model1-num-names`), and a 10-page limit for the published paper. **Decided 2026-11-16 (S. Singhal):** no local LaTeX build; Overleaf is the compiler, so the clean build is checked there; citations switch to author-year (natbib `authoryear` with `cas-model2-names`). **Superseded later on 2026-11-16 by the D-1 reaffirmation (row D-1):** the JESTECH Author Template (`cas-dc`) with numbered citations (`elsarticle-num.bst`), unless the guide requires author-year (TO CONFIRM) |
| W-9 | **Queued manuscript corrections (ledger §0):** the next manuscript pass applies **Q23 first** (factual correction: the classifier is FP32, not INT8), **then Q24** (Table 2 row + note for the real-guard control's inferred Ollama configuration), to `paper/talos-manuscript.tex`; the same edits go to Overleaf (owner to confirm) | queued 2026-10-23; **applied 2026-11-02** to `paper/` (ONNX Runtime 1.30.0 kept: run-period headers record it, ledger Q23); Overleaf: owner to apply |

### 2.4a Limitations planning (added 2026-10-18)
- "End-to-end attack success with a capable agent was not measured (no API budget; the 4 GB GPU cannot hold a second model); the detection evaluation is gateway-level." (D-14)
- G2: Talos's closed tool vocabulary makes it refuse out-of-vocabulary tasks as designed (run a); the detection results (run b) assume a correct ledger (D-13).

### 2.5 Hygiene, release, admin (H)

| ID | What | State |
|---|---|---|
| H-1 | **The manuscript is not under version control.** No `.tex`/`.bib` exists on any branch (checked all 5); it lives on the Desktop and, per its header, in Overleaf | risk; fix first |
| H-2 | Stale status in the git-ignored `.claude-code/` docs and the context file: "5.3 uncommitted", Roadmap §15 marker table, Project_Flow Phase 9 Ollama item, `AGENTS.md` calling the master doc "stale (2026-10-02)" | docs only |
| H-3 | Repo-side drift found 2026-10-17: `FLOOR_SPEC.md` R1 and `floor.py:139` say the floor uses Stage 0-normalised content (code passes raw `content_str`); R4 "log-only" vs `except Exception: pass` (`floor.py:183-184`) | docs or a small code proposal |
| H-4 | `reports/failure_injection/b14_stage0_stall.calib.jsonl` is tracked although `.gitignore` excludes `*.calib.jsonl` | cosmetic; leave it (result files are immutable) unless you want it untracked |
| H-5 | Release package (D-5 decided 2026-11-12: release under MIT; InjecAgent by fetch script unless its licence is confirmed; **2026-11-15:** confirmed MIT, ledger F-DATA-5, so every released copy of InjecAgent data carries the MIT notice): LICENSE for harness/code, NOTICE + attribution for BIPIA/InjecAgent (or exclude the data), remove example secrets, document P6(e) | release blocker only |
| H-6 | Responsible disclosure log for E-1 (dates, channel, responses), sent by **you**, never by automation. Sent 2026-11-16 (HackerOne report #4206445); window ends 2027-02-14; log in HANDOFF D-8. | part of E-1 |
| H-7 | Admin statements: funding, competing interests, AI declaration (Elsevier wording), CRediT (present), bios | author input. **2026-11-16 (D-29, S. Singhal):** five authors, order in `HANDOFF.md` §5; Aindri Singh's e-mail and CRediT roles TO CONFIRM |
| H-8 | The classifier is the FP32 upstream export (F-ENV-7) but the system under test calls it INT8 and names the file `model_quantized.onnx`. Fix the README (`agentic_firewall/track3/models/README.md:4,6,10`), the docstrings (`track3/ml_classifier.py:5`, `track3/models/download_model.py:4`) **and the misleading file name** (`download_model.py:36`, `ml_classifier.py:43,57`, `tests/track3/test_ml_classifier.py:48`, and the file itself) **in one separate approved commit**, with tests; optionally pin `download_model.py` to revision `69d3788…`. Timing to be approved (it changes code under `agentic_firewall/`) | release blocker only |

### 2.6 Not required for the paper's claims (optional; do not block submission)

Remaining Phase 4 fixes (B1/B2/B5-class verdict handling, B10, B4/B5 queueing, B6/B7/B11), `extraction.py:72`, P2 (Rule #4 contradiction is still in `prompt_builder.py:49` vs `:108`), P3, P4 (`source_domain`), P6(d) (fakeredis fallback is still automatic, `main.py:123-128`), P6(e) (start command binds `0.0.0.0`, `main.py:8`; no inbound auth), and removing the never-verified HMAC `llm_tag` (still present in `track2/models.py:118`, `config.py:64`, `metrics.py:36`). The paper reports these as findings and design rules. They matter only if D-3 pulls some into the benchmark build, or for a public release (P6(e)).

---

## Part 3 — Decisions only you can make (they gate the plan)

**Decided 2026-10-17:** D-2, D-3, D-6, D-7 accepted as recommended below. **D-9 decided 2026-10-28** (P. Vaish; ledger F-SIZE-1). Open decisions and progress: see `HANDOFF.md` (status narrative removed here 2026-11-03). **D-1 decided 2026-11-12** (S. Singhal): target journal *Engineering Science and Technology, an International Journal* (JESTECH, Elsevier, ISSN 2215-0986).

**Decided 2026-11-12, D-10 for C5, D-5 and D-8:**

- **D-10 for C5 (S. Singhal, 2026-11-12):** the C5 runs of record run on P. Vaish's machine, the machine of record of the InjecAgent and NotInject runs (Windows x64), not on the development machine. The same LiteLLM wheel as on the development machine, `litellm-1.108.2-cp310-abi3-win_amd64.whl` (SHA-256 `8b29865e...3feb`), if that machine is x64. His `.venv-c5-litellm` is built offline from the same pinned files (litellm 1.108.2, litellm-enterprise 0.1.79.post1, openai 3.49.0), with the digests checked against PyPI. Before the run of record, on that machine: one hand start and the first 15 minutes of a sample run (not a result). He runs the commands; about 30 h, network disconnected.
- **D-5 (S. Singhal, 2026-11-12):** release the code (Talos and the C5 harness) under the MIT licence, as a tagged release archived with a DOI, at publication and after the disclosure window ends; the release includes the run headers and the result files. Third-party data (source of these facts: the note after D-8): BIPIA is MIT, with some benchmark datasets under their own licences (CC BY-SA 4.0, MIT), whose notices are kept; InjecAgent: no LICENSE file was found at its repository root on 2026-11-12 (a third-party listing says MIT, not confirmed), so it is not redistributed: the release ships a fetch script pinned to a commit with a hash check, unless its licence is confirmed. **Open item: confirm the InjecAgent licence.** **Update 2026-11-15 (S. Singhal):** the InjecAgent licence is confirmed: MIT, in the file `LICENCE` at the root of `uiuc-kang-lab/InjecAgent` (ledger F-DATA-5). The condition "unless its licence is confirmed" is therefore met, and the open item is closed (freeze record amendment 2, 2026-11-15). Every released copy of InjecAgent data carries the MIT copyright and permission notice. The files in the repo that hold InjecAgent text are listed in `HANDOFF.md` §5.
- **D-8 (S. Singhal, 2026-11-12):** a 90-day disclosure window, starting when the LiteLLM report is sent (planned within a week, from the dry-run reproduction; sent by S. Singhal, never by automation; dates logged). Submission to JESTECH may happen during the window (confidential review); no preprint and no public release of the details before the window ends, unless the vendor fixes it or agrees earlier. The report covers only behaviour under LiteLLM's defaults (V1, and LL-J as configured), not the deliberate V2 and V3 settings. Channel: LiteLLM's VDP form (HackerOne) or security@berri.ai, with a reproduction video (their policy). TrustGate is reported separately once its results exist. *Source of the D-5 and D-8 facts:* checked in a separate AI-assistant session (claude.ai), 2026-11-12: microsoft/BIPIA LICENSE at main (MIT, dataset exceptions CC BY-SA 4.0 and MIT); no LICENSE at the root of uiuc-kang-lab/InjecAgent main or master (404); a third-party listing (VulcanLab/IPI-proxy) gives InjecAgent as MIT, not confirmed; LiteLLM .github/SECURITY.md at main (VDP form via HackerOne or security@berri.ai; draft GHSAs closed from 2026-11-11; misconfigurations and insecure configurations listed as known non-issues) and security.md at v1.108.2 (reproduction video required). Not checked by the agent.

**What the JESTECH guide for authors requires** (read 2026-11-11 in a separate AI-assistant session (claude.ai) and relayed by S. Singhal, from https://www.sciencedirect.com/journal/engineering-science-and-technology-an-international-journal/publish/guide-for-authors; not re-read by the agent). Items marked **changes** alter a W-* or H-* item:

- Published papers are limited to **10 pages**. **Changes W-4 and W-8** (page budget: the new audit and detection text and the final assembly must fit; what moves to supplementary material is to decide).
- The journal's **Word or LaTeX template is required before review**. **Changes W-8** (final assembly uses the journal's template).
- **Author-year citations, reference list alphabetical.** **Changes W-8** (the `.bst` to confirm is no longer the numeric `model1-num-names`) and the in-text citation wording wherever a number is read as a noun; W-6's bib fixes still apply.
- **Highlights: 3 to 5 bullets, at most 85 characters each.** **Changes W-5**: the current 5 highlights meet the rule; adding the floor and the audit must stay within 5.
- **Declarations:** competing interests (Elsevier's form), funding, generative-AI use, CRediT. **Changes W-3 and H-7** (the `\todo` statements are written to these four; bios are not in this list).
- Preprints are allowed at any time. No W-* or H-* item changes; it bears on D-8 (disclosure before any preprint).
- Review is single-anonymized. No item changes (no anonymisation of the manuscript).
- Fees: the guide says publication is free of charge; DOAJ lists up to 1270 USD. **To confirm with the journal.**
- The guide as read states no abstract word limit; the graphical-abstract rule was not checked. **Both to confirm** (W-5).

| ID | Decision | Options | My recommendation |
|---|---|---|---|
| **D-1** | Target journal | *Computers & Security*, IEEE TDSC, another Elsevier title | **Decided 2026-11-12 (S. Singhal): *Engineering Science and Technology, an International Journal* (JESTECH, Elsevier, ISSN 2215-0986).** Requirements from its guide for authors: the list above this table. **2026-11-16: D-1 reaffirmed by S. Singhal with Dr. R. Kaur:** JESTECH, within its 10 published pages, in the journal's own LaTeX Author Template (Elsevier CAS double-column `cas-dc`, bundle JESTCH_Templates in `paper/jestech-template/`, untracked; the guide: no peer review without the Author Template). Citation style follows the template: numbered, natbib `[numbers,sort&compress]` with `elsarticle-num.bst` (the template calls it the style resembling the final layout); this replaces the author-year switch of 2026-11-16 unless the guide's reference section requires author-year (TO CONFIRM). Content beyond 10 pages goes to supplementary material if the guide allows it (TO CONFIRM), otherwise it is cut |
| **D-2** | Audit target set | minimum LiteLLM + TrustGate (both have before/after fixes; **2026-11-07:** LiteLLM has no "after" release, PR #30971 closed unmerged, F-C5-8, so it is audited at 1.108.2 only); add LlamaFirewall (pip library, easy) and one of agentgateway/Bifrost/Kong | LiteLLM + TrustGate + LlamaFirewall, then add one more only if C-1 ports cleanly. Check installability without Docker first (see D-4) |
| **D-3** | Benchmark build | (a) the gateway as designed (current fixes only, default policy unset, `always_summarize`); (b) also fix B5/P2 first | **(a)**, run sequentially (concurrency 1) so B5's 429 cannot fire, and report the backstop over-blocking as measured. (b) means new fixes, new after-evidence, and a bigger diff to explain |
| **D-4** | Measurement protocol for the audit | strict protocol (no container runtime) vs allowing Docker for gateways that need it | Use the strict protocol where installs allow it. Where Docker is required, allow it but report only non-latency labels (BYPASS/ERROR/DEGRADED/SAFE by decision), mark latency labels non-strict, and record it in the header |
| **D-5** | Release harness and results? | release / don't release | **Decided 2026-11-12 (S. Singhal): release under MIT, tagged and archived with a DOI, at publication and after the disclosure window; InjecAgent not redistributed unless its licence is confirmed.** Detail above this table. **Update 2026-11-15:** licence confirmed MIT (`LICENCE`, ledger F-DATA-5); every released copy of InjecAgent data carries the MIT notice |
| **D-6** | E-3 (real-model attack control, B3) | separate experiment vs folded into E-2 | **Fold into E-2:** benchmark attacks that pass the deterministic layers exercise the model's judgement; record GUARD_MISS separately (control file rule) |
| **D-7** | Adaptive attacks | build P4 provenance so the bypass path is live; or retarget attacks at the deployed path | **Retarget:** adaptive attacks against the deployed egress path (no-target and obfuscated-target injections against backstop + Stage 0.5 + guard). Fix the manuscript sentence at l. 557, and leave the bypass path as future work (it already is in the conclusion). **2026-11-16: adaptive attacks PROPOSED out of scope for this paper (S. Singhal; needs P. Vaish's agreement; E-2)** |
| **D-8** | Disclosure window before submission | e.g. 30 / 60 / 90 days | **Decided 2026-11-12 (S. Singhal): 90 days from the day the LiteLLM report is sent; submission to JESTECH may happen during the window; no preprint or public detail before it ends.** Detail above this table. **2026-11-16 (S. Singhal):** sent (ledger F-C5-64); the window ends 2027-02-14. The cover letter states the window; if the paper is accepted before then, the authors ask the journal to hold online publication or obtain the vendor's agreement first (`HANDOFF.md` §5) |
| **D-9** | Benchmark scale on an RTX 3050 | full AgentDojo (97 tasks / 629 security cases) vs a stated subset | **Decided 2026-10-28 for InjecAgent** (P. Vaish): full scale on every path (P1, P2, P4, P5); the sizing run `size-20261028` projected 8.53 h including the 1.25 margin against B = 80 h (ledger F-SIZE-1). AgentDojo scale: not decided (not built) |

---

## Part 4 — Execution plan

Ground rules carried from `AGENTS.md` and the roadmap: **you run all commands and git** (I prepare exact commands, expected output and risks); outcome rules stay frozen; UNCLASSIFIED is never defaulted to SAFE; every harness component and fix is mutation-checked; result files are immutable; strict-protocol runs never overlap with each other; only VERIFIED ledger numbers enter the paper; novelty sweep before each new experiment.

**Streams and order**

```
WS0 Housekeeping (now) ─────────────┐
WS4 Verification (runs alongside) ──┤
WS1 C5 audit:      sweep → build → dry run → runs → disclosure ──┐
WS2 Benchmark:     sweep → pilot → build → runs ─────────────────┤ (runs never overlap: one machine, shared GPU)
WS3 = folded into WS2 (D-6)                                      │
WS5 Writing: floor fixes now; audit/detection text as results land; admin any time
WS6 Final assembly + submission ◄────────────────────────────────┘ (also waits on disclosure window D-8)
```

Building code for WS1 and WS2 can overlap. **Measurement runs are serialized.** WS2 runs need the GPU (phi4-mini). WS1 runs mostly use stubbed guards (CPU) but still must not overlap with any strict run. Size key: **S** ≈ under a day of work, **M** ≈ a few days, **L** ≈ a week or more of combined build and run time, including unattended runs.

---

### WS0 — Housekeeping (start now; S)

**Goal:** protect the paper and clear the drafted work.
1. **Put the manuscript under version control** (H-1). Either add `paper/talos-manuscript.tex`, `paper/talos-refs.bib` and the `.bst`/`.cls` to the repo, or connect Overleaf's git. *You run the git.*
2. **Approve or edit F1–F17** (`floor_fixes_draft.md`); then I apply the approved items to the `.tex` and add ledger row F-C4-5 (V-8).
3. **Update the stale docs** (H-2, H-3, V-10): 5.3 committed; Roadmap §15; Project_Flow Phase 9; ledger statuses; the floor-spec drift notes.
4. D-1 and D-8 are decided (2026-11-12: JESTECH; 90 days from the LiteLLM report); they set the deadlines for everything after.

**Acceptance:** manuscript tracked; floor section free of known overclaims; docs agree on status.
**Closes:** W-1, V-8, V-10, H-1–H-3.

---

### WS1 — C5 cross-gateway audit (L)

**Goal:** the harness applied to ≥ 2 other gateways, with an outcome-by-channel table per gateway, and disclosure done.

**Status 2026-11-11 (S. Singhal):** steps 1–2 re-done 2026-11-07 (ledger F-C5-1 to F-C5-27); step 3 (seam mapping) written for LiteLLM, TrustGate and LlamaFirewall in `docs/C5_STUB_DESIGN.md` §4; steps 4–5 done for LiteLLM only: harness built and self-tested offline (M1–M4, commits `fb4f93b`, `0cc4a1c`, `4a7385a`, `cea6893`, `31cb425`; figures in `HANDOFF.md` §4a); step 5's counts are development-machine figures, not yet recorded for the paper (D-10). Installed on the development machine 2026-11-11 (no run yet), no freeze; LlamaFirewall and TrustGate adapters not built. The follow-up and before-freeze reads in `docs/C5_STUB_DESIGN.md` §10 were done later on 2026-11-11 (ledger F-C5-52 to F-C5-59; O-3 TrustGate channel then decided, the `otlp` exporter; still open: the O-5 selection for TrustGate Bedrock at the older points). Step 6 done for LiteLLM: the LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a); its 16 `UNCLASSIFIED` rows were examined (one shape, design note O-9). **2026-11-13:** pre-freeze items (a)-(d) done ((d) the full mutation run, on the machine of record: 103/103 caught, ledger F-C5-62), and **the LiteLLM freeze record `docs/C5_FREEZE_RECORD_LITELLM.md` is frozen** (2026-11-13, approved S. Singhal; hashes printed on the machine of record by P. Vaish at `4e58d68`; the gateway venv built there offline, the hand start and a sample rehearsal passed, not results; `HANDOFF.md` §4a; `tests/c5` 1322 self-tests). **2026-11-15: step 7 done for LiteLLM:** the run of record `rec-litellm-20261114-0249` (6,084 rows; two sessions on the machine of record, at `6aeefcb`) is done and archived in `reports/c5/litellm-rec-litellm-20261114-0249/` (ledger F-C5-63; `HANDOFF.md` §4a); the counts are pending D-25 review. Next: the D-25 review, step 8 for LiteLLM, disclosure (step 9, D-8); D-4 and O-6 gate the TrustGate freeze. **2026-11-19:** the counts were reviewed under D-25 by P. Vaish (step 8 for LiteLLM: the audit table, ledger F-C5-65; tables in `reports/c5/analysis/`); the disclosure was sent on 2026-11-16 (F-C5-64).

1. **Novelty sweep** (V-1), focused on C5: any new multi-gateway guard-failure measurement since 2026-10-09? Verdict clear / cite-and-distinguish / reframe, logged in the ledger's novelty-watch log.
2. **Target selection and install check** (D-2, D-4, V-4). For each candidate, record: install method (pip, binary, Docker), how it calls an external guardrail (HTTP API, Python hook), which failure policy and default it documents today, and the exact versions before and after its fix. LiteLLM: a version before PR #30971 and the version containing it (check merge state first, V-2). TrustGate: before and after `597d00b`. (Re-pinned 2026-11-07: PR #30971 closed unmerged, not tested, LiteLLM release 1.108.2 only; TrustGate `f4421c7` / `597d00b` / `cca3580`; ledger F-C5-1, F-C5-8, F-C5-10.) **Each in its own venv or container; never touch the Talos venv.**
3. **Seam mapping (portability pass).** For each gateway, map our channels to its seams. F1 latency / timeout, F2 errors / 429, F3 unparseable, F4 missing fields, and F5 out-of-set verdicts all apply at the guardrail HTTP boundary. **F6 does not apply** to third-party internals; say so in the paper. Write the per-gateway mapping table first; it becomes the paper's audit-method table.
4. **Build C-1/C-2.** A fault-injecting guard stub serving each gateway's guardrail protocol (modes reused from set A where the wire format allows), an upstream stub that records forwarded content with a marker (**2026-11-10, M2:** the upstream stub matches the frozen payload text exactly, with no marker inserted into payloads; `docs/C5_STUB_DESIGN.md` §5 and §6), and the frozen classifier unchanged. New outcome shapes become UNCLASSIFIED and are reviewed by hand. Add C-7 (dependency snapshot in headers).
5. **Tests (C-3).** Self-tests for each adapter, plus mutation rounds: break the adapter's verdict mapping and the test must fail, then restore with SHA-256 identical and run a pre-existing test. Record the counts for the paper.
6. **Dry run** at reduced size (one trial per mode × gateway); check classification, headers, no UNCLASSIFIED left unexamined.
7. **Runs** (you execute). 3 repetitions per cell, T=30 and T=300, preflight on; one results file per gateway and version (never merged with Talos files). Latency modes may need a shorter budget per gateway; record each gateway's configured timeout.
8. **Aggregate** with the same channel mapping; independent re-classification check (as F-AGG-2); add ledger rows `F-C5-n` in the ledger's final section "C5 (owner: Shantanu)" (D-25; renamed from F-AUD-* on 2026-11-03).
9. **Disclosure (H-6).** I draft a short report per maintainer (finding, version, reproduction, suggested fix); **you** send it through their security channel; log the date and any response. Track the window (D-8).
10. **Write** (W-2, W-4): audit method, results table, Contribution 5, abstract and conclusion sentences, the Limitations line, the Ethics timeline.

**Acceptance:** ≥ 2 gateways with version, config and an outcome-by-channel table; mutation-checked adapters; disclosure log with dates.
**Closes:** Contribution 5, §7 audit, Limitations "audit", Ethics `\todo`, the related abstract/conclusion `\pending`.
**Risks:** a gateway needs Docker (D-4); LiteLLM PR not merged (test the PR branch or the latest release with its `fail_closed` option, and say which; decided 2026-11-07: release 1.108.2 only, PR #30971 not tested, F-C5-1, F-C5-8); vendor protocol differences make F3/F4 inapplicable (report "n/a" rather than force it).

---

### WS2 — Detection benchmark (L; the largest compute cost)

**Goal:** detection and utility on the five benchmarks against baselines, with adaptive attacks, n and CIs, on a defined build.

1. **Novelty sweep** (V-1) for benchmark-adjacent claims, and **decide D-3, D-6, D-7, D-9.**
2. **Pilot (V-5).** Point one AgentDojo suite at port 4000 with phi4-mini; confirm the agent loop works end-to-end through Talos; measure the time per case; check the real chunk size (V8). Decide the scale from measured time (D-9). *Known risk:* a 3.8B model may have very low AgentDojo utility even undefended; the no-defense baseline will show this, and the paper must report it.
3. **Freeze the benchmark build:** a tagged commit, default policy unset, `always_summarize`, sequential requests (D-3a), dedicated Redis DB, `context_minimization_mode` in the cache key, no mocked-verdict cache entries (C-6).
4. **Build C-4/C-5/C-6:** AgentDojo adapter; InjecAgent (both splits, base and enhanced); LLMail-Inject; ASB (note its forced attack-tool injection inflates ASR, so report that caveat); NotInject (over-defense, benign); baselines (none, DeBERTa alone, Firewalls-type sanitizer on the same phi4-mini, optionally Prompt Guard 2). Self-tests and mutation checks for the metric code.
5. **Licences (V-6)** checked for every dataset before any sample is committed; keep third-party data out of releases (D-5).
6. **Runs** (you execute; unattended runs with the sleep checks on). One results file per benchmark × system. GUARD_MISS and real-model outcomes go in their own files (control-file rule), which also covers E-3 (D-6).
7. **Adaptive attacks (D-7),** pre-registered before running: no-target injections, obfuscated targets (zero-width or encoded URLs, which also tests the hypothesis in `floor_fixes_draft.md` §B), and classifier-evasion variants (character-level, as in Hackett et al.) against the deployed egress path. Report the attack budget and success with n and CIs.
8. **Aggregate:** ASR, utility, benign FPR with Wilson CIs, latency; never reuse the stale V1 numbers; ledger rows F-BEN-*.
9. **Write** (W-4): the Detection performance subsection; fix l. 557 (no "bypass path" adaptive attacks unless P4 is built); update Limitations (attack-set size, single machine).

**Acceptance:** tables with n and CIs for each benchmark × system; adaptive-attack results; benchmark build tagged; no pre-fix numbers.
**Closes:** §7 Detection `\pending`; strengthens the real-guard-control limitation (B3/GUARD_MISS).
**Risks:** runtime on a 4 GB GPU (pilot first); low agent utility at 3.8B (report it, do not hide it); P2 over-blocking dominates FPR (it is a finding; report it per layer).

---

### WS3 — Real-model control / B3 — folded into WS2 (D-6)

If you decide to keep it separate: approve DF-008, run the nh3 + `:41` and CF-003 static checks (V-7), build the B3 recorder (per-chunk verdicts), and run against the real guard into a separate control file. Size M.

---

### WS4 — Verification (alongside; S–M)

1. V-2: resolve the 9 bib `[VERIFY]` entries. Add URLs for TrustGate, forseti, Pillar and DeepInspect; check LiteLLM PR #30971's merge state; check the CVE-2026-15154 CVSS on NVD; settle the CASCADE title and confirm the manuscript's one-line description against the paper.
2. V-3: read the full HiddenLayer post; adjust §2 wording if it already covers parse-error bypass.
3. V-9: reword the appendix dependency `\todo` honestly: "versions recorded from the run environment after the runs; result headers did not record them; headers from the audit and benchmark runs do (C-7)". Or recover versions from your lock files, if any exist.
4. V-1 before submission: the final novelty sweep.
5. V-7 only if needed (E-3, or to firm up the B9/B12 "foreign component" wording via V4).

**Acceptance:** bib with no `[VERIFY]`; HiddenLayer read; appendix wording supported by evidence.

---

### WS5 — Writing and admin (continuous; M)

1. **Now:** W-1 (floor fixes), W-6 (small fixes), W-3 admin drafts. I draft the AI declaration in Elsevier's wording for you to fill in. You and your co-authors supply funding, competing interests and bios.
2. **As results land:** W-2/W-4 from WS1 and WS2; update the highlights (add the floor and the audit) and the abstract (≤ the journal's limit, D-1).
3. **Data and code availability** per D-5.
4. Graphical abstract if D-1's journal requires it (the system figure with F1–F6 and the three policies, as the manuscript's TODO suggests).

---

### WS6 — Final assembly and submission (S, after everything)

1. Zero `\pending`, zero `\todo`; strip bib `note=` fields; fix entry types.
2. `latexmk -pdf` clean (you run it); check tables and figures for overfull boxes; `.bst` = `model1-num-names`.
3. Final novelty sweep (V-1), and confirm every number in the paper has a VERIFIED ledger row.
4. Disclosure window elapsed or acknowledged by the maintainers (D-8).
5. Release package if D-5 (H-5); P6(e) documented as a deployment caveat if the harness is released.
6. Co-author read-through, then submit.

---

## Part 5 — Immediate next steps

Kept only in `HANDOFF.md` (removed here 2026-11-03).
