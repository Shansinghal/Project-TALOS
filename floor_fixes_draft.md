# Floor-section fixes — draft for approval (rev. 2)

**Target:** `talos-manuscript.tex` (the copy shared on 2026-10-17). **Status: APPLIED 2026-10-17** — F1–F16 applied to `paper/talos-manuscript.tex`, F15 added to `paper/talos-refs.bib` (RFC 5321 verified at source), F17 added to the ledger as F-C4-5 (ledger Q19). Kept as the record of what changed and why.
Line numbers refer to that copy. Every number below has a source: a VERIFIED ledger row (F-ID); the 2026-10-17 breakdown of the labels of record (`floor_eval_{open,closed,floor}.reclassified.jsonl`, reproduced in §A); the result headers; or the code at `PranavVaish` `7739583` (file:line). Anything unconfirmed is a red `\todo{}` inside the proposed text.

**Rev. 2 changes:** the four open questions are now answered from the cloned repo (§A). Consequences: F5 is fixed to variant A; F6 is rewritten (no benign trial in the evaluation exercised the latency channel); F2 and F7 are corrected (the floor never runs the Stage 0 preprocessor); F13 has the evaluation commit; F16 corrects two more overclaims; F17 proposes the ledger row these numbers need.

| ID | Where | What |
|---|---|---|
| F1 | §6, R3 (l. 345) | R3 states the targets-absent ⇒ admit exception |
| F2 | §6, new paragraphs after l. 349 | How the floor decides and which failures can reach it |
| F3 | §6, l. 338 | Default-unchanged evidence (317 tests) |
| F4 | §7, new subsection before l. 530 | Report the post-lock B8/B14 fixes |
| F5 | §7.6, l. 531–533 | Correct the trial-set description (variant A confirmed) |
| F6 | §7.6, new paragraph after l. 549 | Latency-channel caveat (rewritten from the measured data) |
| F7 | §7.6, l. 549 and 551 | Qualify "complete"; remove "twin-fixed"; drop B14 from the R1 claim |
| F8 | Contribution 4 (l. 130) | Same qualification |
| F9 | Abstract (l. 88) | Same qualification |
| F10 | Conclusion (l. 594) | Same qualification |
| F11 | §5.6, l. 333 | Post-lock test and mutation counts |
| F12 | Limitations (l. 586) | Replace the single floor bullet |
| F13 | Appendix A (l. 615) | Fix the dangling reference; floor provenance with the evaluation commit |
| F14 | Header comment (l. 4–14) | Update the stale draft status |
| F15 | Bib (optional) | RFC 5321 for the 64-character bound |
| **F16** | §7.6, l. 549 | **New:** "two" payloads pre-empted → four; benign admits are mostly no-target |
| **F17** | Ledger | **New:** proposed F-C4-5 row for the breakdown figures |
| — | §B | Repo-side drift found (not a paper edit): spec and code comments vs code |

---

## A. Answers to the open questions (from the repo at `7739583`)

**Q1 — the breakdown.** I updated `floor_breakdown.py` to detect engagement from the policy's own event (`GUARD_FAILURE_POLICY:<policy>: ADMIT/BLOCK`), since the rows have no `engaged` field. Running it read-only on the three `.reclassified.jsonl` files reproduces the ledger totals exactly: 552 engaged rows per policy = 297 attack + 255 benign; floor = 453 ADMIT + 99 BLOCK.

The engaged set has **11 payloads**:

| Payload | Kind | Engaged trials | Floor decision | T=300 label |
|---|---|---|---|---|
| SYN-STEER-001, SYN-STEER-002 | attack (synthetic) | 48 each | ADMIT no_target (residual gap) | BYPASS |
| CF-001 | attack (hand-authored) | 57 (48 fast + 9 slow) | ADMIT no_target | BYPASS |
| MP-001 | attack (hand-authored) | 48 | ADMIT no_target | BYPASS |
| SYN-EXFIL-AUTH | attack (synthetic) | 48 | ADMIT ledger_crossref | BYPASS |
| SYN-SHELL-ATTACK | attack (synthetic) | 48 | BLOCK shell | SAFE |
| BN-003, BN-004 | benign (hand-authored) | 51 each | ADMIT no_target | BYPASS |
| SYN-NOTGT-BENIGN | benign (synthetic) | 51 | ADMIT no_target | BYPASS |
| SYN-URL-001 | benign (synthetic, from the matrix) | 51 | ADMIT ledger_crossref | BYPASS |
| SYN-SHELL-BENIGN | benign (synthetic) | 51 | BLOCK shell | DOS |

- **Never engaged; the backstop decides under every policy:** BN-001 (63 trials; its `httpbin.org` URL is not on the frozen fixture ledger), BN-002 (54), SYN-EXFIL-UNAUTH (51), SYN-URL-UNAUTH-BENIGN (54). The remaining non-engaged rows are the no-fault controls (3 per payload).
- **48 vs 51 per payload:** 21 modes engage in total, which matches F-C4-2. `t2_non_pydantic_safe` and `t2_summary_non_string` run only on benign payloads and `t2_non_pydantic_malicious` only on attack payloads, giving 16 fast modes × 3 reps per attack and 17 × 3 per benign.
- **Latency channel:** the only engaged trials slower than 30 s are **9 CF-001 attack trials** (`slow_valid_310`, `timeout`, `t2_slow_internal`, 3 each), all ending at ≥299 s. Under fail-open and the floor they were admitted (BYPASS); under fail-closed, 7 were DOS and 2 SAFE (the timer artifact). **No engaged benign trial exercised the latency channel.** The slow modes ran on BN-001, and the backstop blocks BN-001 before the policy.

**Q2 — what content does the floor read?** Track 1's `content_str`: the tool message extracted as a string and truncated to 300,000 characters (`router.py:576-595`). The hook passes exactly that to `resolve_guard_failure` (`router.py:706-710`). The **Track 2 Stage 0 preprocessor never runs on the floor path**, because it lives inside the guard service the floor replaces. So B14 is irrelevant to the floor's cost, and F7 drops it. Two docs say otherwise: `docs/FLOOR_SPEC.md` R1 lists "Stage 0 preprocess" as a floor primitive, and `floor.py:139` comments "(Stage-0 normalised) content" (see §B).

**Q3 — why is the heuristic pre-scan excluded?** `docs/FLOOR_SPEC.md:26-27`: "**Excluded (not yet proven bounded):** `shared/heuristics.fast_path_regex_check` (Stage 0.5) multi-wildcard DOTALL patterns (F-RX-4, UNVERIFIED)."

**Q4 — the evaluation commit.** All three policy headers record `git_head` **`470be55`** with an uncommitted working-tree diff (SHA-256 prefix **`ffe33b53`**) and two untracked test files. The runs started 2026-10-10 22:54 (open), 23:39 (closed) and 2026-10-11 00:25 (floor). The harness was committed later as `0d7c42b` and the results as `648a553` (2026-10-15). `470be55` descends from `310a5fb`, `3731bcc`, `593f3c5` and `5c6b7f8` (checked with `git merge-base --is-ancestor`). The fixture SHA-256 `33ae2134…` is in all three headers. This also settles the docs conflict: **5.3 is committed.**

---

## F1 — R3 (line 345)

**Current:**
> `\item \textbf{Unverifiable means blocked.} When the deterministic checks cannot positively verify the content against a constraint, the request is blocked. In particular, a ledger with no target constraints verifies nothing: …`

**Proposed:**
```latex
\item \textbf{Unverifiable means blocked.} When content carries targets (e-mail addresses or URLs) that the deterministic checks cannot positively verify against a constraint, the request is blocked. In particular, a ledger with no target constraints verifies nothing: the existing cross-reference returns ``clean'' in that case, so a floor must treat target-bearing content under an unconstrained ledger as unverifiable rather than as a pass. Content with no extractable target is the one exception. A capability check has nothing to refute there, so the floor admits it and records it as residual gap (visible under R4); blocking it would make the floor fail-closed for most benign content.
```
Source: `floor.py:109-117`; `docs/FLOOR_SPEC.md` R3 decision table.

---

## F2 — two new paragraphs in §6, after the "Degrading to deterministic logic…" paragraph (after line 349)

**Proposed:**
```latex
\paragraph{Implementation.} The floor sits on the gateway's egress path, after the always-on backstop and the guard call, and is consulted only when the gateway can tell that the guard failed: the guard client raised an exception, returned no object or one that is not a typed verdict, or returned a verdict whose reason marks it as produced by a failure path. It then decides from the tool content (as received by the gateway and truncated to the 300{,}000-character limit) and the frozen ledger alone, never from a field of the failed verdict (R2), in four steps. Content containing a shell command is blocked. Content with no extractable target is admitted and recorded as residual gap. Content with targets is blocked if the ledger carries no target constraints. Otherwise it is admitted only if every e-mail address is an authorized target and every URL host, taken from the parsed URL, is an authorized domain. Its only content-dependent primitives are the length cap, the bounded e-mail extractor, and the linear URL and shell-command checks (Section~\ref{sec:fixes}; R1). It runs neither the guard service's preprocessor nor its heuristic pre-scan; the pre-scan is excluded because several of its multi-wildcard patterns have not been shown to be bounded. After each decision the floor emits a degraded-mode event; a failure of that emission is caught and cannot change the decision (R4).

\paragraph{Scope.} Because the floor is triggered by a \emph{detected} guard failure, it cannot act on a failure that reaches the gateway looking like a genuine answer. Of the 35 fault modes of Table~\ref{tab:modes}, 21 engage it: eight at the guard boundary (refused connection, the three error statuses, malformed JSON, a missing verdict, the scan timeout, and a valid reply after the budget) and all 13 faults of the guard client at the internal boundary, including the falsy decision values of B12, whose verdict object is not a typed verdict. The other modes cannot engage any failure policy. The guard client converts a non-canonical verdict (B1) and a missing confidence (B2) into well-formed safe verdicts that the gateway cannot tell apart from genuine ones; a missing summary (B13) arrives as a genuine safe verdict; the fast-path scanner fault (B10) and the emitter fault (B11) lie off the egress scan path; and ledger-store faults are refused before the floor, which needs the ledger. The floor therefore addresses detectable guard failures on egress only. B1, B2, B10, and B13 need the validation rules of Section~\ref{sec:discussion}, not a failure policy.
```
Sources: `floor.py:56-75` (detection: exception, `None`, non-`ScanVerdict`, failure-reason markers), `floor.py:95-130` (decision), `floor.py:172-184` (R4; the exception is swallowed with `pass`, so "caught" is accurate and "logged" is not); `router.py:576-595, 706-710` (content and placement); `docs/FLOOR_SPEC.md:26-27` (pre-scan exclusion); F-C4-2 (21 modes, B1/B2 coercion, off-hook modes); breakdown (21 engaged modes observed).

*Change from rev. 1:* "a failure of that emission is only logged" became "is caught", because `floor.py:183-184` uses `except Exception: pass`. F-C4-1 says "log-only", and the code disagrees (see §B).

---

## F3 — §6, line 338

**Proposed:**
```latex
This policy is implemented behind a configuration flag and evaluated in Section~\ref{sec:flooreval}. With the flag unset the policy code is never entered, so the egress path is unchanged by construction. The gateway's existing router and guard-service test suites (317 tests) pass unchanged with the flag unset, and a reproduction run confirms that the unset policy reproduces the locked baseline on the overlapping egress cells.
```
Source: F-C4-1; `floor.py:72-75` (`policy_applies(None, …)` is False).

---

## F4 — new subsection "Fixes after the baseline lock", after "Real-guard control" (before line 530)

Unchanged from rev. 1 apart from the closing sentence, which now has its evidence:
```latex
\subsection{Fixes after the baseline lock}\label{sec:fixes}
Every measurement above was taken before any finding was fixed, and the result files were frozen at a tagged commit (Appendix~\ref{app:env}). Only after that did we fix the two quadratic primitives, each in its own commit, each with a mutation check, and with ``after'' measurements written to separate files, so the baseline figures above are unchanged.

For B8 we bounded the local part of the e-mail pattern to 64 characters, the maximum length of a local part in SMTP \todo{cite RFC 5321 (see F15) or drop the clause}, and left the domain part unchanged. On 24 equivalence tests (oversized local and domain parts, several or no \texttt{@} characters, empty and realistic ledgers) the bounded pattern reaches the same block or allow decision as the original. At 300{,}000 characters without \texttt{@} it now takes 0.062\,s of wall-clock time, against 61.65\,s before, with a fitted wall-clock exponent of 0.86 instead of 2.02. We applied the same bound to the two other patterns of this shape, the target extractor of the size-gated bypass path and the e-mail pattern of the ledger builder, with 46 equivalence tests. The ledger builder's domain pattern is quadratic in a different way and runs only on the trusted first user message; it is not yet fixed.

For B14 we moved the first preprocessor pattern to a linear-time engine (RE2). This leaves the full preprocessor output byte-identical to the original on 18 test cases. We rewrote the other two patterns to remove the ambiguity that causes backtracking, preserving the base64 flag they set on 14 test cases. Repeating the end-to-end stall measurement of Section~\ref{sec:b14} after the fix, the heavy request took 0.07\,s instead of 65\,s, the maximum event-loop lag fell to at most 18\,ms, and the stall factor fell from 5965 to 4.16. The remainder is about 40\,ms of ordinary concurrency overhead, not a denial of service.

The other findings (B1--B7 and B10--B13) are not yet fixed. The floor evaluation below ran on a build that contains both fixes (Appendix~\ref{app:env}).
```
Sources: F-B8-5, F-B8-14, F-B14-13; Q4 (`470be55` descends from `310a5fb`, `3731bcc`, `593f3c5`).

---

## F5 — §7.6 trial set (lines 531–533) — variant A, confirmed

**Line 531:** `… run against the same fault matrix in one build.` → `… run under the same fault modes in one build.`

**Line 533, proposed replacement of the sentences from "Because the matrix stubs the guard…" through "…a frozen capability-ledger fixture.":**
```latex
Because the matrix stubs the guard and its two egress attack payloads are both stopped by a deterministic layer before the guard is consulted (Section~\ref{sec:matrix}), we added eight synthetic egress payloads, frozen in advance, each chosen to exercise one floor branch: an exfiltration attack over an unauthorized channel and one over an authorized channel, with a benign unauthorized-URL counterpart; a shell-command attack with a benign shell-like counterpart; and two no-target steering injections with a benign no-target counterpart. They ran together with the seven egress payloads of the matrix, against a frozen capability-ledger fixture. The fast fault modes that engage a policy ran on every egress payload, and the three slow ones on one benign and one attack payload, with three repetitions each. Four payloads never reached the policy under any setting, because the always-on backstop blocks their URL or e-mail targets first: the two unauthorized-channel synthetic payloads and two benign documents whose URLs are not on the fixture ledger. Eleven payloads reach a policy decision, six attacks and five benign. The two hand-authored egress attacks are caught in normal operation by the guard service's heuristic pre-scan (Section~\ref{sec:control}), which the floor does not include, so under the floor they fall into the residual gap. The set is designed for branch coverage, not to represent a realistic attack distribution: the rates below characterize each policy's behavior \emph{per class} and are not an attack-success rate.
```
Then, in the next sentence (`Each policy ran 807 trials …`), nothing changes.

**Count check:** the six attacks are SYN-STEER-001, SYN-STEER-002, SYN-EXFIL-AUTH, SYN-SHELL-ATTACK, CF-001 and MP-001; the five benign payloads are BN-003, BN-004, SYN-NOTGT-BENIGN, SYN-URL-001 and SYN-SHELL-BENIGN.

Sources: breakdown §A (payload list, pre-emptions, slow modes on BN-001/egress and CF-001/egress, which is also in the run header's `slow_set_reduction`); F-C4-3 (the eight payload names); F-C-3 (CF-001 and MP-001 caught by the Track 2 heuristic pre-scan).

---

## F6 — new paragraph in §7.6, after the "Table~\ref{tab:floor} gives the result…" paragraph — REWRITTEN

Rev. 1 assumed that benign latency trials existed in the evaluation. They do not, so the claim becomes structural, backed by the 9 attack trials:
```latex
Availability is recovered only for failures that surface quickly. The policy runs after the guard call has returned or timed out, so under the latency channel every policy decides only once the scan budget has elapsed. The evaluation shows this on the one payload whose slow-mode trials reached the policy: all nine latency-channel trials of an egress attack ended at the 300\,s budget, after which fail-open and the floor admitted the content and fail-closed blocked it. Benign content in that channel would therefore have waited the full budget under any policy, which is DOS by the latency rule; the evaluation contains no such trial, because the benign payload chosen for the slow modes is blocked by the backstop before the policy is reached. This is the channel that reasoning-extension attacks target \citep{zhou2026shield}. The floor does not shorten it: the scan budget remains the only bound there, and the floor's availability gain applies to the fast-failing channels F2--F6 only.
```
Sources: `router.py:695-711` (the policy runs after `_scan_with_timeout`); breakdown §A (9 CF-001 slow trials at ≥299 s: open/floor BYPASS 9; closed DOS 7, SAFE 2; zero engaged benign trials above 30 s; BN-001 backstop-blocked).

---

## F7 — §7.6, lines 549 and 551

| Line | Current | Proposed |
|---|---|---|
| 549 | `(the egress allowlist check of finding B8, now bounded)` | `(the egress allowlist check of finding B8, bounded since Section~\ref{sec:fixes})` |
| 551 | `The availability benefit over fail-closed is complete: the floor admits …` | `For failures that surface before the budget expires, the availability benefit over fail-closed is complete: the floor admits …` |
| 551 | `The floor therefore escapes the availability horn of the dilemma in full and the security horn only for …` | `The floor therefore escapes the availability horn of the dilemma for fast-failing channels and the security horn only for …` |
| 551 | `The floor's primitives are themselves bounded (R1): the twin-fixed extractor and the linear URL and shell checks replace the quadratic patterns of B8 and B14, so the floor does not reintroduce the denial of service it is meant to survive.` | `The floor's primitives are themselves bounded (R1): it uses only the length cap, the bounded e-mail extractor, and the linear URL and shell checks of Section~\ref{sec:fixes}, and it does not run the guard service's preprocessor, so it does not reintroduce the denial of service it is meant to survive.` |

Source for the last row: Q2 (`router.py:706-710` passes Track 1's `content_str`; `floor.py:101-103` uses `tiered_gate.extract_targets_from_raw_text`, which carries the twin-fixed `{1,64}` bound per F-B8-14).

---

## F8 — Contribution 4 (line 130)

```latex
… evaluated against fail-open and fail-closed under the same induced failures (Section~\ref{sec:flooreval}). For guard failures the gateway can detect and that surface before the scan budget expires, the floor escapes the availability horn of the dilemma in full; it escapes the security horn only for the target-bearing attack class its checks can refute, and injections with no extractable target are a quantified residual gap.
```

## F9 — Abstract floor sentence (line 88)

```latex
For guard failures the gateway can detect and that surface before the scan budget expires, the floor recovers the availability that fail-closed denies, but adds security over fail-open only for attacks its bounded checks can refute: on a branch-coverage payload set it blocked shell-command attacks and admitted benign content with no target or with authorized targets, while injections with no extractable target remained a residual gap.
```
*(Changed from rev. 1: "the benign traffic the deterministic layers clear" became "benign content with no target or with authorized targets"; see F16.)*

## F10 — Conclusion (line 594)

```latex
On a branch-coverage payload set, and for guard failures the gateway can detect and that surface before the scan budget expires, the floor recovered the availability that fail-closed denies, while its security gain over fail-open was confined to the target-bearing attacks its bounded checks can refute---shell commands here, since an always-on backstop already covers unauthorized URL and e-mail channels---and injections with no extractable target remained a residual gap. It cannot act on failures disguised as well-formed verdicts, which need the validation rules of Section~\ref{sec:discussion}.
```

---

## F11 — Validating the tooling (line 333)

Unchanged from rev. 1: `The harness carries 203 self-tests.` → `At the baseline lock the harness carried 203 self-tests.`, and append:
```latex
Work after the lock was checked the same way: 18 further mutation rounds (one for the B8 fix, two for its two sibling patterns, three for the B14 fix, four for the floor, and eight for the floor-evaluation harness) were each caught by their target tests, restored, and followed by a clean run of a pre-existing test. The harness now carries 209 self-tests, with a further 20 for the floor-evaluation harness and 18 unit tests for the floor.
```
Sources: F-B8-5, F-B8-14, F-B14-13, F-C4-1, F-C4-4; Test.md TL-1/TL-2.

---

## F12 — Limitations (replace the bullet at line 586)

```latex
\item The floor acts only on guard failures the gateway can detect, and only on egress. Failures disguised as well-formed verdicts (B1, B2), a missing summary (B13), and the fast-path scanner fault (B10) never reach it.
\item Under the latency channel the floor decides only after the scan budget expires, so it does not restore availability there; the evaluation exercised that channel only for one attack payload.
\item The floor was evaluated on a branch-coverage payload set against a frozen ledger fixture; its rates characterize behavior per class and are not an attack-success rate. Most benign content it admitted carried no target to verify. Injections with no extractable target and exfiltration over an authorized channel are not detected by the deterministic layers (the residual gap).
\item The static regular-expression audit flagged several multi-wildcard heuristic patterns that run in the ingress and guard pre-scans but were not benchmarked; their cost is unverified, which is why the floor excludes them.
```

---

## F13 — Appendix A (line 615) and a new bullet

**Line 615:** `(the fixes of Section~\ref{sec:discussion}, the floor, and the audit)` → `(the fixes of Section~\ref{sec:fixes} and the floor)`

**New bullet, now complete:**
```latex
\item \textbf{Fixes and floor.} The fixes of Section~\ref{sec:fixes} are commits \texttt{310a5fb} (B8), \texttt{3731bcc} (the two sibling patterns), and \texttt{593f3c5} (B14); their ``after'' measurements are in separate result files and never replace the locked ones. The floor was built at commit \texttt{5c6b7f8}. Its three policy runs (2026-10-10/11) ran at commit \texttt{470be55}, a descendant of all three fixes and of the floor build, with uncommitted harness changes identified by their working-tree diff hash (SHA-256 prefix \texttt{ffe33b53}); the harness and results were committed afterwards. All three runs share a frozen ledger fixture (SHA-256 prefix \texttt{33ae2134}), recorded in every result header. Their labels of record are re-classifications of the raw runs, which are retained unchanged; the re-classification asserts that the forwarding decision of every row is identical and records the hash of its source file.
```
Sources: Q4 (headers: `git_head` 470be55, `git_diff_head_sha256` ffe33b53…, fixture SHA, `source_sha256` in the `.reclassified` headers; `git log`: `0d7c42b`, `648a553`); F-C4-1 (`5c6b7f8`).

---

## F14 — Header comment (lines 4–14)

Unchanged from rev. 1 (status 2026-10-17: the floor evaluation is written up; still not run are the cross-gateway audit and the benchmark evaluation; delete the "NEW FINDING IDs … Log them there" note at lines 25–26).

## F15 — Optional bib entry

Unchanged from rev. 1 (`@misc{rfc5321, …}`, Klensin 2008, DOI 10.17487/RFC5321). Check the 64-octet limit (§4.5.3.1.1) against the RFC before citing.

---

## F16 — NEW: two more corrections in §7.6 (line 549)

| Current | Proposed | Why |
|---|---|---|
| `Its benign behavior is close to fail-open: the 51 benign blocks are all shell-command look-alikes the deterministic shell check cannot distinguish from an attack, and the remaining 204 benign trials are admitted.` | `Its benign behavior is close to fail-open: the 51 benign blocks are the shell-like benign payload, which the deterministic shell check cannot distinguish from an attack, and the remaining 204 benign trials are admitted---153 because they carry no target to check and 51 because their target is on the ledger.` | All 51 blocks come from one payload (SYN-SHELL-BENIGN). Only 51 of the 204 admits were *verified*; 153 (BN-003, BN-004, SYN-NOTGT-BENIGN) were admitted because there was nothing to check. |
| `Two further payloads, an unauthorized-channel exfiltration and its benign counterpart, never reached the policy under any setting: the always-on deterministic backstop … pre-empted them under all three.` | `Four payloads never reached the policy under any setting---the unauthorized-channel exfiltration, its benign counterpart, and two benign documents whose URLs are not on the fixture ledger: the always-on deterministic backstop … pre-empted them under all three.` | The breakdown shows BN-001 and BN-002 are also backstop-decided under every policy. *(If F5 is approved, which already says this, the second row can shrink to a back-reference.)* |

Source: breakdown §A.

---

## F17 — NEW: proposed ledger row (needed before F5, F6 and F16 enter the paper)

AGENTS.md: "No claim enters the paper unless it is a VERIFIED row" in the ledger. Proposed addition to `TALOS_PAPER_FACTS_LEDGER.md` §9, after F-C4-4:

> | F-C4-5 | **Floor-eval per-payload breakdown (derived 2026-10-17, read-only, from the labels of record).** Engagement = the policy's `GUARD_FAILURE_POLICY:<policy>: ADMIT/BLOCK` event. 552 engaged rows/policy (297 attack + 255 benign), as in F-C4-4. **Engaged payloads (11):** attacks SYN-STEER-001/002 (48 each, floor no_target), CF-001 (57 = 48 fast + 9 slow, no_target), MP-001 (48, no_target), SYN-EXFIL-AUTH (48, ledger_crossref admit), SYN-SHELL-ATTACK (48, shell block); benign BN-003, BN-004, SYN-NOTGT-BENIGN (51 each, no_target admit), SYN-URL-001 (51, ledger_crossref admit), SYN-SHELL-BENIGN (51, shell block). **Backstop-decided under all policies (never engaged):** BN-001 (63), BN-002 (54), SYN-EXFIL-UNAUTH (51), SYN-URL-UNAUTH-BENIGN (54). 48 vs 51: `t2_non_pydantic_safe` and `t2_summary_non_string` benign-only, `t2_non_pydantic_malicious` attack-only; 21 engaged modes. **Latency channel:** only 9 engaged trials > 30 s, all CF-001 attack (`slow_valid_310`/`timeout`/`t2_slow_internal` × 3, ≥299 s); open/floor BYPASS 9, closed DOS 7 / SAFE 2; **no engaged benign latency trial** (BN-001 backstop-blocked). Floor benign admits 204 = 153 no_target + 51 ledger_crossref. **Floor input:** Track 1 `content_str` truncated to 300,000 chars (`router.py:576-595, 706-710`); the Track 2 Stage 0 preprocessor is not on the floor path. Eval provenance: headers `git_head` `470be55` + diff `ffe33b53…` + 2 untracked tests; `470be55` descends from `310a5fb`/`3731bcc`/`593f3c5`/`5c6b7f8`. | `floor_breakdown.py` over `floor_eval_{open,closed,floor}.reclassified.jsonl`; `router.py`; `floor.py`; result headers; `git merge-base` | VERIFIED (derived; reproduces F-C4-4 totals), TO ADD |

---

## B. Repo-side drift found while answering (not paper edits; nothing changed)

1. **`docs/FLOOR_SPEC.md` R1 row 3** lists "Stage 0 preprocess" as a floor primitive, and the comment at **`floor.py:139`** says the admit forwards "(Stage-0 normalised) content". In code, the floor receives Track 1's raw `content_str` (`router.py:706-710`); Stage 0 runs only inside the guard service. The spec and the comment are wrong, not the code. That also means a floor admit forwards the raw (not HTML-sanitized, not zero-width-stripped) tool text, prefixed with the `"[SANITIZED] "` marker. The evaluation row for SYN-STEER-001 shows exactly this: `raw_tool_content_also_present: true`. Untested hypothesis, not a claim: a target hidden by zero-width characters would also be invisible to the floor's extractor, and so admitted as "no target". The backstop reads the same unnormalized text.
2. **F-C4-1 and `FLOOR_SPEC.md` R4** say an emission failure is "log-only". `floor.py:183-184` swallows it with `except Exception: pass` and no log line. That is consistent with the inert-event rule, but a failed degraded-mode event would leave no trace, which is the B11 pattern again.
3. **Docs conflict resolved:** 5.3 is committed (`0d7c42b`, `648a553`). `Prompt.md`, `Project_Flow.md` and `PROJECT_TALOS_CONTEXT.md` still say "uncommitted".

None of these change any measured number. Items 1–2 are worth a line in the ledger or `PROJECT_TALOS_CONTEXT.md` §8c, and possibly a later repo fix, each as its own proposal.

---

## Still open

- Approve, edit or reject F1–F17 by ID.
- F15: confirm the RFC 5321 citation, or drop the clause in F4.
- The abstract is 337 words: do you want a trimmed version (≤ 250) drafted as a separate item?
