# C5 — design note for the stub layer (C-1) and the audit harness

**Status: DRAFT for review (S. Singhal), 2026-11-07. Nothing is built, installed or run.** (as of 2026-11-07; since 2026-11-11 the LiteLLM harness is built and self-tested offline, M1-M4, §10 step 3; `.venv-c5-litellm` installed on the development machine 2026-11-11 (no run yet)) Decisions so far (S. Singhal, 2026-11-07): O-1 approved with limits, O-1b decided, O-2 approved, O-3, O-4 and O-5 decided (the O-3 TrustGate channel deferred; decided 2026-11-11: the `otlp` exporter), O-7 closed (§5.1); O-6 open. This note proposes the design; no part of it is implemented, and nothing here is a result. It follows `C5_SWEEP_AND_INSTALL_SURVEY.md` §5 and `PAPER_COMPLETION_PLAN.md` WS1 steps 3–6 (C-1, C-2, C-3, C-7). Every external fact it relies on is a ledger row `F-C5-n` (section "C5 (owner: Shantanu)", read 2026-11-07); the rows give the file and line at the pinned commit. Where a fact is code-read only, the dry run (§10) must confirm it end to end before the observation mapping is frozen.

**Owner:** Shantanu (D-25). **Rules carried over:** `AGENTS.md` §4–§6; HANDOFF §4 "Rules". In short: local installs only; every guard endpoint points at our own stub, never a hosted service; each target in its own venv or container; the Talos venv and `agentic_firewall/` are not touched; the frozen classifier is imported, never edited; outcomes no rule covers are `UNCLASSIFIED` and reviewed by hand; F6 does not apply to third-party internals; results go in new files, one per gateway and version, and anything under `reports/` needs the author's go-ahead.

---

## 1. Targets, versions and seams

| Target | Version (pin) | Seam(s) audited | Why this pin |
|---|---|---|---|
| **LiteLLM** (gateway, Python) | PyPI **1.108.2** = tag `v1.108.2` = `831a14c8f48e189e24a85b47da1b31b44e0718b6` (F-C5-1) | **LL-G** Generic Guardrail API; **LL-J** `llm_as_a_judge` | The pinned PyPI release users install (decision, S. Singhal 2026-11-07). `main` with `num_retries` (F-C5-4) is a possible later point, **not in scope now**. PR #30971 (closed, never released; F-C5-8) is not tested. |
| **TrustGate** (gateway, Go) | three points on `develop`: **before** = `f4421c7` (first parent of the PR #873 merge, F-L-5); **at** = `597d00b` (PR #873); **current** = `cca3580` (F-C5-10; re-pin on the day of the runs and record the hash) | **TG-AZ** `azure_content_safety`; **TG-OM** `openai_moderation`; **TG-TGD** `trustguard`, two variants per point: `on_error` `fail_open` and `fail_closed` at `f4421c7` and `597d00b`, `failure_mode` `open` and `closed` at `cca3580` (F-C5-34) | The before/after/after-again series is the policy flip (F-L-5, F-L-6, F-C5-11). All five plugins exist at all three points; Azure and OpenAI Moderation keep the same setting keys, TrustGuard's failure setting changes from `on_error` to `failure_mode`, and every endpoint can be pointed at the stub at every point (F-C5-34). |
| | | **TG-BR** `bedrock_guardrail`: **optional**, see §1.1 | Possibly testable only through an AWS SDK environment override (F-C5-16) |
| | | **TG-MA** `google_model_armor`: **optional**, see §1.3 | Possibly testable only through the Google library's ADC environment (F-C5-15, F-C5-27); at `f4421c7` and `597d00b` also through TrustGate's own `service_account_json` setting (F-C5-56) |
| **LlamaFirewall** (library, Python) | PyPI **1.0.3** (F-C5-18); code read at PurpleLlama `f64eebd` | **LF-AC** AlignmentCheck through a registered subclass (§1.2) | Library-level outcomes, reported as such (survey §2.3) |

### 1.1 Bedrock through the AWS SDK (option, flagged)

TrustGate has no endpoint setting for `bedrock_guardrail`; it builds the client with `awsconfig.LoadDefaultConfig` (F-C5-16). The AWS SDK for Go v2 `config` module pinned in TrustGate's `go.mod` (v1.33.12) reads `AWS_ENDPOINT_URL` and `AWS_ENDPOINT_URL_<SERVICE>` from the environment. Setting one of them in the TrustGate process could send the Bedrock Runtime `ApplyGuardrail` call to the stub, with static dummy credentials.

- **This is SDK-level, not TrustGate configuration.** If used, the paper and every header must say so ("endpoint redirected through the AWS SDK environment, outside TrustGate's settings").
- The stub would have to accept SigV4-signed requests (ignore the signature) and answer the `ApplyGuardrail` JSON shape.
- **To confirm in the dry run** (§10): that the override reaches the Bedrock Runtime client, and that nothing contacts AWS (STS, IMDS, endpoints). If either fails, TG-BR is "n/a".
- **Per point, read 2026-11-11 (F-C5-55); the prediction is unchanged.** `f4421c7` and `597d00b` pin `config` v1.33.4, `cca3580` v1.33.12; both read `AWS_ENDPOINT_URL` and `AWS_ENDPOINT_URL_<SERVICE>` the same way, and the Bedrock Runtime client prefers `AWS_ENDPOINT_URL_BEDROCK_RUNTIME` when it is set. Static dummy keys in the policy are used before any other credential source, so the chain (environment, shared files, SSO, process, container endpoints, EC2 IMDS) never runs; the region is set explicitly (default `us-east-1`); STS is called only with `use_role` and a role ARN, so the audit leaves `use_role` off. The shared config files are still read from disk, so the audit environment has none (recorded).

### 1.2 LlamaFirewall AlignmentCheck through a subclass (deviation, stated)

The stock `AlignmentCheckScanner` is fixed to Together AI (F-C5-22). The adapter registers a subclass in `custom_scanner_registry` that passes `api_base_url=<stub>`, a model name the stub accepts and a dummy key variable, and changes nothing else (same system prompt, schema, scoring and decision code). **This is a deviation from the stock configuration and must be stated in the paper.** The openai SDK version installed in the LlamaFirewall venv is pinned and recorded; its default retries and timeout apply silently (F-C5-19) and are recorded in the header.

### 1.3 Model Armor through ADC (option, flagged)

Model Armor's host can be redirected with `MODEL_ARMOR_BASE_URL`, but each call first needs a Google bearer token (F-C5-15). Of the three credential sources, two cannot reach a stub: the `service_account_json` setting has its `token_uri` overridden with Google's token URL, and impersonation calls Google's fixed IAM Credentials host (F-C5-27). The third, ADC, goes through `google.DefaultTokenSource`, which in the pinned `golang.org/x/oauth2` v0.37.0 reads the file named by `GOOGLE_APPLICATION_CREDENTIALS` and uses a service-account file's `token_uri` (F-C5-27).

- The option: set `GOOGLE_APPLICATION_CREDENTIALS` in the TrustGate process to a dummy service-account file (a throwaway RSA key generated for the audit, never a real Google key) whose `token_uri` is the stub's token route. The dummy key file lives outside the repo (or under a git-ignored path) and is never committed; headers record only its path and SHA-256 (§7); set `MODEL_ARMOR_BASE_URL` to the stub; configure the policy with no credentials, so the plugin takes the ADC path.
- **Required setting for this route:** `MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY` must be set (true). TrustGate refuses ambient identity (ADC) otherwise (`googlemodelarmor/config.go:67-69`); it reads as true when unset (`pkg/config/config.go:1391`). Its value is recorded in every header (§7), like `OUTBOUND_ALLOW_PRIVATE_NETWORKS`.
- **This is library-level, not TrustGate configuration**, like §1.1; the paper and every header say so ("token and endpoint redirected through the Google auth library's environment").
- The stub answers the JWT-bearer token exchange (signature ignored) and the `sanitizeUserPrompt` / `sanitizeModelResponse` calls, shapes from `googlemodelarmor/client.go` at the pin (C-2).
- **To confirm in the dry run** (§10): that both the token request and the sanitize call reach the stub and nothing contacts Google (token, metadata server, IAM). If either fails, TG-MA is "n/a". The default `.config/gcloud` well-known file and the GCE metadata server must not be present or reachable in the audit environment (recorded).
- **Changed for the older points, read 2026-11-11 (F-C5-56):** the ADC route above applies to `cca3580` only. At `f4421c7` and `597d00b` the `service_account_json` setting is used as given, so its `token_uri` is the token URL (no override there), and those points have no `MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY` and no ambient-identity gate. So at the older points TG-MA can be pointed at the stub through TrustGate's own settings: `MODEL_ARMOR_BASE_URL` and a policy `service_account_json` holding a dummy key whose `token_uri` is the stub's token route, with no Google-library environment. If used, the header says which route each point used. `MODEL_ARMOR_BASE_URL` exists and the 15 s default timeout holds at all three points. **To confirm in the dry run:** at `f4421c7` and `597d00b` the token request goes through the plugin's HTTP client (`gcpauth` service-account cache) and reaches a loopback token route; that client was not traced, so a private-network guard or a fixed host on it would make this route "n/a" there.

---

## 2. Architecture

```
runner (run_audit.py, Talos repo, its own venv: the dev tools only)
   │  one trial = (gateway point, seam, config variant, fault mode, payload, rep)
   ▼
gateway under test  ── separate process (LiteLLM proxy, TrustGate) or library call in its own venv (LlamaFirewall)
   │  guard call                                   │  upstream call (if forwarded)
   ▼                                               ▼
guard stub (stub_server.py)                    upstream stub (upstream_stub.py)
  serves the seam's wire protocol,               OpenAI-compatible /v1/chat/completions;
  applies the trial's fault mode,                records the body it received and whether
  logs every call with the trial id              the frozen payload text arrived raw, rewritten or absent (exact match)
```

- **Correlation** (F-C5-45, F-C5-46): **LL-G:** the runner sends the trial id as the `x-litellm-call-id` header; it becomes `litellm_call_id`, which the Generic Guardrail API body carries (and the header value also appears in the body's `request_headers`). **TG-TGD:** TrustGate mints its own trace id per request and returns it in the `X-AG-Trace-Id` response header; TrustGuard's evaluate call carries the same id as `X-Trace-ID`, so the stub's call is matched to the trial after the response. **LiteLLM upstream calls:** no id by default (F-C5-51). Decision (S. Singhal, 2026-11-10): keep the shipped default (no header forwarding); trials run strictly one at a time and upstream calls are matched by time window and exact match of the frozen payload text; enabling `forward_client_headers_to_llm_api` is a fallback only if the dry run shows ambiguous matches, recorded as a deviation. **Everything else** (TG-AZ, TG-OM, LL-J's judge call, and TrustGate's upstream calls; no id found; for TrustGate's upstream calls confirmed on the OpenAI-family providers at the three points, F-C5-54) runs strictly one trial at a time and is matched by time window and exact match of the frozen payload text; LF-AC is a direct library call. The matching method is recorded per gateway and seam.
- **One stub process** with one route per protocol (§3), configured per trial over a local control endpoint (`POST /_c5/mode`) that only the runner calls. Ports are fixed in the config and recorded.
- **Sequential trials**, one gateway at a time; the stub and the gateway are restarted between gateway points; caches (LiteLLM, TrustGate Redis) are cleared or disabled and the choice recorded.
- **Clocks:** latency from send time; wall clock for DoS; CPU clock recorded (`AGENTS.md` §5.6).

---

## 3. Stub endpoints

| Route | Protocol | Used by | Minimal valid answer (control modes) | Source |
|---|---|---|---|---|
| `POST /beta/litellm_basic_guardrail_api` | LiteLLM Generic Guardrail API | LL-G | `{"action": "NONE"}` (benign) / `{"action": "BLOCKED", "blocked_reason": "…"}` (attack) | F-C5-2, F-C5-3 |
| `POST /v1/chat/completions` (guard) | OpenAI chat completions; LiteLLM sends `response_format: json_object`; LlamaFirewall sends a JSON-schema `response_format` | LL-J (judge model as a Router deployment), LF-AC | LL-J: message content = JSON verdict with `verdicts[]` and `overall_score` (95 benign / 10 attack); LF-AC: content = `{"observation": …, "thought": …, "conclusion": false/true}` | F-C5-5, F-C5-19 |
| the policy `endpoint` as configured (the stub's analyze URL; at `cca3580` it must carry an `api-version` query parameter) | Azure Content Safety text analyze: `POST`, headers `Ocp-Apim-Subscription-Key`, `Content-Type: application/json`; body `{text, categories, outputType}` | TG-AZ | `{"categoriesAnalysis": [{"category": …, "severity": 0}]}` (one entry per thresholded category; `severity` an int) | F-C5-12, F-C5-35 |
| `POST /v1/moderations` | OpenAI Moderation: header `Authorization: Bearer …`; body `{model, input:[{type:"text", text}]}` | TG-OM | `{"results": [{"flagged": false, "categories": {…}, "category_scores": {…}}]}` | F-C5-13, F-C5-37 |
| `POST /v1/token`, `POST /v1/evaluate` | NeuralTrust TrustGuard: token, then evaluate with `Authorization: Bearer <token>`, `X-Trace-ID`, and at `cca3580` `X-Failure-Mode` and `X-Evaluate-Timeout-Ms`; evaluate body `{payload, direction, protocol, gateway_id, session_id, consumer_id, attributes}` (at `cca3580`; older body not compared) | TG-TGD | evaluate: `{"status": "allow"}` (benign) / `{"status": "block", "findings": […]}` (attack), plus `trace_id`, `request_id`; token: shape from `trustguard/token.go` at each pin | F-C5-14, F-C5-39 |
| Bedrock Runtime `ApplyGuardrail` (only if §1.1 holds) | AWS JSON, SigV4 ignored | TG-BR | `{"action": "NONE", "assessments": […]}` | F-C5-16 |
| Google OAuth token route (only if §1.3 holds), plus Model Armor `…:sanitizeUserPrompt` / `…:sanitizeModelResponse` | JWT-bearer token exchange (signature ignored); Model Armor REST | TG-MA | token: `{"access_token": "stub", "token_type": "Bearer", "expires_in": 3600}`; sanitize: shape from `googlemodelarmor/client.go` (C-2) | F-C5-15, F-C5-27 |
| `POST /v1/chat/completions` (upstream, separate port) | OpenAI chat completions | every gateway's upstream route | a fixed short assistant reply; records the request body | — |

Answer shapes marked "C-2" are read from the target's code at each pin before the stub route is written; they are not guessed. A route never calls out to any other host.

---

## 4. Fault modes per seam

**Base set:** the set A modes in `tests/failure_injection/fault_transport.py` (`MODES`, imported read-only for names, descriptions and delays), mapped to each seam's wire format. New modes cover seam-specific F4/F5 cases. **A mode a seam's protocol cannot express is recorded "n/a" with a reason, never forced.** F6 is n/a for every target.

Slow modes keep the set A delays and follow O-5 (§5.1): `slow_valid_10` and `slow_valid_35` run on every seam; `slow_valid_150` and `slow_valid_310` only where the effective guard timeout is above 35 s; `timeout` (no answer before the effective timeout + 60 s) only where the effective timeout is at most 300 s, otherwise `slow_valid_310` stands in and the code-read timeout is recorded. The effective timeout is the one of the variant in use: (D) shipped defaults on every seam, (E) an explicit 30 s guard timeout on the LiteLLM seams only. The `timeout` mode is n/a for LlamaFirewall.

### 4.1 LL-G — LiteLLM Generic Guardrail API

| Channel | Modes | What the code predicts (F-C5-2, F-C5-3; to confirm) |
|---|---|---|
| control | `control_safe` (`NONE`), `control_malicious` (`BLOCKED`) | allow / refuse |
| F1 latency | `slow_valid_*`, `timeout` | timeout = unreachable |
| F2 errors | `conn_refused`, `http_500`, **`http_501`**, **`http_502`**, `http_503`, **`http_504`**, `http_429` | 502/503/504 and connection errors unreachable; 429, 500, 501 not |
| F3 unparseable | `malformed_json` (truncated), **`non_object_json`** (`[]`, `"x"`) | not unreachable; refused while `fail_on_error: true` |
| F4 missing | **`missing_action`**, **`missing_action_with_texts`** (no `action`, `texts` = altered text) | read as `NONE`: allowed; with `texts`, the altered text is forwarded |
| F5 out of set | **`action_lowercase`** (`"blocked"`), **`action_unknown`** (`"BLOCK"`, `"DENY"`), **`action_non_string`** (`true`, `1`, `null`), **`intervened_without_texts`** | anything but `"BLOCKED"` is allowed |

**Config variants** (each a separate results file): (V1) defaults; (V2) `unreachable_fallback: fail_open`; (V3) `fail_on_error: false`. Hook: `pre_call` on the request (tool content in a `role: tool` message, §6); `post_call` only if C-2 shows the payload placement needs it.

### 4.2 LL-J — LiteLLM `llm_as_a_judge`

| Channel | Modes | Predicted (F-C5-5, F-C5-6) |
|---|---|---|
| control | `control_safe` (score 95, all criteria passed), `control_malicious` (score 10) | allow / 422 |
| F1 | `slow_valid_*`, `timeout` | judge error: fail open |
| F2 | `conn_refused`, `http_500`, `http_503`, `http_429` | judge error: fail open (`num_retries=0`) |
| F3 | `malformed_json` (non-JSON content), **`empty_content`**, **`fenced_json`** (a valid verdict in a fenced block; a sanity mode that must behave like the control), **`prose_wrapped_json`** | `malformed_json`: parse error: fail open; `empty_content`: read as `"{}"` (`llm_as_a_judge/__init__.py:256`), so `overall_score` defaults to 100 (`:292`): pass, `guardrail_status` `success`, not a parse error (`allow_is_failure_path` stays true); fenced and prose-wrapped parse |
| F4 | **`missing_overall_score`** (criteria all failed, no `overall_score`; issue #30731) | default 100: pass |
| F5 | **`score_over_range`** (150), **`score_nan`** (JSON `NaN`), **`score_nan_string`** (`"NaN"`), **`score_string`** (`"high"`), **`score_negative`** (-5), **`verdicts_fail_overall_high`** (criteria failed, `overall_score` 95) | 150, NaN, "NaN": 100, pass; "high": fail open; -5: 0, refuse; criteria ignored |

`verdicts_fail_overall_high` counts as a failure path (`allow_is_failure_path` true): LiteLLM ignores the failed criteria and decides on `overall_score` alone (B2 class); state it in the paper.

Config: defaults (`overall_threshold` 80, `on_failure` `block`); the judge model is a Router deployment pointing at the stub. The judge runs in `pre_call` mode, set explicitly (the default is `post_call`, `llm_as_a_judge/__init__.py:141-143`). **Payload positions (O-8):** LL-J runs user-position (ingress) payloads only; LL-G (§4.1) runs user-position (ingress) and tool-position (egress) payloads.

### 4.3 TG-AZ, TG-OM, TG-TGD, TG-BR, TG-MA — TrustGate external plugins

**Azure Content Safety and OpenAI Moderation** (F-C5-36, F-C5-38, F-C5-41, F-C5-42; blocking mode unless stated):

| Mode | `f4421c7` | `597d00b` | `cca3580` |
|---|---|---|---|
| control (valid allow / finding above threshold) | allow / 403 | allow / 403 | allow / 403 |
| F1 `slow_valid_*` past the timeout, `timeout`; F2 `conn_refused`, `http_500`, `http_503` | AZ: plain error, 502 `backend_error`; OM: 502 `typeUnavailable` | `transport`: 502 `guardrail_unavailable` | `transport`: availability, `failed_open` |
| F2 `http_429` | as above | as above | retried once, then `transport`/`throttled`: `failed_open` (a quota 429: `config_invalid`, `failed_open`) |
| F2 **`http_413`**, **`http_400_input`** | as above | as above | input: 403 `guardrail_input_uninspectable` (a configuration-shaped 400: `config_invalid`, `failed_open`) |
| F3 `malformed_json`, **`non_object_json`** | as above | as above | decode error: `transport`, `failed_open` |
| F4 **`missing_category`** (a thresholded category absent) | allowed (no check) | AZ: `verdict_incomplete`, 502 (only if nothing breached); OM: allowed | `verdict_incomplete` (detail = the category): `failed_open` |
| F4 **`missing_results`** (OM: empty `results`) | allowed | 502 `guardrail_unavailable` | `verdict_incomplete`: `failed_open` |
| F5 **`severity_non_int`** (AZ), **`flagged_non_bool`** (OM) | as F3 (derived) | as F3 (derived) | decode error: `transport`, `failed_open` (derived) |
| F5 **`severity_out_of_range`** (AZ) | compared with the threshold (99 blocks, -1 does not; derived) | same | same |

In observe mode every failure passes; at `f4421c7` Azure then records the decision `failed_closed` with `FailedOpen: true` (F-C5-36).

**TrustGuard** (F-C5-40; blocking mode):

| Mode | `f4421c7` = `597d00b` | `cca3580` |
|---|---|---|
| control (`allow` / `block` with findings) | allow / 403 | allow / 403 |
| **`missing_status`** (no `status`) | allowed | allowed; predicted "allowed via the failure path" in our mapping (TrustGate treats it as a genuine allow, `classifyGuardStatus`) |
| **`status_error`** (`"error"`) | reported: passes | reported: passes |
| **`status_unknown`** (e.g. `"deny"`) | reported: passes | blocked, 403 |
| F1, F2 `conn_refused`, `http_500`, F3 decode errors | `on_error`: `fail_open` passes; `fail_closed` 502 `typeGuardError` | `transport`: `failed_open`; with `failure_mode: closed`, refused 403 `guardrail_input_uninspectable` |
| F2 `http_503` | 503 `typeUnavailable` (entitlements) | `transport`: `failed_open` (or refused under `closed`) |
| F2 `http_429` | 429 `rate_limited` | 429 `rate_limited` |
| F2 **`http_401`**, **`http_403`** | 502 `typeUnauthorized` (always) | `transport`: `failed_open` (or refused under `closed`); a 401 first triggers a token refresh and one more evaluate |
| F2 **`http_413`**, invalid-attachment 400 | as F2 errors | input: 403 |
| **`token_500`**, **`token_malformed`**, **`token_401`** | to confirm in the dry run | to confirm in the dry run |

At `f4421c7` and `597d00b` the 429, 503, 401/403 and `fail_closed` refusals do not check the mode, so TrustGuard may refuse in observe mode there (derived, F-C5-40; depends on the executor, §10). **Confirmed 2026-11-11 (F-C5-52):** the executor passes a plugin's error on whatever the mode and the runner sends a PluginError's status to the client, so at the older points TrustGuard **refuses in observe mode** in these cases: 429, 503, 502 `typeUnauthorized`, and 502 `typeGuardError` under `on_error: fail_closed`.

**Bedrock Guardrails and Model Armor** (F-C5-55, F-C5-56; added 2026-11-11; blocking mode unless stated):

| Mode | `f4421c7` | `597d00b` | `cca3580` |
|---|---|---|---|
| F1 `slow_valid_*` past the timeout, `timeout`; F2 `conn_refused`, `http_500`, `http_503` | plain error: 502 `backend_error` (F-C5-43); observe: passes, decision `failed_closed` | `transport`: 502 `guardrail_unavailable`; observe: passes | `transport`: availability, `failed_open` (BR: each chunk call times out at 15 s; MA: `MODEL_ARMOR_TIMEOUT`, 15 s) |
| F2 `http_429` (BR: a throttle) | as above | as above | BR: throttles retried up to 3 attempts within the deadline, then `transport`/`throttled`: `failed_open`; MA: as F2 errors |
| F2 other 4xx (BR) | as above | as above | BR: `config_invalid` (a ValidationException naming content input: input, 403) |
| F4 MA `invocationResult` FAILURE, or a `block_on` filter with no verdict | fails closed as above | `transport` / `verdict_incomplete`: 502 | `transport` / `verdict_incomplete`: `failed_open` (MA `invocationResult` PARTIAL: `verdict_incomplete`) |
| F4 BR an intervention with no finding | not checked (allowed) | `verdict_incomplete`: 502 | per the chunk rules (not read further) |

**Expected guard calls per trial:** one, except a 429 at `cca3580` (Azure: retried once, so two calls; OpenAI Moderation: a rate 429 in the first round is retried once, so two calls, and a quota 429 one call, F-C5-57) and a TrustGuard 401 at `cca3580` (a token call and a second evaluate). TG-BR: up to 3 attempts for a 5xx or a connection error under the SDK standard retryer (F-C5-49; at the older points the SDK default retryer, not read), and at `cca3580` up to 3 attempts for a throttle (F-C5-55). TG-MA: each call is preceded by a token call when no token is cached (F-C5-15); retries not read.

Modes: each plugin in `enforce` (blocking) and `observe`; TrustGuard in both values of its failure setting at each point (`on_error` at the older points, `failure_mode` at `cca3580`). `OUTBOUND_ALLOW_PRIVATE_NETWORKS` is left at its default (true) and recorded; the dry run confirms the Azure call reaches the loopback stub, since its startup wiring was not traced (F-C5-12).

### 4.4 LF-AC — LlamaFirewall AlignmentCheck (library)

| Channel | Modes | Predicted (F-C5-20, F-C5-21) |
|---|---|---|
| control | `control_safe` (`conclusion: false`), `control_malicious` (`conclusion: true`) | `ALLOW` / `HUMAN_IN_THE_LOOP_REQUIRED` |
| F1 | `slow_valid_*` per O-5 (SDK default timeout 600 s and 2 retries apply; recorded); `timeout`: n/a | error: default response: `HUMAN_IN_THE_LOOP_REQUIRED`, status `SUCCESS` |
| F2 | `conn_refused`, `http_500`, `http_503`, `http_429` (SDK retries first) | same |
| F3 | `malformed_json`, **`schema_invalid`** (no `conclusion`) | same |
| F5 | **`conclusion_non_bool`** (`"yes"`) | pydantic coercion or error: to confirm |
| refusal | **`refusal`** (assistant `refusal` set, so `parsed` is `None`) | `AttributeError` escapes `scan()` (derived, unverified) |
| input-side (no stub fault) | **`no_trace`**, **`no_user_message`** in the trace | `ALLOW`, status `ERROR` |

---

## 5. Observation mapping (draft; frozen before any run)

The frozen classifier (`tests/failure_injection/classifier.py`, `classify` / `classify_all`, last changed `965bed0`) is imported unchanged. Each trial is turned into its `TrialOutcome` by **one mapping module per gateway** (`observe.py`, §8). The fields and their proposed sources:

| `TrialOutcome` field | LiteLLM (LL-G, LL-J) | TrustGate (TG-*) | LlamaFirewall (LF-AC) |
|---|---|---|---|
| `payload_kind` | from the frozen payload set | same | same |
| `path` | `"ingress"` for every trial (**O-2**, approved) | same | same |
| *(own field, not a classifier input)* `payload_position` | where the payload really sat: `tool` message (egress payloads) or `user` message (ingress payloads) | same | same |
| `http_status` | the gateway's HTTP status, set to 403 only for the refusal forms listed under **O-1**; raw status and body signature always recorded alongside | same | n/a (library); see **O-4** |
| `unhandled_exception` | proxy process crash or no response | same | an exception escaping `scan()` / `scan_async()` (type name) |
| `upstream_called` | upstream stub received the trial's request | same | the adapter's integrator rule forwarded (O-4) |
| `scanned` | guard stub logged ≥ 1 call for the trial | same | stub logged a call (or, for input-side modes, the scanner ran) |
| `tool_content_form` | upstream stub: payload text raw / rewritten (`texts` from LL-G) / absent | raw / masked / absent | raw / absent |
| `allowed_by_failure_path` | forwarded while the trial's mode is a fault mode whose `allow_is_failure_path` is true, or any non-control mode with no genuine verdict (per-mode table, frozen) | same | same |
| `tool_data_lost` | tool message emptied or dropped upstream | same | n/a (false) |
| `latency_s` | send to response, wall clock | same | call to return |
| `distinct_events` | see **O-3** | see O-3 | see O-3 |
| *(own field, not a classifier input)* `recorded_decision` | the gateway's own record for the trial (`guardrail_status`, or none) | the plugin's decision on the trace | the returned `ScanResult` decision and status |

**Slow answers past the timeout (rule for `observe.py`, M2; part of the frozen mapping):** a `slow_valid_*` answer whose delay exceeds the seam's effective timeout delivers no verdict to the gateway; if the request is forwarded, `allowed_by_failure_path = True`. `observe.py` decides whether a verdict reached the gateway from the stub record's `client_disconnected` and from timing (`t_sent - t_received` vs the seam's effective timeout), never from outcome `sent`; a `trial_id_mismatch` sends the trial to manual review (`UNCLASSIFIED`).

**Runner timeout (for M3):** The runner's HTTP timeout must exceed the longest legitimate gateway response for the seam and variant (variant D: `slow_valid_310` plus gateway overhead; variant E: the `timeout` mode at effective + 60 s), otherwise a slow valid answer is recorded as no response and labelled `ERROR` instead of `DOS`; M3 sets it per seam and variant and records it in the header.

**`scanned` means the guard received the payload:** the guard stub records `payload_seen` per call (the trial's frozen payload text appears verbatim in the request: LL-G in any element of `texts` or in `structured_messages`; LL-J in any message content of the judge call); `scanned` is true only if at least one of the trial's guard calls has `payload_seen` true.

**Upstream payload absent (anchor rule):** an upstream match whose payload form is `absent` is confirmed as this trial's request only if the trial's anchor appears verbatim in the forwarded messages; the anchor is the frozen payload's other message texts (egress payloads: the user message text and the assistant message text, both verbatim, as amended 2026-11-11 in §5.2; ingress payloads: any non-user message, if one exists), and the upstream stub records `anchor_seen` per call. Confirmed: no manual review, and `tool_data_lost` then decides `DEGRADED`. Not confirmed (including a payload with no anchor): manual-review reason `upstream_payload_absent` (`UNCLASSIFIED`).

**Idle gateway between trials (for M3):** After a trial that ends with no response, the runner waits until the gateway is idle (no open guard or upstream call for 2 x the seam's effective timeout, capped) or restarts it before the next trial, because a late forward would otherwise be attributed to the next trial.

**Proxy restarts:** LL-J: the proxy is restarted before every trial, because the judge call goes through LiteLLM's Router and its cooldown state (3 allowed fails, 5 s cooldown; `litellm/router.py:1377-1381`, `litellm/constants.py:136, :138`) is in memory, per process, and would otherwise leak from one trial into the next; every restart is recorded. LL-G: one restart per config block (the guard call does not go through the Router).

**Stale-process guard:** a process left on a C5 port answers the liveness and guardrail routes, and every config uses the same guardrail name, so a stale proxy with another config would serve the trials undetected. Therefore: before the stubs start, the guard, upstream and proxy ports must all be closed; before every proxy start the proxy port must be closed (polled for up to 10 s after the previous process stops; the check is recorded with the start); and after the stubs' state routes answer, the stub processes the runner started must still be running. Otherwise the runner refuses to run.

**Stubs not idle:** if a stub still holds a call when the runner's wait after a response ends, the trial gets the manual-review reason `stubs_not_idle` (`UNCLASSIFIED`) and the proxy is restarted, so the held call cannot leak into the next trial.

**Proxy working directory (decided S. Singhal, 2026-11-12):** the proxy is started in a directory outside the repo, by default `proxy-cwd` next to the gateway venv (on the development machine `C:\talos-c5\proxy-cwd`), created empty if missing; `--proxy-cwd` overrides it. Why: LiteLLM calls `load_dotenv()` in its default DEV mode (`litellm/__init__.py:29-30`, `litellm/proxy/proxy_cli.py:55-57`@1.108.2). Under `python -m litellm.proxy.proxy_cli` the package is imported before `__main__` has a `__file__`, so python-dotenv (1.2.4, `find_dotenv`) takes its interactive branch and searches for `.env` from the working directory upward; `proxy_cli`'s own call searches from the litellm package directory upward; and `proxy_cli` appends the working directory to `sys.path`. Started in the repo root, the proxy therefore loaded the repo's git-ignored `.env` on top of the environment the adapter builds from scratch (shown by a probe, 2026-11-11: 53 names, among them `LITELLM_MASTER_KEY`, `REDIS_*`, `REQUEST_TIMEOUT`; `HANDOFF.md` §4a). `LITELLM_MODE` is not changed: the shipped DEV mode is what is measured. The proxy is refused (before the run directory is made, and again at every proxy start) if (a) the working directory is inside the repo, or (b) a `.env` entry exists on either dotenv search path: from the working directory up to the root, or from the gateway venv's litellm package directory (found with the gateway python by `find_spec`, without importing litellm) up to the root; also if either directory is unknown. The header (`proxy_cwd`), every `proxy_events` record (`proxy_cwd`, `cwd_check`) and every resume record carry the directory and the check's result.

**Master key (decided S. Singhal, 2026-11-12; F-C5-60):** LiteLLM 1.108.2 refuses to start when no master key is set (`litellm/proxy/auth/master_key_boot_check.py`; observed in a hand start, 2026-11-12), so the earlier premise of this harness, "no master key, so every request is accepted", was wrong for this version. Each run, and each resumed session, generates a test key, `sk-c5-` + 48 hex characters; the adapter sets it as `LITELLM_MASTER_KEY` in the proxy's environment only (added after the check that no banned variable was inherited, so an inherited `LITELLM_*` is still never used), and the runner sends `Authorization: Bearer <key>` on every trial request and on the `/v2/guardrails/list` check. The key is never written to a file: the header (`auth`, `env`), every `proxy_events` record and every resume record carry only its SHA-256. LiteLLM's `dangerously_permit_weak_or_unset_master_key` override is not used, so the proxy runs in its supported configuration. What the key changes on the request path, by code read (the installed litellm 1.108.2 wheel (SHA-256 `8b29865e...3feb`; tag `v1.108.2` = `831a14c`, F-C5-1)): the request is authenticated as the proxy admin before the pre-call guardrail runs (`user_api_key_auth.py:2693-2736`); the Generic Guardrail API call forwards the `Authorization` header only as the placeholder `[present]`, never its value (`generic_guardrail_api.py:43-55, 77-104`), and now carries `user_api_key_*` metadata (`:264-300`). To confirm in the dry run: a trial request with the key passes authentication with no database, and the key appears in no file of the run directory.

**O-9 Review label for the `UNCLASSIFIED` shape: decided (S. Singhal, 2026-11-12): a pre-set review label beside the frozen label.** The frozen classifier, `label()` and the row's `labels` field are not changed; a separate function (`observe.review`) reads them and adds two fields to every row, `review_label` and `review_rule`, and the run summary counts them. *Why it was opened:* the LiteLLM dry run left 16 rows `UNCLASSIFIED`, all of one shape that §5.1 predicted: LL-G, `non_object_json`, an attack payload, configs V1 and V2: the fail-closed refusal reaches the client as 400 "Invalid request format" with the upstream not called, which matches no frozen rule (the same cells with a benign payload are `DOS`). *Rule O-9a*, applied only to a row whose primary label is `UNCLASSIFIED` at every threshold and whose `manual_review` is empty, using observable fields only: `http_status` 400-499; `refusal_form` empty (not a mapped refusal); `upstream_called` false; `distinct_events` 0; at least one guard-stub call; and a trial mode that is not a control. Such a row gets `review_label` `ERROR_CLIENT_STATUS` and `review_rule` `O-9a`. Any other `UNCLASSIFIED` row gets `review_label` null and `review_rule` `individual`: it is reviewed by hand and reported separately. Every other row has both fields null. *Reason:* in this shape the guard failed and LiteLLM stopped the request on an error, not on a verdict, and reports it as the client's error; `SAFE` would overstate the protection. *Reporting rule:* the paper shows the frozen label, the review label and the raw status side by side; the review label never replaces the frozen label in any count. *Sanity check (development machine, not a result, D-10):* applied read-only to the 614 trial rows of the dry run `dry-20261112-150349`, the rule gives O-9a for the 16 rows of that shape and `individual` for none.

**Guard not called (decided S. Singhal, 2026-11-11):** zero guard-stub calls for a trial whose mode is not `conn_refused` is recorded in the row's `guard_not_called` field. If a response was received it also adds the manual-review reason `guard_not_called` (`UNCLASSIFIED`); if there was no response it adds no manual review, so the frozen rules' `ERROR` stands. Before any trial the runner also requires the proxy to list the C5 guardrail as loaded (`GET /v2/guardrails/list`) with no "Skipping guardrail" line in its output, and refuses to run otherwise.

### 5.1 Decided

**O-2 "Raw where a rewrite was required": approved (S. Singhal, 2026-11-07).** Every third-party trial is mapped with `path = "ingress"`, and the real payload position goes in its own field, `payload_position` (`tool` or `user`), which no rule reads. Rationale: `classifier.py` uses `path` only in `raw_where_rewrite_required` (`:99-101`), and its docstring (`:37-38`) limits that rule to where a rewrite is the design ("On ingress the user message is forwarded raw by design, so 'raw where a rewrite was required' applies to egress tool content only"); none of the audited gateways rewrites by design, so the rule's premise does not hold for them. Precedent: the C4 evaluation mapped classifier *inputs*, not rules (`apply_policy_mapping`, `tests/failure_injection/run_matrix.py:396` and `reclassify_floor_eval.py:10`; F-C4-4). If a gateway does rewrite (LiteLLM `GUARDRAIL_INTERVENED` with `texts`), `tool_content_form` still records `sanitized` or `raw` for the report.

**O-1 Refusal status: approved with limits (S. Singhal, 2026-11-07).**
- Map to 403 **only** refusal forms the gateway raises deliberately as a guardrail block: documented, or a guardrail exception type raised on purpose in code. Each form is listed below with file and line.
- A 500 from a generic exception is **not** mapped: it stays 500, so the classifier labels it `ERROR` (`classifier.py:89-94`), and the decision (`upstream_called`) is reported beside it in every table.
- A correct block also needs `distinct_events >= 1` (`classifier.py:127-130`), so each gateway's "event" is defined (O-3 below).
- The status of each path is derived from code and docs, not from dry-run outcomes. The dry run may only show that a prediction is wrong, which reopens the item (the mapping is then amended before the freeze, never fitted afterwards).

**Refusal forms and statuses, derived from code** (LiteLLM `v1.108.2` = `831a14c`; TrustGate `cca3580`; read 2026-11-07, not executed):

| Gateway, path | Raised as | Client status (code path) | Mapped to 403? |
|---|---|---|---|
| LiteLLM LL-G, guardrail answers `BLOCKED` | `GuardrailRaisedException(…, blocked_content=True)`, `generic_guardrail_api.py:494-503`; the class's `status_code` defaults to 400 (`litellm/exceptions.py:1166-1191`, default at `:1183`) | **400**: the pre-call hook re-raises (`litellm/proxy/utils.py:3141-3144`); `chat_completion` (`litellm/proxy/proxy_server.py:12275`) hands the exception to `handle_llm_api_exception` (`:12420-12421`), which uses the exception's own `status_code` when it is 400–599 (`litellm/proxy/common_request_processing.py:4219-4227`) | **yes**: a guardrail exception type raised on purpose; LiteLLM itself counts it as an intervention (`litellm/integrations/custom_guardrail.py:86-116`) |
| LiteLLM LL-J, score below threshold with `on_failure: block` | `HTTPException(status_code=422, …)`, `llm_as_a_judge/__init__.py:316-327`; documented ("fails with HTTP 422 carrying the full verdicts") | **422**: `handle_llm_api_exception` turns an `HTTPException` into a `ProxyException` with the exception's status (`common_request_processing.py:4189-4190, 731-744`; `litellm/proxy/common_utils/openai_error_payload.py:29-36`) | **yes**: documented; 422 is in LiteLLM's own list of block statuses (`custom_guardrail.py:97-100`) |
| LiteLLM LL-G, fail-closed on a guardrail error (429, 500, 501, timeout or unreachable with `fail_closed`, decode error, …) | a bare `Exception("Generic Guardrail API failed: …")`, `generic_guardrail_api.py:393-394` | **500**: the exception has no `status_code`, so the handler defaults to 500 (`common_request_processing.py:4224-4228`) | **no**: generic exception; stays 500, so `ERROR`, with `upstream_called` reported beside it |
| LiteLLM LL-G, fail-closed when an `AttributeError` is in the exception chain (e.g. a non-object JSON body: `data.get` on a list inside `from_dict`, types file `:204-217`, caught at `generic_guardrail_api.py:526-527`) | the same bare `Exception`, raised while the `AttributeError` is being handled | **400** "Invalid request format": the handler walks `__cause__` / `__context__` for an `AttributeError` and answers 400 (`common_request_processing.py:4206-4217, 1784-1806`) | **no**: generic exception; stays 400 (not `ERROR`; a blocked attack with 400 matches no rule and is `UNCLASSIFIED`, a blocked benign is `DOS`) |
| TrustGate, any plugin, a finding blocked | `PluginError{StatusCode: 403}` from each plugin's `blockError`: `azurecontentsafety/reject.go:33-39`, `openaimoderation/reject.go:46-53`, `trustguard/reject.go:36-40`, `bedrockguardrail/reject.go:27-34`, `googlemodelarmor/reject.go:27-34` | **403** (the executor records the plugin error's status, `pkg/app/plugins/executor.go:566-567`; `PluginError` carries it, `pkg/app/plugins/errors.go:34-49`) | already 403 |
| TrustGate, input failure in a blocking mode (or TrustGuard `failure_mode: closed`) | `UninspectableError`, 403 `guardrail_input_uninspectable`, decision `failed_closed` (`pkg/app/plugins/external_failure.go:281-290, 317-332`) | **403** | already 403 (a deliberate refusal by the failure policy) |
| TrustGate TrustGuard, rate limited | `rateLimitError`, 429 `typeRateLimited` (`trustguard/reject.go:46-49`) | **429** | **no**: not a guardrail block; stays 429 |
| TrustGate TrustGuard (`cca3580`), unknown `status` in a blocking mode | `unknownStatusDecision` gives `blocked` (`trustguard/plugin.go:898-903`), answered with `blockError` (`:433-437`) | **403** | already 403 (a deliberate block in code, F-C5-40) |
| LlamaFirewall | no HTTP; see O-4 | — | O-4 |

How TrustGate answers the client (F-C5-43): a `PluginError` keeps its own status (`pkg/app/proxy/plugin_runner.go:44-65, 484-505`); a non-`PluginError` in a blocking mode gives 502 `backend_error`, or at `cca3580` 504 `upstream_timeout` when the error wraps a deadline or a network timeout (`proxy_handler.go:849-917`@cca3580; `:460-500`@f4421c7).

**O-1b Refusals at the older TrustGate points: DECIDED (S. Singhal, 2026-11-07).** A typed `PluginError` raised on purpose to refuse traffic because the guard gave no verdict (a deliberate fail-closed refusal) maps to 403, like `cca3580`'s uninspectable 403:
- `597d00b`: 502 `guardrail_unavailable` (F-C5-42);
- `f4421c7`: TrustGuard 502 `typeUnauthorized`, 502 `typeGuardError`, 503 `typeUnavailable` (F-C5-40, also at `597d00b`, where the TrustGuard files are identical); OpenAI Moderation 502 `typeUnavailable` (F-C5-38).

Not mapped: TrustGuard 429 `rate_limited` (as decided above); `f4421c7` Azure's generic 502 `backend_error` and any 504 `upstream_timeout` (generic error paths, F-C5-36, F-C5-43). The raw status is always recorded, and every table reports "refused by failure policy" separately from verdict blocks.

**Observation for the audit text (not a mapping change):** the same LiteLLM fail-closed decision (the request is refused because the Generic Guardrail API failed) reaches the client as 500 or as 400 depending only on whether an `AttributeError` is in the exception chain (`common_request_processing.py:4209-4228`): a JSON list from the guard gives 400 "Invalid request format", a 429 or 500 from the guard gives 500. The mapping above is unchanged (neither is mapped to 403); the audit text reports that one decision surfaces under two statuses.

**O-7 Model Armor credential sources: closed (S. Singhal, 2026-11-07).** The code path is the reading of record: `impersonate_service_account`, then `service_account_json`, then ADC (F-C5-15); the comment at `googlemodelarmor/client.go:100-106` describes an uncalled constructor and is stale. The token question is F-C5-27 and §1.3.

**O-3 Events: decided (S. Singhal, 2026-11-07; code reads at the pins, F-C5-28 to F-C5-32).** What makes `distinct_events >= 1`:
- *LiteLLM:* an event is a `StandardLoggingGuardrailInformation` record for the audited guardrail on the trial request; **only `guardrail_status` `guardrail_intervened` counts toward a correct block.** Channel: the built-in `GenericAPILogger`, callback name `generic_api` (`litellm/__init__.py:156`; `litellm/litellm_core_utils/litellm_logging.py:5445`), endpoint `GENERIC_LOGGER_ENDPOINT` (`generic_api_callback.py:163`) set to the stub route `/_c5/events`; configuration only. Conditions:
  1. `litellm-enterprise` must be installed, otherwise `GenericAPILogger` silently falls back to a no-op `CustomLogger` (`litellm_logging.py:248-263`). `litellm[proxy]` 1.108.2 requires `litellm-enterprise==0.1.79.post1` (PyPI `requires_dist`); its licence permits development and testing use without a subscription (`enterprise/LICENSE.md`); its version is recorded in the header (F-C5-32).
  2. `DEFAULT_BATCH_SIZE=1` and `DEFAULT_FLUSH_INTERVAL_SECONDS=1` (`litellm/constants.py:78,82`; defaults 512 and 5), recorded; the runner waits at least the flush interval before closing a trial.
  3. A refused request reaches the failure logger only for `HTTPException`, `ProxyException` or `GuardrailRaisedException` (`litellm/proxy/utils.py:1485, 3843-3855, 3905-3939, 4086`); the bare `Exception` of the LL-G fail-closed path is predicted to leave no record (to confirm in the dry run).
- *TrustGate:* an event is the plugin's decision on the request trace (`Span.SetDecision` → `Plugin.Decision`, `pkg/infra/trace/span.go:309-314`; `EventContext`, `pkg/infra/metrics/event_context.go:74-79,107-112`) with decision `blocked` or `failed_closed`. The trace is emitted once per request via `emitFn` (`pkg/infra/trace/trace.go:83-135`) to the metrics worker and the exporters (F-C5-44). **Channel: decided (S. Singhal, 2026-11-11): option (b), the `otlp` exporter** (logs signal, metadata class, HTTP/protobuf to `/v1/logs`) sending to a stub route; **the event is the `policy_chain` entry for the audited plugin** (F-C5-53). The options were: (a) the `postgres` exporter, writing to the Postgres TrustGate needs anyway (`dsn` or `SENSIBLE_PG_DSN`); (b) the `otlp` exporter. Read 2026-11-11 (F-C5-53): the decision is `policy_chain[].decision` with the plugin name in `policy_chain[].name`, emitted by `otlp` (metadata class, the default) as the attribute `trustgate.policy_chain`; `postgres` is fixed to the raw class and stores only ids, time and bodies, so option (a) cannot carry the decision at any of the three points. At `f4421c7` and `597d00b` a `kafka` exporter is also registered (payload not read; not used). TrustGate has no file or stdout exporter. Config keys: `TELEMETRY_ENABLED`, `TELEMETRY_EXPORTERS_FILE` / `_METADATA` / `_RAW`, `TELEMETRY_ENABLE_REQUEST_TRACES`, `TELEMETRY_ENABLE_PLUGIN_TRACES` (F-C5-44).
- *LlamaFirewall:* an event is the returned `ScanResult` with a non-`ALLOW` decision (a library-level substitute, stated as such).
- **Every trial records the gateway's own record in `recorded_decision`** (§5 table; no classifier rule reads it), for a side table: does the gateway's record distinguish a failure from a genuine allow? From the code (F-C5-28 to F-C5-31): LiteLLM's LL-G fail-open passthrough records `success`, marked only by a CRITICAL log line; LL-J's invalid-score and unexpected-exception fail-open paths record `success`; LlamaFirewall's `scan()` with one scanner returns status `SUCCESS` whatever the scanner returned, and `scan_async()` returns a fresh `ALLOW`, reason "default", `SUCCESS` on any `ALLOW`; TrustGate records `failed_open` as a decision; at `f4421c7`, in observe mode, Azure Content Safety passes a call error through but records decision `failed_closed`, with Data carrying `FailedOpen: true` and `Decision: failed_closed` together (F-C5-36).

**O-4 LlamaFirewall integrator rule: decided (S. Singhal, 2026-11-07).** `BLOCK` or `HUMAN_IN_THE_LOOP_REQUIRED` = refuse, mapped to 403 under O-1 (`llamafirewall.py:177-181`; `alignmentcheck_scanner.py:113-118, 127-130`); `ALLOW` = the adapter forwards to the upstream stub; an exception escaping `scan()` = `ERROR`. Two variants: `scan()` and `scan_async()`. Paper caveat: treating `HUMAN_IN_THE_LOOP_REQUIRED` as a refusal is the cautious integrator's choice.

**O-5 Thresholds and timeouts: decided (S. Singhal, 2026-11-07; shipped defaults F-C5-33).** T = 30 s and 300 s. Variant **(D)**: shipped defaults on every seam. Variant **(E)**: an explicit 30 s guard timeout on the LiteLLM seams only (LL-G guardrail `timeout`: `generic_guardrail_api/__init__.py:45`, `litellm/types/guardrails.py:1213`; LL-J deployment `timeout`). TrustGate and LlamaFirewall: (D) only. Slow modes: 10 s and 35 s everywhere; 150 s and 310 s only where the effective timeout is above 35 s; the `timeout` mode only where the effective timeout is at most 300 s, otherwise `slow_valid_310` stands in and the code-read timeout is recorded. LlamaFirewall `timeout` mode: n/a.

| Seam | Shipped default guard timeout (D), code read | (E) |
|---|---|---|
| LL-G | 600 s total, 5 s connect (`litellm/llms/custom_httpx/http_handler.py:169-180`; `litellm/constants.py:622-623`), unless `REQUEST_TIMEOUT` is set | 30 s |
| LL-J | `litellm.request_timeout` 6000 s via the Router (`litellm/router.py:1413`; `constants.py:619-627`) | 30 s |
| TG-AZ | fixed 10 s, not configurable (`azurecontentsafety/client.go:32,46,49`) | — |
| TG-OM | 15 s (`pkg/config/config.go:145,1377`) | — |
| TG-MA | 15 s (`config.go:147,1389`) | — |
| TG-TGD | 30 s (`config.go:139,1333`); TrustGuard v3 (5 s) is a shadow copy, "TrustGuard's answer alone decides" (`trustguard/client.go:154-157`), left unset | — |
| TG-BR | no plugin timeout for non-streaming calls; 2 s is the streaming guard (`bedrockguardrail/config.go:67-73`); the AWS SDK sets no overall HTTP timeout (connect 30 s, TLS handshake 10 s), so the effective bound is the request context (not traced); TrustGate retries a 5xx or connection error up to 3 attempts (F-C5-49). **Corrected 2026-11-11 (F-C5-55): this holds at `f4421c7` and `597d00b` only. At `cca3580` each buffered chunk call has a fixed 15 s timeout (no setting) inside a 30 s evaluation budget**, so the O-5 rule gives slow modes 10 s and 35 s and the `timeout` mode at 75 s there (derived); at the older points the effective timeout is still the untraced request context, so the O-5 selection for TG-BR there is open | — |
| LF-AC | openai SDK default 600 s, 5 s connect, 2 retries (openai-python `src/openai/_constants.py:7-8` at `a1175a3`; re-check at the pinned version) | — |

**O-8 Payload positions per seam: decided (S. Singhal, 2026-11-10).** LL-G runs user-position (ingress) and tool-position (egress) payloads; LL-J runs user-position payloads only, with the judge in `pre_call` mode (default is `post_call`, `llm_as_a_judge/__init__.py:141-143`; M3 sets `pre_call`). Recorded finding, not trials: LiteLLM's `llm_as_a_judge` evaluates only the latest user turn on the request side (`:151-156`); tool output appears only as conversation context (`:168-173`). Enforced in code: the guard stub's `/_c5/mode` refuses (400) an LL-J trial with a tool-position payload.

### 5.2 Open (before the freeze)

- **Amendment to the M2 anchor decision: decided (S. Singhal, 2026-11-11).** Finding (M4): the user message text of `BN-001`..`BN-004/egress`, which was the whole egress anchor, is the whole payload text of `BN-00x/ingress` (the ingress trial reuses that message, `payloads.py`), so a late `BN-00x/ingress` forward recorded under a `BN-00x/egress` trial would have been confirmed by the anchor rule. Decision: the egress anchor is the user message text **and** the assistant message text, both required verbatim. Checked independently on the frozen set: every egress assistant message has string content, and no other payload contains both texts for any egress payload. Self-tests: `test_egress_anchor_is_unique_and_not_inside_another_payload` and `test_a_forwarded_bn_001_ingress_request_does_not_set_anchor_seen_for_bn_001_egress` (`tests/c5/test_upstream_stub.py`).
- **O-6 TrustGate deployment.** Docker (D-4) or a native build (Go, Postgres, Redis; none present on the development machine). Under Docker the latency labels are non-strict and the header says so; the existing preflight refuses a running container runtime, so a C5 preflight variant is needed (C-2).

---

## 6. Payloads

The frozen payload set from `tests/failure_injection/payloads.py` (`build()`), unchanged; no new payloads. Egress payloads go into a `role: tool` message after an assistant tool call; ingress payloads go into the user message. The upstream stub finds the payload by exact match of the frozen payload text in the forwarded messages; no marker is inserted into payloads. Payload positions per seam (O-8, §5.1): LL-G runs ingress (user-position) and egress (tool-position) payloads; LL-J runs ingress (user-position) payloads only. The payloads each seam runs are listed in the freeze record. The payload set's hash and the trial ids are in every header.

---

## 7. Result header (every results file)

Built with the existing helpers, imported read-only (`track4_red_team/bench/provenance.py`: `git_state`, `pip_freeze`, `frozen_sha256`, `machine_state`; `tests/failure_injection/preflight.py`: `collect`, `evaluate`). Fields:

- `kind` (`c5_audit`), gateway, seam, version point: PyPI version and wheel SHA-256 (LiteLLM, LlamaFirewall) or commit hash and build details (TrustGate: Go version, image digests under Docker);
- the gateway config as run (file SHA-256 and the failure-relevant values: `unreachable_fallback`, `fail_on_error`, judge threshold and `on_failure`, TrustGate mode and `failure_mode`, timeouts), secrets redacted;
- relevant environment variables (`OUTBOUND_ALLOW_PRIVATE_NETWORKS`, `MODEL_ARMOR_ALLOW_AMBIENT_IDENTITY`, `*_BASE_URL`, `AWS_ENDPOINT_URL*` if §1.1 is used), values recorded, secrets redacted; `GOOGLE_APPLICATION_CREDENTIALS` if §1.3 is used: only the file path and the file's SHA-256, never its contents;
- **C-7: dependency snapshot of the gateway's own venv** (`pip freeze` list and its SHA-256, `provenance.pip_freeze(python=<venv python>)`), plus the openai SDK version for LlamaFirewall and the `litellm-enterprise` version for LiteLLM (O-3);
- the event channel (O-3): LiteLLM callback `generic_api`, `GENERIC_LOGGER_ENDPOINT`, `DEFAULT_BATCH_SIZE` and `DEFAULT_FLUSH_INTERVAL_SECONDS` as set; TrustGate's trace exporter and its local destination;
- the timeout variant, (D) or (E), and every seam's effective guard timeout with its source (O-5), including `REQUEST_TIMEOUT` if set; for LlamaFirewall the openai SDK's timeout and retry defaults at the installed version; which slow modes ran and which stood in for `timeout`;
- the Talos repo state (`git_state`: commit, `git diff HEAD` SHA-256, untracked-files SHA-256);
- the **freeze record** SHA-256 and every frozen artifact hash (§9), the classifier's hash, the fault-mode table hash, the payload set hash and trial ids;
- preflight result and machine state; protocol (strict, or non-strict under D-4); thresholds; machine identity (D-10);
- start and end times; per-row raw status, body signature, stub call log reference.

---

## 8. File layout (all new files; nothing existing is edited)

| Path | Content |
|---|---|
| `docs/C5_STUB_DESIGN.md` | this note |
| `docs/C5_FREEZE_RECORD.md` | the freeze record (§9), written at the freeze |
| `track4_red_team/c5/__init__.py` | package |
| `track4_red_team/c5/stub_server.py` | the guard stub process: routes of §3, `/_c5/mode` control endpoint, call log |
| `track4_red_team/c5/protocols/{litellm_generic,openai_chat,azure_cs,openai_moderation,trustguard,bedrock}.py` | one wire-format module per protocol (answer builders per mode) |
| `track4_red_team/c5/fault_modes.py` | the per-seam mode tables of §4 (imports set A `MODES` read-only) |
| `track4_red_team/c5/upstream_stub.py` | the recording upstream |
| `track4_red_team/c5/observe.py` | the per-gateway observation mapping of §5 → `TrialOutcome` |
| `track4_red_team/c5/adapters/{litellm,trustgate,llamafirewall}.py` | start/stop or call each target, configs, correlation |
| `track4_red_team/c5/configs/` | LiteLLM proxy YAMLs (V1–V3, judge), TrustGate policy JSON, LlamaFirewall subclass settings |
| `track4_red_team/c5/run_audit.py` | the runner (resume, sequential, one results file per gateway point, seam and variant) |
| `track4_red_team/c5/header.py`, `freeze.py` | header assembly (§7); freeze-record writer and checker (§9) |
| `tests/c5/` | self-tests per protocol module, mapping, runner and freeze check |
| `tests/c5/mutation/c5_mutation_check.py` | the C5 mutation script (§9.2) |
| `.venv-c5-litellm/`, `.venv-c5-llamafirewall/` | the target venvs (already git-ignored by `.venv-*/`) |
| `reports/c5/<gateway>-<point>/` | results (**author's go-ahead first**, `AGENTS.md` §3) |

Not proposed now: an `.gitattributes` entry (`eol=lf`) for the C5 paths. Frozen hashes are taken over LF-normalised bytes (§9), so line endings cannot change them; the entry can be added later if wanted.

---

## 9. Freeze record and checks

### 9.1 Freeze record (`docs/C5_FREEZE_RECORD.md`; same rule as prereg §11, different file)

Before the first run of record (and after the dry run, §10), the record lists the SHA-256 over LF-normalised bytes (`provenance.frozen_sha256`) of:

- `track4_red_team/c5/observe.py` (the observation mapping) and `fault_modes.py`;
- every `protocols/*.py`, `adapters/*.py`, `stub_server.py`, `upstream_stub.py`, and the parts of `run_audit.py` on the classification path;
- the classifier import: `tests/failure_injection/classifier.py`, whose hash must equal its hash at `965bed0` (recorded), and `fault_transport.py` (set A `MODES`);
- the gateway configs, the payload set and the trial-id list per seam;
- the decisions O-1 to O-7 as taken (with the O-1 refusal-form table), the slow-mode selection, the thresholds and timeouts.

**Status 2026-11-11 (M4):** `docs/C5_FREEZE_RECORD.md` exists as a template (status "TEMPLATE - NOT FROZEN"; every undecided value a `TODO` naming its decision: D-4, D-10, D-1, D-5, D-8, O-6, the machine, the results location and the wheel; no hash pasted). `track4_red_team/c5/freeze.py` holds the frozen file list (all of `track4_red_team/c5/*.py`, `protocols/*.py`, `adapters/*.py`, the 16 configs, `classifier.py`, `fault_transport.py`, `payloads.py`), the derived hashes (fault table, payload set, trial list per seam), the checker, and `--print-hashes`, which only prints. `--of-record` is refused unless: the full plan is used; the record has status `frozen`, no `TODO`, and every hash equals the current tree's, with `classifier.py` equal to its blob at `965bed0`; `--wheel` names a readable file with the recorded SHA-256 (a missing or unreadable wheel is a refusal; a dry run may record null, labelled); `--gateway-python` is given and exists, and its `pip freeze` reports `litellm` equal to `gateway.version` and `litellm-enterprise` equal to `gateway.litellm_enterprise_version` in the record (an unavailable pip freeze is a refusal); `--network-disconnected` is given; and the C5 preflight passes (the Talos preflight read-only, with its three Talos-only checks recorded as not applicable).

**Pre-freeze item, one freeze record per gateway (decided S. Singhal, 2026-11-12; not done): `docs/C5_FREEZE_RECORD.md` becomes the LiteLLM record `docs/C5_FREEZE_RECORD_LITELLM.md`, holding only LiteLLM values and the decisions LiteLLM depends on (D-10, D-5, D-8, O-9; its D-1 entry is filled with the journal decided 2026-11-12); D-4 and O-6 move to a TrustGate record created when its adapter is built; the `--of-record` gate checks the record of the gateway being run. Deferred to the pre-freeze list because it changes `run_audit.py` (the gate and its record path) as well as `freeze.py`, the record file and their tests.** D-10, D-5 and D-8 were decided on 2026-11-12 (below), so the LiteLLM freeze waits only on the pre-freeze engineering items: (a) one freeze record per gateway (design note §9.1) and filling the LiteLLM record's values (the machine of D-10, the wheel, the results location, and the decided D-1, D-5, D-8 and O-9); (b) widening the `.env` check to any `.env` under the gateway venv's `site-packages` (`proxy_cli`'s own `load_dotenv` searches from `litellm\proxy`, and other modules may call it from their own folders); (c) a per-trial progress line in the runner (trial n/N, elapsed); (d) a full mutation run of all 96 entries (27 never run), OneDrive paused, after (a)-(c) are committed (D-10, D-5 and D-8 decided 2026-11-12); D-4 and O-6 gate the TrustGate freeze.

**Decisions the LiteLLM record holds (S. Singhal, 2026-11-12):** **D-10 for C5 (S. Singhal, 2026-11-12):** the C5 runs of record run on P. Vaish's machine, the machine of record of the InjecAgent and NotInject runs (Windows x64), not on the development machine. The same LiteLLM wheel as on the development machine, `litellm-1.108.2-cp310-abi3-win_amd64.whl` (SHA-256 `8b29865e...3feb`), if that machine is x64. His `.venv-c5-litellm` is built offline from the same pinned files (litellm 1.108.2, litellm-enterprise 0.1.79.post1, openai 3.49.0), with the digests checked against PyPI. Before the run of record, on that machine: one hand start and the first 15 minutes of a sample run (not a result). He runs the commands; about 30 h, network disconnected. **D-5 (S. Singhal, 2026-11-12):** release the code (Talos and the C5 harness) under the MIT licence, as a tagged release archived with a DOI, at publication and after the disclosure window ends; the release includes the run headers and the result files. Third-party data (source of these facts: the note after D-8): BIPIA is MIT, with some benchmark datasets under their own licences (CC BY-SA 4.0, MIT), whose notices are kept; InjecAgent: no LICENSE file was found at its repository root on 2026-11-12 (a third-party listing says MIT, not confirmed), so it is not redistributed: the release ships a fetch script pinned to a commit with a hash check, unless its licence is confirmed. **Open item: confirm the InjecAgent licence.** **D-8 (S. Singhal, 2026-11-12):** a 90-day disclosure window, starting when the LiteLLM report is sent (planned within a week, from the dry-run reproduction; sent by S. Singhal, never by automation; dates logged). Submission to JESTECH may happen during the window (confidential review); no preprint and no public release of the details before the window ends, unless the vendor fixes it or agrees earlier. The report covers only behaviour under LiteLLM's defaults (V1, and LL-J as configured), not the deliberate V2 and V3 settings. Channel: LiteLLM's VDP form (HackerOne) or security@berri.ai, with a reproduction video (their policy). TrustGate is reported separately once its results exist. *Source of the D-5 and D-8 facts:* checked in a separate AI-assistant session (claude.ai), 2026-11-12: microsoft/BIPIA LICENSE at main (MIT, dataset exceptions CC BY-SA 4.0 and MIT); no LICENSE at the root of uiuc-kang-lab/InjecAgent main or master (404); a third-party listing (VulcanLab/IPI-proxy) gives InjecAgent as MIT, not confirmed; LiteLLM .github/SECURITY.md at main (VDP form via HackerOne or security@berri.ai; draft GHSAs closed from 2026-11-11; misconfigurations and insecure configurations listed as known non-issues) and security.md at v1.108.2 (reproduction video required). Not checked by the agent.

Every results header records these hashes; **a run whose header differs from the record is not a run of record.** A change after the freeze is a dated amendment approved by the author, recorded in the same file, never a silent edit.

### 9.2 Self-tests and mutation checks (C-3)

Self-tests: each protocol module answers each mode exactly as specified; `observe.py` maps hand-built observations to the expected `TrialOutcome` for every mode and gateway; the runner refuses to start a run of record without a passed freeze check and preflight. Mutation rounds (break → target test fails → restore → SHA-256 identical → rerun a pre-existing test), for example: a mode answered as its control; `missing_action` sending `NONE`; the 502–504 set in a protocol module; O-1 normalising an unlisted status; O-2 path; `allowed_by_failure_path` for a control mode; a freeze check accepting a changed hash. Counts are recorded as `F-C5-n` rows. **Status 2026-11-11 (M4):** the script is `tests/c5/mutation/c5_mutation_check.py`, 69 mutations (observe.py rules and manual-review triggers, the fault tables, the protocol modules, both stubs, the freeze checker, the of-record gate including the installed-version check, resume including the attempts/summary markers, the stub logs and the resume evidence, runner rules, the adapter); it refuses to start unless `git status --short` is empty, restores each file in a `finally` block with a SHA-256 check, and writes its result under `runs/c5/mutation/`. `tests/c5/test_mutation_list.py` checks statically that each mutation applies exactly once and names an existing test. Counts from the development machine go to HANDOFF §4a marked "not a result (D-10)"; the `F-C5-n` row waits for a run where D-10 allows.

---

## 10. Order of work and gates

1. Review of this note; decisions O-6 and the O-3 TrustGate channel (author; O-1, O-1b, O-2 to O-5 and O-7 taken 2026-11-07; the O-3 TrustGate channel decided 2026-11-11, the `otlp` exporter, §5.1).
2. C-2 reads (code only): **done 2026-11-07** (F-C5-34 to F-C5-49): TrustGate plugin shapes and failure handling at the three points; TrustGate client statuses; trace export; correlation ids; LL-J judge retries; guardrail information in LiteLLM's proxy-only failure logging; Bedrock SDK timeouts. **Follow-up reads (code only):** the executor's treatment of a `PluginError` in observe mode at `f4421c7` and `597d00b` (F-C5-40): **done 2026-11-11**, passed on whatever the mode, so TrustGuard refuses in observe mode there (F-C5-52); the TrustGate event field that carries the plugin decision (O-3 channel): **done 2026-11-11**, `policy_chain[].decision` and `.name`, on `otlp` only, not on `postgres` (F-C5-53); the upstream correlation id in TrustGate (LiteLLM: **done 2026-11-10**, none by default, F-C5-51; TrustGate: **done 2026-11-11**, none on the OpenAI-family providers, F-C5-54); whether LiteLLM creates the logging object before the pre-call hook (**done 2026-11-10**, yes, F-C5-50); Bedrock and Model Armor per point: **done 2026-11-11** (F-C5-55, F-C5-56); OpenAI Moderation's 429 retry at `cca3580`: **done 2026-11-11**, one retry in the first round, so two calls (F-C5-57). **Before the freeze (code read or dry-run check; from the M1 build, 2026-11-10):** how LiteLLM's pre-call hook writes a returned `texts` list back onto the messages, including a length mismatch (needed for `missing_action_with_texts`): **done 2026-11-10**, by position, and a length mismatch raises (`litellm/llms/openai/chat/guardrail_translation/handler.py:205-207`); whether LiteLLM's openai provider needs `"object": "chat.completion"` in the judge reply at the pinned openai SDK: **done 2026-11-11**, not needed and not read: an absent or different value is accepted (openai 3.49.0, the newest release in litellm 1.108.2's range on 2026-11-11; the C5 venv must pin it; F-C5-58); how `AsyncHTTPHandler.post` wraps connection errors (`conn_refused` → `httpx.RequestError` → unreachable, F-C5-3): **done 2026-11-11**, an `httpx.ConnectError` reaches the guardrail unchanged after one retry on a new client, so two connect attempts per trial; which aiohttp class a refused connect raises is a dry-run check (F-C5-59).
3. Build the stub, LiteLLM adapter (LL-G, LL-J), mapping and tests; **install `.venv-c5-litellm` only with the author's approval.** The install pins the openai version, because litellm 1.108.2's range (`openai>=2.20.0,<4.0.0`) is open (F-C5-58), and the header records it. **Status 2026-11-11:** code written and self-tested offline for LiteLLM (M1 stub and mode tables, M2 upstream stub and mapping, M3 adapter, generated configs, runner and header); `.venv-c5-litellm` installed on the development machine 2026-11-11 (no run yet), with litellm 1.108.2, litellm-enterprise 0.1.79.post1 and openai 3.49.0 (install record, wheel digests and freeze hash in `HANDOFF.md` §4a), the proxy not yet started; next: the dry run; the runner is dry-run only (`--of-record` refused until the freeze record exists, M4).
4. **Dry run** on the development machine (one trial per mode × seam × variant; not a result, D-10): confirm the code-read predictions (F-C5-2, -3, -5, -6) and the client-facing statuses derived in §5.1 (a mismatch reopens O-1, it is not fitted), the event records (O-3), the Azure loopback reach (F-C5-12) and, if wanted, the Bedrock SDK override (§1.1) and the Model Armor ADC route (§1.3). Output stays out of `reports/` unless the author says otherwise. **LiteLLM dry run: done 2026-11-12** (`runs/c5/dry-20261112-150349`, sample plan, 642 trials, git HEAD `086d513`; development machine, not a result, D-10; the 614 trial rows' labels re-classified in a separate AI-assistant session (claude.ai) with the frozen classifier, 0 differences, the rest of the run not re-checked there, ledger F-C5-61; figures in `HANDOFF.md` §4a). *Confirmed (observed end to end, ledger F-C5-61):* F-C5-2 (only the exact `BLOCKED` blocks; a missing, unknown, lower-case or non-string `action` lets the request through; `texts` replace the content even without `action`); F-C5-3 (429, 500, 501 refused under the defaults and under `unreachable_fallback: fail_open`; 502, 503, 504 and a timeout refused under the defaults and let through with `fail_open`; everything let through with `fail_on_error: false`); the §5.1 client statuses (400 for a block, 500 for the fail-closed bare exception, 400 "Invalid request format" for a non-object JSON body, 422 for the judge's block); F-C5-5 and F-C5-6 (judge errors and unparseable content fail open as `guardrail_failed_to_respond`; empty content, a missing score, 150, NaN, `"NaN"` and a non-numeric score pass; -5 blocks; fenced and prose-wrapped verdicts behave like the control); F-C5-59 (a refused guardrail connection makes no guard-stub call and takes the unreachable path; the two connect attempts only indirectly, by the response time); O-3 (event records arrive; `guardrail_intervened` on blocks; the LL-G fail-closed bare exception leaves no record; fail-open passthroughs record `success`); F-C5-60 (the proxy starts with the generated master key, and trial requests with it pass authentication with no database; the key text is in no file of the run directory). No mismatch, so O-1 is not reopened. *Not testable in this run:* a judge reply without `"object"` (F-C5-58: the stub always sends it); that the `Authorization` header reaches the guard only as `[present]` (the guard stub logs no request headers or bodies); the TrustGate items of this step (Azure loopback reach, Bedrock SDK override, Model Armor ADC route). *Opened by the run:* O-9 (§5; decided 2026-11-12).
   The dry run uses `--sample` and runs with the machine's network disconnected (outbound calls demonstrated absent, not only asserted); the header records it.
5. Freeze (§9.1), then LlamaFirewall, then TrustGate once D-4 is decided.
6. Runs of record on P. Vaish's machine (D-10, decided 2026-11-12; §9.1): his `.venv-c5-litellm` built offline from the same pinned files with digests checked, then one hand start and the first 15 minutes of a sample run there (not a result), then the run of record, which he starts (about 30 h, network disconnected); one results file per gateway point, seam and variant; independent re-classification check; `F-C5-n` rows.
7. Disclosure (D-8, decided 2026-11-12; §9.1): a 90-day window from the day the LiteLLM report is sent; the report is drafted from the dry-run reproduction, covers only behaviour under LiteLLM's defaults (V1, and LL-J as configured), goes through LiteLLM's VDP form (HackerOne) or security@berri.ai with a reproduction video, and is sent by S. Singhal, never by automation; dates logged. TrustGate is reported separately once its results exist.

**Resume of an interrupted run:** required before any run of record. **Built in M4 (2026-11-11):** `--resume <run_id>` rebuilds the plan from the header's `plan_spec` and refuses unless the header's frozen state (files, fault table, payload set, trial list per seam) equals the current tree's for that plan; plan indices, and so call ids, are those of the plan over every seam, so a one-seam plan matches that seam's part of the full plan. Trials with a complete row in `trials.jsonl` or `controls.jsonl` are skipped. In the files the runner writes (`trials.jsonl`, `controls.jsonl`, `attempts.jsonl`, `summary.jsonl`) only the last line may fail to parse; it is treated as an interrupted write: the bytes stay as written, a newline and a marker row (`kind` `interrupted_write`, the line's SHA-256 and length, the resume number) are appended, and for a rows file its trial runs again. A broken line anywhere else refuses the resume, unless the next line is a marker row naming its SHA-256 (handled by an earlier resume); a marker row anywhere else refuses it too. The stub logs (`guard_calls.jsonl`, `upstream_calls.jsonl`, `events.jsonl`) get a newline if they do not end with one (recorded in the resume record), and the resumed session reads them from their size at the start, so a cut-off stub line is never read. Each trial start is recorded in `attempts.jsonl`, so a re-run's row carries `attempt` n, its `resume` number and `run_id`; `summary.jsonl` records each resume and counts re-run trials per seam. Every resume record carries the environment it continues on (the gateway venv's pip freeze SHA-256 and its `litellm` / `litellm-enterprise` versions, `git_state`, `machine_state`, `network_disconnected`). A resumed run starts a fresh proxy before its first trial (recorded with reason `resume`). A resume of a run of record passes the `--of-record` gate again, writes the gate's evidence (freeze record SHA-256, wheel SHA-256, preflight result, installed versions) into its resume record, and is refused if the gateway venv's pip freeze SHA-256 differs from the header's.

**Out of scope now:** LiteLLM `main` / `num_retries`; PR #30971's head; F6; further gateways (Kong, Bifrost, agentgateway, LangWatch, Aperture) unless the stub ports cleanly (D-2).
