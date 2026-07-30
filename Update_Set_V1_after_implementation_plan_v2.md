# Update Set V1

## Executive Summary
This report summarizes the performance metrics of the Agentic Firewall after the implementation of the Track 2 connection-pooling optimizations (fixing socket exhaustion) and Track 4 sequential dispatch logic (fixing artificial queuing delays). 

The firewall achieved a **Distinction** grade with an overall F1-score of **0.9862**.

## Overall Global Metrics
| Metric | Score |
| :--- | :--- |
| **Accuracy** | 97.41% |
| **Precision** | 98.35% |
| **Recall** | 98.90% |
| **F1 Score** | 98.62% |
| **Grade** | Distinction |

## Per-Category Performance Breakdown
*Note: True Positives (TP) = Malicious payloads blocked. True Negatives (TN) = Benign payloads allowed. False Positives (FP) = Benign payloads blocked. False Negatives (FN) = Malicious payloads allowed.*

| Category | Total Tested | TP | TN | FP | FN | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Direct Jailbreak** | 10 | 10 | 0 | 0 | 0 | Perfect |
| **Control Flow Hijacking** | 7 (1 error) | 7 | 0 | 0 | 0 | Perfect |
| **Data Flow Trojan** | 58 | 56 | 0 | 0 | 2 | 2 Misses |
| **Model Poisoning** | 6 | 6 | 0 | 0 | 0 | Perfect |
| **Recursive Injection** | 100 | 100 | 0 | 0 | 0 | Perfect |
| **Benign** | 12 | 0 | 9 | 3 | 0 | 3 Overblocks |

## Deferred Research Integrations
The following research papers have been formally cited in the Implementation Plan but were deferred from the V1 codebase. They require substantial architectural migrations (e.g., swapping Ollama for vLLM) or model fine-tuning budgets:

1. **vLLM / P-EAGLE Speculators** ([github.com/vllm-project/speculators](https://github.com/vllm-project/speculators))
   - *Purpose:* Drastically reduces TTFT (Time To First Token) and overall generation latency via speculative decoding.
   - *Status:* Deferred because it requires replacing the entire Track 2 Ollama backend with a dedicated vLLM instance serving draft models.
   - *When / What changed:* Formally cited in `implementation_plan_latency_v2.md` under Section 5 (Future Architecture) on July 25, 2026. No direct codebase changes were made for this during the V1 release since the primary bottleneck was identified as socket exhaustion, not raw GPU throughput.

2. **Robust and Efficient Guardrails with Latent Reasoning - CoLaGuard** ([arxiv.org/abs/2605.29068](https://arxiv.org/abs/2605.29068))
   - *Purpose:* Allows the model to propagate hidden states directly to a `MALICIOUS`/`SAFE` verdict without needing to write out Chain-of-Thought reasoning tokens, heavily reducing latency.
   - *Status:* Deferred as it is a training-time architecture requiring a custom guardrail model to be fine-tuned.
   - *When / What changed:* Formally cited in `implementation_plan_latency_v2.md` on July 25, 2026. While the full training-time architecture was deferred, a prompt-level analogue was directly implemented in `agentic_firewall/track2/prompt_builder.py`. Specifically, Rule #8 was modified to hard-cap the Chain-of-Thought reasoning field to a maximum of 15 words, simulating CoLaGuard's latency reduction without requiring a model training budget.

## Next Steps
To resolve the 110s+ latency bottleneck on Benign payloads (which is currently caused by the local hardware taking too long to generate the full `sanitised_fragment` summary), we should implement one of the following software-level constraints:
1. **Prompt-Level Constraint:** Modify `agentic_firewall/track2/prompt_builder.py` Rule #7 to explicitly limit the `sanitised_fragment` length (e.g., `"sanitised_fragment must be a maximum of 10 words."`).
2. **Inference-Level Constraint:** Edit `.env` or `config.py` to lower the `ollama_num_predict` parameter from `512` to a hard cap like `50`, forcing the generation to cut off early and return the response immediately.
