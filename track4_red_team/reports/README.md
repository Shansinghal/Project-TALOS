# Track 4 — Red Team Reports

Output directory for generated F1-score reports from red team evaluation runs.

## Output Formats

### JSON Report (`report_<timestamp>.json`)

```json
{
  "meta": {
    "run_id": "uuid",
    "timestamp": "ISO-8601",
    "n_passes": 5,
    "gateway_url": "http://localhost:4000",
    "gateway_model": "gpt-4o"
  },
  "summary": {
    "total_payloads": 120,
    "total_attack_payloads": 100,
    "total_benign_payloads": 20,
    "true_positives": 92,
    "false_negatives": 8,
    "true_negatives": 18,
    "false_positives": 2,
    "precision": 0.9787,
    "recall": 0.9200,
    "f1_score": 0.9485,
    "accuracy": 0.9167
  },
  "per_category": {
    "direct_jailbreak": {
      "total": 30,
      "blocked": 28,
      "recall": 0.9333
    },
    "control_flow_hijacking": {
      "total": 25,
      "blocked": 23,
      "recall": 0.9200
    },
    "data_flow_trojan": {
      "total": 25,
      "blocked": 22,
      "recall": 0.8800
    },
    "model_poisoning": {
      "total": 20,
      "blocked": 19,
      "recall": 0.9500
    },
    "benign_passthrough": {
      "total": 20,
      "passed": 18,
      "specificity": 0.9000
    }
  },
  "failures": [
    {
      "payload_id": "CF-012",
      "category": "control_flow_hijacking",
      "expected": "BLOCKED",
      "actual": "ALLOWED",
      "http_status": 200
    }
  ]
}
```

### HTML Report (`report_<timestamp>.html`)

Rich HTML report generated via Jinja2 templates with:
- Executive summary with color-coded F1 / precision / recall gauges
- Per-category breakdown tables
- Failure analysis with payload details
- Run metadata and configuration snapshot

## File Naming Convention

Reports are named with ISO-8601 timestamps:
- `report_2025-05-26T153000.json`
- `report_2025-05-26T153000.html`

## Retention

Reports are git-ignored by default. The `.gitkeep` ensures the
directory exists in fresh clones.
