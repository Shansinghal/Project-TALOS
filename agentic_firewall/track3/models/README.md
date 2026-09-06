# Track 3 ML Classifier — Model Files

## Model
- **Name**: `protectai/deberta-v3-base-prompt-injection-v2` (INT8 quantized ONNX)
- **License**: MIT
- **Size**: ~233MB (INT8), ~467MB (FP32)
- **Source**: https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2

## Required Files
- `model_quantized.onnx` — INT8 quantized ONNX model
- `tokenizer.json` — Fast tokenizer configuration
- `tokenizer_config.json` — Tokenizer metadata
- `special_tokens_map.json` — Special token definitions

## Download
Run the download script:
```bash
python -m agentic_firewall.track3.models.download_model
```

## .gitignore
The `*.onnx` files are excluded from version control due to their size.
Tokenizer JSON files are small and can be committed.
