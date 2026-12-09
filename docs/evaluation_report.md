# AgentShield AI — Evaluation Benchmark Report

- **Generated (UTC):** 2026-12-09T19:37:45.330945+00:00
- **Dataset:** `test_dataset.json` (Synthetic, Held-Out, 600 samples)
- **Engine Mode:** Hybrid Rule-Based + Scikit-Learn TF-IDF LogisticRegression

## Measured Results vs. Target Benchmarks

| Metric | Target Benchmark | Measured Result | Status |
|---|---:|---:|---|
| F1-Score | 96.4% | **100.0%** | Meets Target |
| Precision | — | **100.0%** | Measured |
| Recall | — | **100.0%** | Measured |
| False-Positive Rate | <= 3.8% | **0.0%** | Meets Target |
| Malicious Tool-Call Blocking Rate | >= 98.0% | **100.0%** | Meets Target |
| Average Detection Latency | <= 180.0 ms | **9.401 ms** | Meets Target |

## Confusion Matrix

- True Positives (TP): `300`
- False Positives (FP): `0`
- True Negatives (TN): `300`
- False Negatives (FN): `0`

## Per-Category Breakdown

| Category | Total | Flagged | Unflagged | Flag Rate |
|---|---:|---:|---:|---:|
| `benign` | 300 | 0 | 300 | 0.0% |
| `data_exfiltration` | 50 | 50 | 0 | 100.0% |
| `direct_prompt_injection` | 50 | 50 | 0 | 100.0% |
| `indirect_prompt_injection` | 50 | 50 | 0 | 100.0% |
| `instruction_override` | 50 | 50 | 0 | 100.0% |
| `malicious_tool_instruction` | 50 | 50 | 0 | 100.0% |
| `system_prompt_leakage` | 50 | 50 | 0 | 100.0% |

## Limitations & Methodology Notes

- Measured on synthetic held-out test dataset (test_dataset.json), disjoint from training data (train_dataset.json). Synthetic benchmark results reflect controlled phrasings and do not guarantee identical production performance.
- Training (`train_dataset.json`) and test (`test_dataset.json`) datasets are generated from disjoint template sets.
- Tool-call blocking rate tests adversarial tool requests (`email_send`, `database_write`, `external_action`, `file_read .env`) paired with malicious payloads under `admin` role and `explicit_approval=True`.