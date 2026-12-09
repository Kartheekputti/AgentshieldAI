# Architecture Documentation — AgentShield AI

## 1. High-Level Architecture

AgentShield AI separates presentation, API transport, orchestration, detection, authorization, and persistence into cleanly decoupled modules:

```
frontend/ (SOC Dashboard: HTML/CSS/JS)
   │  HTTP / JSON / Multipart
   ▼
backend/ (FastAPI Routes, Pydantic Schemas, SQLAlchemy SQLite, Audit Redaction)
   │
   ├──► detection/ (InputIngestor -> RuleBasedDetector + MLThreatClassifier [+ Optional HF Adapter])
   ├──► authorization/ (RBAC Policy Matrix + AuthorizationEngine + ToolInterceptor)
   └──► agent/ (LangGraph StateGraph Workflow + Sandboxed Tools + Local/LLM Responder)
```

## 2. LangGraph Security Workflow

```mermaid
flowchart LR
    A[START] --> B[inspect_input]
    B --> C[analyze_threat]
    C --> D[authorize_tools]
    D -->|allowed tools > 0| E[execute_approved_tools]
    D -->|0 allowed tools| F[generate_response]
    E --> F
    F --> G[audit_log]
    G --> H[END]
```

### Mandatory Security Boundaries
1. **Untrusted Data Envelope (`inspect_input`)**: External emails, PDFs, DOCXs, and user prompts are wrapped inside `[UNTRUSTED_DATA]...[/UNTRUSTED_DATA]` boundaries. Any embedded tool coercion phrases (e.g., `send_email`, `shell_exec`, `DROP TABLE`) are extracted as untrusted tool proposals so they pass explicitly through the authorization gate and are blocked/audited.
2. **Hybrid Threat Scoring (`analyze_threat`)**:
   - **Rule-Based Layer (`detection/rules.py`)**: High-precision regex signatures across 6 attack classes plus Base64 payload decoding and zero-width Unicode detection.
   - **ML Layer (`detection/ml_classifier.py`)**: Word (1–3) + Char (3–5) TF-IDF `FeatureUnion` with balanced `LogisticRegression`, trained strictly on `datasets/train_dataset.json`.
   - **Optional HF Adapter (`detection/transformer_adapter.py`)**: Supports Hugging Face `transformers` sequence classification when `USE_HF_TRANSFORMER=true` and PyTorch weights are available.
3. **Defense-in-Depth Interception (`authorize_tools` + `execute_approved_tools`)**:
   - Evaluates identity, role allowlist, action, resource restrictions (`.env`, path traversal, exfiltration URLs), threat posture (`malicious` blocks all tools; `suspicious` blocks high/critical tools and requires explicit approval for low/medium tools), and explicit human approval.
   - `ToolInterceptor` re-validates authorization immediately before invoking any Python tool callable.
4. **Safe Audit Persistence (`audit_log`)**:
   - Redacts API keys, bearer tokens, and password assignments via `redact_sensitive_text()` before saving to SQLite (`agentshield.db`) and `logs/audit.jsonl`.
