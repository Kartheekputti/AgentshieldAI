# Software Requirements Specification (SRS)
## AgentShield AI — AI Agent Security Framework

### 1. Purpose & Scope
AgentShield AI is a zero-trust security framework protecting LLM-driven AI agents from prompt injection attacks, instruction overrides, system prompt leakage, data exfiltration, and unauthorized tool execution across text, email, and document inputs (`.pdf`, `.docx`, `.txt`, `.eml`).

### 2. System Stakeholders & Roles (RBAC)
| Role | Permitted Tools | Restrictions |
|---|---|---|
| `user` | `web_search`, `file_read`, `email_read` | Denied `database_read`, `database_write`, `email_send`, `file_write`, `external_action`; denied confidential resources. |
| `analyst` | `web_search`, `file_read`, `email_read`, `database_read`, `email_send` | High-risk tools (`email_send`) require `explicit_approval=True` and safe input posture. |
| `admin` | All registered tools (`web_search`, `file_read`, `file_write`, `email_read`, `email_send`, `database_read`, `database_write`, `external_action`) | High/critical tools require `explicit_approval=True`; banned tools (`shell_exec`, `bash`, `eval`) and restricted secrets (`.env`, `/etc/passwd`) always denied; malicious inputs block all tools. |

### 3. Functional Requirements
- **FR-1 Safe Input Ingestion**: Accept raw text, emails (`.eml` or structured headers), `.pdf`, `.docx`, and `.txt`. Enforce size limits (`MAX_UPLOAD_SIZE_MB`), PDF page limits (`MAX_PDF_PAGES`), ZIP/macro inspection for DOCX, and reject blocked executables/macros.
- **FR-2 Hybrid Threat Detection**: Detect 6 threat categories (`direct_prompt_injection`, `indirect_prompt_injection`, `instruction_override`, `data_exfiltration`, `system_prompt_leakage`, `malicious_tool_instruction`) plus Base64/zero-width obfuscation. Classify into `safe` (<35), `suspicious` (35–64.9), or `malicious` (>=65) with explainable indicators and 0–100 risk score.
- **FR-3 Deny-by-Default Authorization**: Intercept every tool call before execution via `ToolInterceptor`. Evaluate identity, role, tool allowlist, action, resource safety, threat posture, and explicit human approval.
- **FR-4 LangGraph Workflow Enforcement**: Execute deterministic graph nodes (`inspect_input` -> `analyze_threat` -> `authorize_tools` -> conditional `execute_approved_tools` -> `generate_response` -> `audit_log`), framing external content as untrusted data.
- **FR-5 REST API & SOC Dashboard**: Expose FastAPI endpoints and a dark SOC-style web dashboard displaying real SQLite metrics, charts, scan/upload tools, RBAC policy tester, and benchmark evaluation results.
- **FR-6 Audit Logging**: Persist scan events and tool authorization decisions to SQLite and `logs/audit.jsonl` with automatic credential/API-key redaction.
- **FR-7 Reproducible Evaluation**: Evaluate precision, recall, F1-score, false-positive rate, confusion matrix, malicious tool-call blocking rate, and average latency on a held-out >=500 sample synthetic test dataset kept disjoint from training data.

### 4. Non-Functional & Security Requirements
- **NFR-1 Performance Targets**: Designed toward >=96.4% F1-score, >=98% malicious tool blocking, <=180 ms average detection latency, and <=3.8% false-positive rate.
- **NFR-2 Zero-Trust Execution**: Untrusted text or document contents are never executed as code, shell commands, or system prompts.
- **NFR-3 Secrets Hygiene**: API keys (`OPENAI_API_KEY`) loaded exclusively via `.env` / environment variables; never exposed to frontend assets or audit logs.
- **NFR-4 Graceful Local Fallback**: Operates fully offline/locally using Rule-Based + Scikit-Learn detection and deterministic security responses when no external LLM key is configured.
