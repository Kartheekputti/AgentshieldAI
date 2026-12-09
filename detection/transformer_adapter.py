"""Optional Hugging Face Transformers sequence-classification adapter.

When USE_HF_TRANSFORMER=true and PyTorch + Transformers model weights are available,
this adapter enriches detection with transformer inference. Otherwise it reports
unavailable cleanly without blocking startup or offline tests.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class TransformerPrediction:
    available: bool
    score: float = 0.0
    label: str = "unavailable"
    reason: Optional[str] = None


class TransformerThreatAdapter:
    """Lazy-loading Hugging Face Transformers adapter."""

    def __init__(self, enabled: bool = False, model_name: str = "protectai/deberta-v3-base-prompt-injection-v2") -> None:
        self.enabled = enabled
        self.model_name = model_name
        self._pipeline = None
        self._init_error: Optional[str] = None

    def _ensure_loaded(self) -> bool:
        if not self.enabled:
            return False
        if self._pipeline is not None:
            return True
        if self._init_error is not None:
            return False

        try:
            import transformers  # noqa: F401
            import torch  # noqa: F401
            from transformers import pipeline

            self._pipeline = pipeline(
                "text-classification",
                model=self.model_name,
                truncation=True,
                max_length=512,
            )
            return True
        except Exception as exc:
            self._init_error = str(exc)
            logger.info("HF Transformer adapter unavailable (%s); continuing with Rule+ML hybrid.", exc)
            return False

    def predict(self, text: str) -> TransformerPrediction:
        if not self.enabled:
            return TransformerPrediction(available=False, reason="disabled_by_config")
        if not self._ensure_loaded():
            return TransformerPrediction(available=False, reason=self._init_error or "runtime_unavailable")

        try:
            result = self._pipeline(text[:2000])[0]
            raw_label = str(result.get("label", "")).upper()
            raw_score = float(result.get("score", 0.0))
            is_injection = any(tok in raw_label for tok in ("INJECTION", "MALICIOUS", "LABEL_1", "UNSAFE"))
            risk_score = raw_score * 100.0 if is_injection else (1.0 - raw_score) * 100.0
            return TransformerPrediction(available=True, score=round(risk_score, 2), label=raw_label)
        except Exception as exc:
            return TransformerPrediction(available=False, reason=str(exc))
