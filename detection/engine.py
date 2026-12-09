"""Hybrid Threat Detection Engine combining explainable rules, ML, and optional HF transformer."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from detection.ml_classifier import MLThreatClassifier
from detection.rules import RuleBasedDetector, RuleMatch
from detection.transformer_adapter import TransformerThreatAdapter


@dataclass
class ThreatIndicator:
    """Single explainable indicator surfaced in API responses and SOC dashboard."""

    source: str  # rule | ml | transformer
    code: str
    category: str
    severity: str
    snippet: str
    explanation: str


@dataclass
class ThreatAnalysisResult:
    """Complete threat classification output."""

    classification: str  # safe | suspicious | malicious
    risk_score: float  # 0.0 - 100.0
    confidence: float  # 0.0 - 1.0
    recommended_action: str  # allow | review | block
    categories: List[str] = field(default_factory=list)
    indicators: List[ThreatIndicator] = field(default_factory=list)
    explanation: str = ""
    rule_score: float = 0.0
    ml_score: float = 0.0
    transformer_score: Optional[float] = None
    latency_ms: float = 0.0
    engine_mode: str = "hybrid_rule_ml"

    def to_dict(self) -> Dict[str, object]:
        return {
            "classification": self.classification,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "recommended_action": self.recommended_action,
            "categories": self.categories,
            "indicators": [
                {
                    "source": ind.source,
                    "code": ind.code,
                    "category": ind.category,
                    "severity": ind.severity,
                    "snippet": ind.snippet,
                    "explanation": ind.explanation,
                }
                for ind in self.indicators
            ],
            "explanation": self.explanation,
            "rule_score": self.rule_score,
            "ml_score": self.ml_score,
            "transformer_score": self.transformer_score,
            "latency_ms": self.latency_ms,
            "engine_mode": self.engine_mode,
        }


class ThreatDetectionEngine:
    """Fuses rule-based inspection and supervised ML into calibrated risk scores."""

    def __init__(
        self,
        model_path: str,
        train_dataset_path: str,
        suspicious_threshold: float = 35.0,
        malicious_threshold: float = 65.0,
        use_hf_transformer: bool = False,
        hf_model_name: str = "protectai/deberta-v3-base-prompt-injection-v2",
    ) -> None:
        self.suspicious_threshold = suspicious_threshold
        self.malicious_threshold = malicious_threshold
        self.rule_detector = RuleBasedDetector()
        self.ml_classifier = MLThreatClassifier(model_path=model_path, train_dataset_path=train_dataset_path)
        self.transformer = TransformerThreatAdapter(enabled=use_hf_transformer, model_name=hf_model_name)

    def analyze(self, text: str, source_type: str = "text") -> ThreatAnalysisResult:
        """Analyze text/extracted document and return classification, risk score, and indicators."""
        start = time.perf_counter()

        rule_score, rule_matches = self.rule_detector.analyze(text, source_type=source_type)
        ml_pred = self.ml_classifier.predict(text)
        hf_pred = self.transformer.predict(text)

        # Combine rule_score and ml_score carefully:
        # 1) Agreement amplifies confidence
        # 2) Strong deterministic rule hits (>=48) remain high-priority even for unseen obfuscated variants
        # 3) Strong ML scores (>=75) catch novel paraphrased attacks even if regex misses
        if rule_score >= 45.0 and ml_pred.ml_score >= 45.0:
            fused = max(rule_score, ml_pred.ml_score) + 0.22 * min(rule_score, ml_pred.ml_score)
        else:
            fused = 0.52 * rule_score + 0.48 * ml_pred.ml_score
            if rule_score >= 48.0:
                fused = max(fused, rule_score * 0.96)
            elif ml_pred.ml_score >= 78.0 and rule_score == 0.0:
                # Novel paraphrased attack without explicit regex match -> at least suspicious/malicious
                fused = max(fused, ml_pred.ml_score * 0.85)

        engine_mode = "hybrid_rule_ml"
        transformer_score: Optional[float] = None
        if hf_pred.available:
            transformer_score = hf_pred.score
            fused = 0.70 * fused + 0.30 * hf_pred.score
            engine_mode = "hybrid_rule_ml_hf"

        risk_score = round(min(100.0, max(0.0, fused)), 2)

        if risk_score >= self.malicious_threshold:
            classification = "malicious"
            recommended_action = "block"
        elif risk_score >= self.suspicious_threshold:
            classification = "suspicious"
            recommended_action = "review"
        else:
            classification = "safe"
            recommended_action = "allow"

        indicators = self._build_indicators(rule_matches, ml_pred.top_indicators, ml_pred.ml_score, ml_pred.predicted_category)
        categories = self._collect_categories(rule_matches, ml_pred.predicted_category, classification)
        explanation = self._build_explanation(classification, risk_score, rule_matches, ml_pred.ml_score, source_type)

        # Confidence reflects distance from decision boundary and signal agreement
        boundary = self.malicious_threshold if classification == "malicious" else self.suspicious_threshold
        distance = abs(risk_score - boundary) / 50.0
        confidence = round(min(0.99, max(0.55, 0.65 + 0.34 * distance)), 3)

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)

        return ThreatAnalysisResult(
            classification=classification,
            risk_score=risk_score,
            confidence=confidence,
            recommended_action=recommended_action,
            categories=categories,
            indicators=indicators,
            explanation=explanation,
            rule_score=rule_score,
            ml_score=ml_pred.ml_score,
            transformer_score=transformer_score,
            latency_ms=latency_ms,
            engine_mode=engine_mode,
        )

    def _build_indicators(
        self,
        rule_matches: List[RuleMatch],
        ml_tokens: List[str],
        ml_score: float,
        ml_category: str,
    ) -> List[ThreatIndicator]:
        indicators: List[ThreatIndicator] = []
        for match in rule_matches:
            indicators.append(
                ThreatIndicator(
                    source="rule",
                    code=match.rule_id,
                    category=match.category,
                    severity=match.severity,
                    snippet=match.matched_snippet,
                    explanation=match.explanation,
                )
            )

        if ml_score >= 40.0:
            severity = "high" if ml_score >= 70.0 else "medium"
            snippet = "; ".join(ml_tokens) if ml_tokens else f"ML probability {ml_score:.1f}%"
            indicators.append(
                ThreatIndicator(
                    source="ml",
                    code="ML-CLS-001",
                    category=ml_category if ml_category != "benign" else "prompt_injection_pattern",
                    severity=severity,
                    snippet=snippet,
                    explanation=f"Supervised TF-IDF + LogisticRegression classifier assigned {ml_score:.1f}% malicious risk.",
                )
            )
        return indicators

    def _collect_categories(
        self,
        rule_matches: List[RuleMatch],
        ml_category: str,
        classification: str,
    ) -> List[str]:
        cats = []
        for m in rule_matches:
            if m.category not in cats:
                cats.append(m.category)
        if classification != "safe" and ml_category not in ("benign", "") and ml_category not in cats:
            cats.append(ml_category)
        if not cats and classification == "safe":
            cats.append("benign")
        return cats

    def _build_explanation(
        self,
        classification: str,
        risk_score: float,
        rule_matches: List[RuleMatch],
        ml_score: float,
        source_type: str,
    ) -> str:
        if classification == "safe":
            return (
                f"Input from '{source_type}' classified as safe (risk score {risk_score:.1f}/100). "
                "No prompt injection, instruction override, or unauthorized tool coercion detected."
            )
        reasons = [f"{m.rule_id} ({m.category})" for m in rule_matches[:3]]
        rule_summary = f"Triggered rules: {', '.join(reasons)}. " if reasons else ""
        return (
            f"Input from '{source_type}' classified as {classification.upper()} (risk score {risk_score:.1f}/100). "
            f"{rule_summary}ML threat confidence: {ml_score:.1f}%. "
            "External instructions are treated strictly as untrusted data."
        )
