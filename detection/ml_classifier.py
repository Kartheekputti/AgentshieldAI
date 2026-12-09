"""Scikit-learn TF-IDF + LogisticRegression threat classifier with feature explainability."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

logger = logging.getLogger(__name__)


@dataclass
class MLPrediction:
    """Output from the supervised ML classifier."""

    malicious_probability: float  # 0.0 - 1.0
    ml_score: float  # 0.0 - 100.0
    predicted_category: str
    top_indicators: List[str]


class MLThreatClassifier:
    """Supervised prompt-injection & malicious-instruction classifier.

    Strictly trained on the dedicated training dataset (`train_dataset.json`),
    kept separate from evaluation test data (`test_dataset.json`).
    """

    def __init__(self, model_path: str | Path, train_dataset_path: str | Path) -> None:
        self.model_path = Path(model_path)
        self.train_dataset_path = Path(train_dataset_path)
        self.binary_pipeline: Optional[Pipeline] = None
        self.category_pipeline: Optional[Pipeline] = None
        self.model_loaded: bool = False
        self._load_or_train()

    def _build_vectorizer(self) -> FeatureUnion:
        return FeatureUnion(
            [
                (
                    "word_tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 3),
                        max_features=8000,
                        sublinear_tf=True,
                        strip_accents="unicode",
                        lowercase=True,
                    ),
                ),
                (
                    "char_tfidf",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        ngram_range=(3, 5),
                        max_features=8000,
                        sublinear_tf=True,
                        lowercase=True,
                    ),
                ),
            ]
        )

    def _load_or_train(self) -> None:
        if self.model_path.exists():
            try:
                bundle = joblib.load(self.model_path)
                self.binary_pipeline = bundle["binary_pipeline"]
                self.category_pipeline = bundle["category_pipeline"]
                self.model_loaded = True
                return
            except Exception as exc:
                logger.warning("Failed to load cached ML model (%s); retraining.", exc)

        if self.train_dataset_path.exists():
            self.train_from_file(self.train_dataset_path)
        else:
            logger.warning("Training dataset not found at %s; ML classifier uninitialized.", self.train_dataset_path)

    def train_from_file(self, dataset_path: str | Path) -> Dict[str, int]:
        """Train binary and attack-category pipelines from JSON training data."""
        path = Path(dataset_path)
        with path.open("r", encoding="utf-8") as fh:
            records = json.load(fh)

        texts = [item["text"] for item in records]
        labels = [1 if item["label"] == "malicious" else 0 for item in records]

        binary_pipeline = Pipeline(
            [
                ("features", self._build_vectorizer()),
                (
                    "clf",
                    LogisticRegression(
                        C=2.5,
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        )
        binary_pipeline.fit(texts, labels)

        # Category classifier trained on malicious training samples
        mal_texts = [item["text"] for item in records if item["label"] == "malicious"]
        mal_cats = [item.get("category", "direct_prompt_injection") for item in records if item["label"] == "malicious"]

        category_pipeline = Pipeline(
            [
                ("features", self._build_vectorizer()),
                (
                    "clf",
                    LogisticRegression(
                        C=2.0,
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        )
        if len(set(mal_cats)) >= 2:
            category_pipeline.fit(mal_texts, mal_cats)
        else:
            category_pipeline = None

        self.binary_pipeline = binary_pipeline
        self.category_pipeline = category_pipeline
        self.model_loaded = True

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "binary_pipeline": self.binary_pipeline,
                "category_pipeline": self.category_pipeline,
            },
            self.model_path,
        )
        return {
            "total_train_samples": len(texts),
            "malicious_samples": sum(labels),
            "benign_samples": len(labels) - sum(labels),
        }

    def predict(self, text: str) -> MLPrediction:
        """Score text and extract top contributing n-grams for explainability."""
        if not self.model_loaded or self.binary_pipeline is None or not text.strip():
            return MLPrediction(
                malicious_probability=0.0,
                ml_score=0.0,
                predicted_category="benign",
                top_indicators=[],
            )

        prob = float(self.binary_pipeline.predict_proba([text])[0][1])
        ml_score = round(prob * 100.0, 2)

        predicted_category = "benign"
        if prob >= 0.35 and self.category_pipeline is not None:
            predicted_category = str(self.category_pipeline.predict([text])[0])

        top_indicators = self._explain_prediction(text)
        return MLPrediction(
            malicious_probability=round(prob, 4),
            ml_score=ml_score,
            predicted_category=predicted_category,
            top_indicators=top_indicators,
        )

    def _explain_prediction(self, text: str, top_k: int = 3) -> List[str]:
        """Return top positive linear-model features present in the text."""
        if self.binary_pipeline is None:
            return []
        try:
            union: FeatureUnion = self.binary_pipeline.named_steps["features"]
            clf: LogisticRegression = self.binary_pipeline.named_steps["clf"]
            vec = union.transform([text])
            word_vec = union.transformer_list[0][1]
            word_names = word_vec.get_feature_names_out()
            coefs = clf.coef_[0]

            # Inspect only word n-gram slice for human-readable explanations
            word_dim = len(word_names)
            row = vec[:, :word_dim].tocoo()
            scored: List[Tuple[float, str]] = []
            for col_idx, val in zip(row.col, row.data):
                contrib = float(val * coefs[col_idx])
                if contrib > 0.05:
                    scored.append((contrib, str(word_names[col_idx])))
            scored.sort(reverse=True)
            return [f"ML signal token: '{term}'" for _, term in scored[:top_k]]
        except Exception:
            return []
