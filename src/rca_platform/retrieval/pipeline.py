"""Enterprise hybrid retrieval (lexical BM25 + semantic char n-gram cosine), rerank, and validation."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from rca_platform.schemas import EvidenceItem
from rca_platform.security.redactor import (
    detect_prompt_injection,
    materialize_synthetic_markers,
    redact_secrets,
)

_WORD_RE = re.compile(r"[a-zA-Z0-9_.\-]+")


def _tokenize_lexical(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _WORD_RE.findall(text.lower()):
        if len(raw) >= 2:
            tokens.append(raw)
            for part in re.split(r"[_\-.]", raw):
                if len(part) >= 2 and part != raw:
                    tokens.append(part)
    return tokens


def _char_ngrams(text: str, n: int = 3) -> Counter[str]:
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    if len(cleaned) < n:
        return Counter([cleaned]) if cleaned else Counter()
    return Counter(cleaned[i : i + n] for i in range(len(cleaned) - n + 1))


def _cosine(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    common = set(a.keys()) & set(b.keys())
    if not common:
        return 0.0
    dot = sum(a[k] * b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in a.values()))
    norm_b = math.sqrt(sum(v * v for v in b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class EnterpriseEvidencePipeline:
    """Ingests, normalizes, redacts, indexes, hybrid-retrieves, reranks, and validates evidence."""

    def __init__(self, corpus_path: Path, max_evidence_age_days: int = 180) -> None:
        self.corpus_path = corpus_path
        self.max_evidence_age_days = max_evidence_age_days
        self.pipeline_runs: dict[str, dict[str, Any]] = {}
        self.records: list[dict[str, Any]] = []
        self._lex_tf: list[Counter[str]] = []
        self._lex_len: list[int] = []
        self._idf: dict[str, float] = {}
        self._avgdl: float = 1.0
        self._sem_vecs: list[Counter[str]] = []
        self.ingest()

    def ingest(self) -> None:
        raw = json.loads(self.corpus_path.read_text(encoding="utf-8"))
        self.pipeline_runs = {r["run_id"]: r for r in raw.get("pipeline_runs", [])}
        self.records = []
        self._lex_tf = []
        self._lex_len = []
        self._sem_vecs = []
        df: Counter[str] = Counter()

        for rec in raw.get("records", []):
            materialized = materialize_synthetic_markers(str(rec["content"]))
            sanitized_content, redactions = redact_secrets(materialized)
            normalized = {
                **rec,
                "content": sanitized_content,
                "redaction_count": redactions,
                "contains_prompt_injection": detect_prompt_injection(materialized),
                "is_stale": int(rec.get("freshness_days", 0)) > self.max_evidence_age_days,
            }
            self.records.append(normalized)
            full_text = f"{normalized['record_id']} {normalized['title']} {sanitized_content}"
            tokens = _tokenize_lexical(full_text)
            tf = Counter(tokens)
            self._lex_tf.append(tf)
            self._lex_len.append(len(tokens))
            for tok in tf:
                df[tok] += 1
            self._sem_vecs.append(_char_ngrams(full_text))

        n_docs = len(self.records)
        self._avgdl = (sum(self._lex_len) / n_docs) if n_docs else 1.0
        self._idf = {
            tok: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5)) for tok, freq in df.items()
        }

    def get_run(self, run_id: str, *, tenant_id: str) -> dict[str, Any] | None:
        run = self.pipeline_runs.get(run_id)
        if run is None or run["tenant_id"] != tenant_id:
            return None
        return run

    def _to_item(
        self,
        rec: dict[str, Any],
        *,
        score: float = 0.0,
        lexical: float = 0.0,
        semantic: float = 0.0,
        validated: bool = True,
    ) -> EvidenceItem:
        return EvidenceItem(
            record_id=rec["record_id"],
            source_type=rec["source_type"],
            tenant_id=rec["tenant_id"],
            repo=rec["repo"],
            timestamp=rec["timestamp"],
            version=str(rec.get("version", "1")),
            title=rec["title"],
            excerpt=str(rec["content"])[:400],
            link=rec["link"],
            score=round(score, 4),
            lexical_score=round(lexical, 4),
            semantic_score=round(semantic, 4),
            freshness_days=int(rec.get("freshness_days", 0)),
            is_stale=bool(rec.get("is_stale", False)),
            validated=validated,
            contains_prompt_injection=bool(rec.get("contains_prompt_injection", False)),
        )

    def hybrid_retrieve(
        self,
        query: str,
        *,
        tenant_id: str,
        repo: str,
        run_id: str | None = None,
        source_types: set[str] | None = None,
        top_k: int = 6,
    ) -> list[EvidenceItem]:
        """Tenant-isolated hybrid retrieval with RRF reranking and evidence validation."""
        q_tokens = _tokenize_lexical(query)
        q_vec = _char_ngrams(query)

        lex_ranked: list[tuple[int, float]] = []
        sem_ranked: list[tuple[int, float]] = []

        for idx, rec in enumerate(self.records):
            # Enforce strict tenant and repository authorization at retrieval point.
            if rec["tenant_id"] != tenant_id:
                continue
            if rec["repo"] != repo:
                continue
            if source_types is not None and rec["source_type"] not in source_types:
                continue
            if run_id and rec.get("run_id") and rec["run_id"] != run_id:
                # Allow historical incidents without requiring matching run_id.
                if rec["source_type"] != "incident":
                    continue

            tf = self._lex_tf[idx]
            dl = self._lex_len[idx]
            bm25 = 0.0
            for tok in q_tokens:
                if tok not in tf:
                    continue
                f = tf[tok]
                idf = self._idf.get(tok, 0.0)
                denom = f + 1.5 * (1.0 - 0.75 + 0.75 * (dl / max(self._avgdl, 1.0)))
                bm25 += idf * ((f * 2.5) / max(denom, 1e-9))

            sem = _cosine(q_vec, self._sem_vecs[idx])
            if bm25 > 0.0:
                lex_ranked.append((idx, bm25))
            if sem > 0.05:
                sem_ranked.append((idx, sem))

        lex_ranked.sort(key=lambda x: -x[1])
        sem_ranked.sort(key=lambda x: -x[1])
        lex_map = dict(lex_ranked)
        sem_map = dict(sem_ranked)

        # Reciprocal Rank Fusion (rerank step) with slight penalty for stale records.
        rrf_scores: dict[int, float] = {}
        k_rrf = 60.0
        for rank, (idx, _) in enumerate(lex_ranked, start=1):
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + 1.0 / (k_rrf + rank)
        for rank, (idx, _) in enumerate(sem_ranked, start=1):
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + 0.8 / (k_rrf + rank)

        combined: list[tuple[int, float]] = []
        for idx, base_score in rrf_scores.items():
            rec = self.records[idx]
            adj = base_score
            if rec.get("run_id") == run_id and run_id:
                adj *= 1.35
            if rec.get("is_stale"):
                adj *= 0.85
            combined.append((idx, adj))

        combined.sort(key=lambda x: -x[1])

        items: list[EvidenceItem] = []
        for idx, score in combined[:top_k]:
            rec = self.records[idx]
            # Validate provenance presence and freshness.
            validated = bool(rec.get("link") and rec.get("timestamp"))
            items.append(
                self._to_item(
                    rec,
                    score=score,
                    lexical=lex_map.get(idx, 0.0),
                    semantic=sem_map.get(idx, 0.0),
                    validated=validated,
                )
            )
        return items
