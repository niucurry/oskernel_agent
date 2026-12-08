"""建库：从 functions.db 的 feature_tokens 计算 IDF，逐函数生成 SimHash 并建分段索引。"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from collections import Counter
from pathlib import Path

try:
    from loguru import logger
except ImportError:
    import logging as _logging
    logger = _logging.getLogger(__name__)

try:
    from oskernel_agent.comparison.normalize.store import DEFAULT_DB
    from oskernel_agent.comparison.buildlib.coverage import db_mapping_signature
except ImportError:
    DEFAULT_DB = "data/db/functions.db"
    db_mapping_signature = None  # type: ignore[assignment]

from .index import SegmentedIndex
from .simhash import SimHasher, get_hash_backend

DEFAULT_IDF = "data/db/idf.json"
DEFAULT_INDEX = "data/db/simhash_index.pkl"


def compute_idf(token_sets: list[set[str]]) -> tuple[dict[str, float], float]:
    """weight(t) = log(N / df(t))；返回 (idf, default_weight)。default 用于未见 token（df=1）。"""
    n = len(token_sets)
    df: Counter[str] = Counter()
    for ts in token_sets:
        df.update(ts)
    idf = {t: math.log(n / c) for t, c in df.items()} if n else {}
    default_weight = math.log(n) if n > 1 else 1.0
    return idf, default_weight


def compute_bm25_idf(token_sets: list[set[str]]) -> tuple[dict[str, float], float]:
    """Positive Robertson-Sparck-Jones / BM25+ smoothed IDF: `log1p((N - df + 0.5) / (df + 0.5))`.

    Strictly positive even when `df == N` (avoiding `log(N/N) = 0` weight collapse on small
    corpora) and well-defined for empty corpus (`n == 0` -> default_weight 1.0) and unseen tokens
    (`df = 0` -> `log1p((N + 0.5) / 0.5)`).
    """
    n = len(token_sets)
    if n == 0:
        return {}, 1.0
    df: Counter[str] = Counter()
    for ts in token_sets:
        df.update(ts)
    idf = {t: math.log1p((n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
    default_weight = math.log1p((n + 0.5) / 0.5)
    return idf, default_weight


def _idf_digest(idf: dict[str, float], default_weight: float, formula: str) -> str:
    payload = json.dumps(
        {"formula": formula, "default_weight": round(default_weight, 10), "idf": {k: round(v, 10) for k, v in sorted(idf.items())}},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _load_tokens(db_path: str | Path) -> list[tuple[int, set[str]]]:
    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT id, feature_tokens FROM functions").fetchall()
    conn.close()
    return [(fid, set(json.loads(ft or "[]"))) for fid, ft in rows]


def build_index(
    db_path: str | Path = DEFAULT_DB,
    *,
    idf_path: str | Path = DEFAULT_IDF,
    index_path: str | Path = DEFAULT_INDEX,
    idf_formula: str = "raw_log",
) -> dict:
    """计算 IDF + 建立 SimHash 分段索引并落盘（持久化 hash_backend 与 idf_sha256 防止跨后端误用）。"""
    items = _load_tokens(db_path)
    logger.info("functions.db 共 {} 个函数", len(items))

    if idf_formula == "bm25_log1p":
        idf, default_weight = compute_bm25_idf([ts for _, ts in items])
    elif idf_formula == "raw_log":
        idf, default_weight = compute_idf([ts for _, ts in items])
    else:
        raise ValueError(f"Unknown idf_formula: {idf_formula!r}")

    backend = get_hash_backend()
    idf_sha = _idf_digest(idf, default_weight, idf_formula)
    Path(idf_path).parent.mkdir(parents=True, exist_ok=True)
    Path(idf_path).write_text(
        json.dumps(
            {
                "n": len(items),
                "default_weight": default_weight,
                "idf": idf,
                "idf_formula": idf_formula,
                "idf_sha256": idf_sha,
                "hash_backend": backend,
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    logger.info("IDF 权重表写入 {}（{} 个 token）", idf_path, len(idf))

    hasher = SimHasher(idf, default_weight)
    index = SegmentedIndex()
    for fid, tokens in items:
        fp, _ = hasher.compute(sorted(tokens))
        index.add(fid, fp)
    index.metadata = {
        "kind": "feature_simhash",
        "version": 2,
        "hash_backend": backend,
        "token_order": "sorted_utf8",
        "idf_formula": idf_formula,
        "idf_sha256": idf_sha,
        "db_signature": db_mapping_signature(db_path) if db_mapping_signature is not None else None,
    }
    index.save(index_path)
    logger.info("SimHash 索引写入 {}（{} 个指纹）", index_path, len(index))

    return {
        "functions": len(items),
        "tokens": len(idf),
        "index_path": str(index_path),
        "idf_path": str(idf_path),
        "hash_backend": backend,
        "idf_formula": idf_formula,
    }


def load_hasher(idf_path: str | Path = DEFAULT_IDF) -> SimHasher:
    data = json.loads(Path(idf_path).read_text(encoding="utf-8"))
    return SimHasher(data["idf"], data.get("default_weight", 1.0))


class SimHashQuery:
    """加载 idf + 索引，提供 query(tokens) -> set[func_id]（强制校验 hash_backend 与代际签名）。"""

    def __init__(self, idf_path: str | Path = DEFAULT_IDF, index_path: str | Path = DEFAULT_INDEX, *,
                 relax: bool = True, db_path: str | Path | None = None,
                 db_signature: dict | None = None):
        idf_data = json.loads(Path(idf_path).read_text(encoding="utf-8"))
        idf_map = idf_data["idf"]
        default_w = idf_data.get("default_weight", 1.0)
        idf_formula = str(idf_data.get("idf_formula") or "raw_log")
        self.hasher = SimHasher(idf_map, default_w)
        self.index = SegmentedIndex.load(index_path)
        cur_backend = get_hash_backend()
        # Infer missing backend metadata independently for BOTH index and IDF artifacts as legacy `"xxh64"`
        # (matching `simhash.get_hash_backend()`), so a metadata-free legacy xxHash index is neither falsely
        # rejected under xxHash nor silently accepted when paired with a BLAKE2b-tagged IDF file!
        idx_backend = self.index.metadata.get("hash_backend") or "xxh64"
        idf_backend = idf_data.get("hash_backend") or "xxh64"
        if idx_backend != cur_backend or idf_backend != cur_backend or idx_backend != idf_backend:
            raise ValueError(
                f"SimHash 哈希后端不兼容：索引后端=`{idx_backend}`，IDF 后端=`{idf_backend}`，"
                f"当前运行环境=`{cur_backend}`，拒绝静默错配查询（请安装对应后端或重建索引）"
            )
        # Recompute SHA-256 directly over the loaded IDF weights payload to detect any payload tampering/drift!
        actual_idf_sha = _idf_digest(idf_map, default_w, idf_formula)
        idx_idf_sha = self.index.metadata.get("idf_sha256")
        file_idf_sha = idf_data.get("idf_sha256")
        if file_idf_sha and file_idf_sha != actual_idf_sha:
            raise ValueError("IDF 文件内容与文件头 idf_sha256 摘要不匹配（疑似权重被篡改或损坏）")
        if idx_idf_sha and idx_idf_sha != actual_idf_sha:
            raise ValueError("SimHash 索引记录的 idf_sha256 与实际加载的 IDF 权重内容摘要不一致，请重建索引")
        if db_path is not None:
            expected = self.index.metadata.get("db_signature")
            if db_signature is not None:
                current = db_signature
            elif db_mapping_signature is not None:
                current = db_mapping_signature(db_path)
            else:
                raise RuntimeError("校验 db_path 代际签名需要显式传入 db_signature 或安装 comparison 依赖")
            if not expected or expected != current:
                raise ValueError("特征 SimHash 索引与 functions.db 不同代，请重建历史库")
        self.relax = relax

    def query(self, tokens: list[str]) -> set[int]:
        fp, bit_abs = self.hasher.compute(tokens)
        return self.index.query(fp, bit_abs, relax=self.relax)
