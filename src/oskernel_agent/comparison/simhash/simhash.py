"""64 位加权 SimHash 生成与汉明距离（支持 xxHash 与纯标准库 BLAKE2b 显式后端隔离）。"""

from __future__ import annotations

import hashlib

try:
    import xxhash  # type: ignore[import-not-found]
    HASH_BACKEND = "xxh64"
except ImportError:
    xxhash = None
    HASH_BACKEND = "blake2b_64"

BITS = 64


def get_hash_backend() -> str:
    """Return active 64-bit token hash backend (`xxh64` or pure-stdlib `blake2b_64`)."""
    return HASH_BACKEND


def token_hash(token: str, *, backend: str | None = None) -> int:
    """token 的 64 位哈希（显式区分 xxh64 与 blake2b_64 防止跨后端静默失配）。"""
    eff_backend = backend or HASH_BACKEND
    raw = token.encode("utf-8")
    if eff_backend == "xxh64":
        if xxhash is None:
            raise RuntimeError("xxhash backend requested but `xxhash` package is not installed")
        # xxhash 4.x no longer implicitly encodes str inputs. Always pass UTF-8 bytes.
        return xxhash.xxh64_intdigest(raw)
    if eff_backend == "blake2b_64":
        return int.from_bytes(hashlib.blake2b(raw, digest_size=8).digest(), "little")
    raise ValueError(f"Unknown SimHash token hash backend: {eff_backend!r}")


def hamming(a: int, b: int) -> int:
    """两个 64 位指纹的汉明距离。"""
    return ((a ^ b) & ((1 << BITS) - 1)).bit_count()


class SimHasher:
    """按 IDF 权重生成 64 位 SimHash 指纹。

    weights: token -> 权重；default_weight 用于库中未见过的 token。
    """

    def __init__(self, weights: dict[str, float], default_weight: float = 1.0):
        self.weights = weights
        self.default_weight = default_weight

    def compute(self, tokens: list[str]) -> tuple[int, list[int]]:
        """返回 (fingerprint, bit_abs)。

        bit_abs[i] 是第 i 位累加浮点值的绝对值，量化为 uint8（0-255），
        供分段查询时做比特松弛（翻转累加绝对值最小、即最“不确定”的位）。
        """
        acc = [0.0] * BITS
        for t in sorted(set(tokens)):  # 特征按集合并按确定性 UTF-8 顺序累加（跨 PYTHONHASHSEED 一致）
            w = self.weights.get(t, self.default_weight)
            if w <= 0:
                continue
            h = token_hash(t)
            for i in range(BITS):
                if (h >> i) & 1:
                    acc[i] += w
                else:
                    acc[i] -= w

        fingerprint = 0
        bit_abs = [0] * BITS
        for i in range(BITS):
            if acc[i] > 0:
                fingerprint |= 1 << i
            a = abs(acc[i])
            bit_abs[i] = 255 if a >= 255 else int(round(a))
        return fingerprint, bit_abs
