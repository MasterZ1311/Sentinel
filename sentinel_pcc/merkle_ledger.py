"""RFC 9162-style Merkle Transparency Log for Sentinel-PCC.

Implements:
- Domain-separated SHA-256 leaf (0x00 || data) and internal node (0x01 || left || right) hashing
- Append-only log with O(log N) cached complete-subtree hashes
- MerkleLeafReceipt on append()
- Signed Tree Heads (HMAC-SHA256) with constant-time verification
- O(log N) Merkle inclusion proofs & verification
- O(log N) Merkle consistency proofs & verification for append-only audits
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_HASH = hashlib.sha256(b"").digest()


def _largest_power_of_two_less_than(n: int) -> int:
    """Return the largest power of two strictly less than n (requires n >= 2)."""
    if n < 2:
        raise ValueError(f"Expected n >= 2, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


def _to_bytes(data: bytes | str) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"Expected bytes or str, got {type(data).__name__}")


def hash_leaf(data: bytes | str) -> bytes:
    """Compute RFC 9162 domain-separated leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(LEAF_PREFIX + _to_bytes(data)).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Compute RFC 9162 domain-separated internal node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


@dataclass(frozen=True)
class MerkleLeafReceipt:
    """Receipt returned when an entry is appended to the Merkle log."""

    index: int
    leaf_hash: str
    tree_size: int
    root_hash: str
    timestamp: float


@dataclass(frozen=True)
class SignedTreeHead:
    """HMAC-SHA256 authenticated commitment to the log state at a given tree_size."""

    tree_size: int
    root_hash: str
    timestamp: float
    signature: str


@dataclass(frozen=True)
class InclusionProof:
    """RFC 9162 Merkle audit path proving a leaf is included in a tree of size tree_size."""

    index: int
    tree_size: int
    leaf_hash: str
    audit_path: tuple[str, ...]


@dataclass(frozen=True)
class ConsistencyProof:
    """RFC 9162 consistency proof showing tree[0:first_size] is a prefix of tree[0:second_size]."""

    first_size: int
    second_size: int
    proof_path: tuple[str, ...]


def _sth_payload(tree_size: int, root_hash_hex: str, timestamp: float) -> bytes:
    return f"{tree_size}:{root_hash_hex}:{timestamp:.6f}".encode("utf-8")


def sign_tree_head(
    tree_size: int,
    root_hash_hex: str,
    hmac_secret: bytes | str,
    timestamp: float | None = None,
) -> SignedTreeHead:
    """Create an HMAC-SHA256 SignedTreeHead for the given tree state."""
    ts = time.time() if timestamp is None else float(timestamp)
    secret = _to_bytes(hmac_secret)
    if not secret:
        raise ValueError("hmac_secret must not be empty")
    payload = _sth_payload(tree_size, root_hash_hex, ts)
    sig = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return SignedTreeHead(
        tree_size=tree_size,
        root_hash=root_hash_hex,
        timestamp=ts,
        signature=sig,
    )


def verify_signed_tree_head(sth: SignedTreeHead, hmac_secret: bytes | str) -> bool:
    """Verify a SignedTreeHead using constant-time HMAC-SHA256 comparison."""
    secret = _to_bytes(hmac_secret)
    if not secret:
        return False
    payload = _sth_payload(sth.tree_size, sth.root_hash, sth.timestamp)
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sth.signature)


def verify_inclusion_proof(
    leaf_data: bytes | str,
    index: int,
    proof: InclusionProof | Sequence[str],
    expected_root: str,
    tree_size: int | None = None,
) -> bool:
    """Verify an RFC 9162 Merkle inclusion proof in O(log N) time.

    Accepts either an ``InclusionProof`` object or a raw sequence of hex sibling
    hashes together with ``tree_size``.
    """
    if isinstance(proof, InclusionProof):
        if tree_size is None:
            tree_size = proof.tree_size
        elif tree_size != proof.tree_size:
            return False
        if index != proof.index:
            return False
        audit_path = proof.audit_path
    else:
        if tree_size is None:
            raise ValueError("tree_size is required when proof is a sequence of hashes")
        audit_path = tuple(proof)

    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False

    try:
        expected_root_bytes = bytes.fromhex(expected_root)
        path_bytes = [bytes.fromhex(h) for h in audit_path]
    except ValueError:
        return False

    if len(expected_root_bytes) != 32 or any(len(p) != 32 for p in path_bytes):
        return False

    fn = index
    sn = tree_size - 1
    current = hash_leaf(leaf_data)

    for sibling in path_bytes:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            current = hash_node(sibling, current)
            if (fn & 1) == 0:
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
        else:
            current = hash_node(current, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(current, expected_root_bytes)


def verify_consistency_proof(
    first_size: int,
    first_root: str,
    second_size: int,
    second_root: str,
    proof: ConsistencyProof | Sequence[str],
) -> bool:
    """Verify an RFC 9162 consistency proof for append-only log audits.

    Proves that the tree of size ``first_size`` with root ``first_root`` is an
    exact prefix of the tree of size ``second_size`` with root ``second_root``.
    """
    if isinstance(proof, ConsistencyProof):
        if proof.first_size != first_size or proof.second_size != second_size:
            return False
        path_hex = proof.proof_path
    else:
        path_hex = tuple(proof)

    if first_size < 0 or second_size < 0 or first_size > second_size:
        return False

    try:
        first_root_bytes = bytes.fromhex(first_root)
        second_root_bytes = bytes.fromhex(second_root)
        path_bytes = [bytes.fromhex(h) for h in path_hex]
    except ValueError:
        return False

    if (
        len(first_root_bytes) != 32
        or len(second_root_bytes) != 32
        or any(len(p) != 32 for p in path_bytes)
    ):
        return False

    if first_size == 0:
        return hmac.compare_digest(first_root_bytes, EMPTY_HASH) and len(path_bytes) == 0

    if first_size == second_size:
        return hmac.compare_digest(first_root_bytes, second_root_bytes) and len(path_bytes) == 0

    if not path_bytes:
        return False

    # RFC 9162 Section 2.1.4.2
    idx = 0
    if _is_power_of_two(first_size):
        fr = first_root_bytes
        sr = first_root_bytes
    else:
        fr = path_bytes[0]
        sr = path_bytes[0]
        idx = 1

    fn = first_size - 1
    sn = second_size - 1

    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    for c in path_bytes[idx:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = hash_node(c, fr)
            sr = hash_node(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hash_node(sr, c)
        fn >>= 1
        sn >>= 1

    return (
        sn == 0
        and hmac.compare_digest(fr, first_root_bytes)
        and hmac.compare_digest(sr, second_root_bytes)
    )


def _is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


class MerkleLedger:
    """Append-only RFC 9162-style Merkle transparency log.

    Caches complete power-of-two subtrees keyed by (level, node_index) so
    append(), root_hash(), inclusion_proof(), and consistency_proof() operate in
    O(log N) time.
    """

    def __init__(self) -> None:
        self._levels: list[list[bytes]] = []
        self._timestamps: list[float] = []

    @property
    def size(self) -> int:
        return len(self._levels[0]) if self._levels else 0

    def __len__(self) -> int:
        return self.size

    def append(self, data: bytes | str, timestamp: float | None = None) -> MerkleLeafReceipt:
        """Append an entry and return its MerkleLeafReceipt."""
        leaf = hash_leaf(data)
        ts = time.time() if timestamp is None else float(timestamp)
        if not self._levels:
            self._levels.append([])
        index = len(self._levels[0])
        self._levels[0].append(leaf)
        self._timestamps.append(ts)

        # Promote completed sibling pairs up the complete-subtree pyramid
        level = 0
        while True:
            nodes = self._levels[level]
            if len(nodes) % 2 == 0:
                parent = hash_node(nodes[-2], nodes[-1])
                level += 1
                if level == len(self._levels):
                    self._levels.append([])
                self._levels[level].append(parent)
            else:
                break

        tree_size = index + 1
        root = self._mth(0, tree_size).hex()
        return MerkleLeafReceipt(
            index=index,
            leaf_hash=leaf.hex(),
            tree_size=tree_size,
            root_hash=root,
            timestamp=ts,
        )

    def _mth(self, start: int, end: int) -> bytes:
        """Compute Merkle Tree Hash for slice [start, end) using cached subtrees."""
        length = end - start
        if length == 0:
            return EMPTY_HASH
        if length == 1:
            return self._levels[0][start]
        # Fast path for aligned power-of-two complete subtrees
        if _is_power_of_two(length) and (start % length == 0):
            level = length.bit_length() - 1
            return self._levels[level][start // length]
        k = _largest_power_of_two_less_than(length)
        return hash_node(self._mth(start, start + k), self._mth(start + k, end))

    def root_hash(self, tree_size: int | None = None) -> str:
        """Return the hex SHA-256 Merkle root hash for the given tree_size (default: current)."""
        n = self.size if tree_size is None else tree_size
        if n < 0 or n > self.size:
            raise ValueError(f"tree_size {n} out of range [0, {self.size}]")
        return self._mth(0, n).hex()

    def signed_tree_head(
        self,
        hmac_secret: bytes | str,
        tree_size: int | None = None,
        timestamp: float | None = None,
    ) -> SignedTreeHead:
        """Return an HMAC-SHA256 SignedTreeHead for the given tree_size."""
        n = self.size if tree_size is None else tree_size
        root = self.root_hash(n)
        return sign_tree_head(n, root, hmac_secret, timestamp=timestamp)

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> InclusionProof:
        """Generate an O(log N) RFC 9162 inclusion proof for leaf at ``index``."""
        n = self.size if tree_size is None else tree_size
        if n <= 0 or n > self.size:
            raise ValueError(f"tree_size {n} out of range [1, {self.size}]")
        if index < 0 or index >= n:
            raise IndexError(f"leaf index {index} out of range [0, {n})")

        path: list[bytes] = []
        self._build_inclusion_path(index, 0, n, path)
        return InclusionProof(
            index=index,
            tree_size=n,
            leaf_hash=self._levels[0][index].hex(),
            audit_path=tuple(h.hex() for h in path),
        )

    def _build_inclusion_path(self, index: int, start: int, end: int, path: list[bytes]) -> None:
        length = end - start
        if length == 1:
            return
        k = _largest_power_of_two_less_than(length)
        if index < k:
            self._build_inclusion_path(index, start, start + k, path)
            path.append(self._mth(start + k, end))
        else:
            self._build_inclusion_path(index - k, start + k, end, path)
            path.append(self._mth(start, start + k))

    def consistency_proof(
        self,
        first_size: int,
        second_size: int | None = None,
    ) -> ConsistencyProof:
        """Generate an O(log N) RFC 9162 consistency proof between two tree sizes."""
        n = self.size if second_size is None else second_size
        if first_size < 0 or n < 0 or first_size > n or n > self.size:
            raise ValueError(
                f"Invalid consistency sizes: first_size={first_size}, second_size={n}, log_size={self.size}"
            )
        if first_size == 0 or first_size == n:
            return ConsistencyProof(first_size=first_size, second_size=n, proof_path=())

        path: list[bytes] = []
        self._build_subproof(first_size, 0, n, True, path)
        return ConsistencyProof(
            first_size=first_size,
            second_size=n,
            proof_path=tuple(h.hex() for h in path),
        )

    def _build_subproof(
        self,
        m: int,
        start: int,
        end: int,
        complete: bool,
        path: list[bytes],
    ) -> None:
        length = end - start
        if m == length:
            if not complete:
                path.append(self._mth(start, end))
            return
        k = _largest_power_of_two_less_than(length)
        if m <= k:
            self._build_subproof(m, start, start + k, complete, path)
            path.append(self._mth(start + k, end))
        else:
            self._build_subproof(m - k, start + k, end, False, path)
            path.append(self._mth(start, start + k))
