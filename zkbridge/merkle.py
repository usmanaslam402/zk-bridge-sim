"""Binary Merkle tree with inclusion proofs (SHA-256, domain-separated leaves and nodes)."""
import hashlib


def _h(prefix: bytes, *parts: bytes) -> bytes:
    return hashlib.sha256(prefix + b"".join(parts)).digest()


def leaf_hash(data: bytes) -> bytes:
    return _h(b"\x00", data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01", left, right)


class MerkleTree:
    def __init__(self, leaves: list[bytes]):
        if not leaves:
            raise ValueError("tree needs at least one leaf")
        self.levels = [[leaf_hash(x) for x in leaves]]
        while len(self.levels[-1]) > 1:
            cur = self.levels[-1]
            if len(cur) % 2:
                cur = cur + [cur[-1]]  # duplicate the last node on odd levels
            self.levels.append([node_hash(cur[i], cur[i + 1]) for i in range(0, len(cur), 2)])

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def proof(self, index: int) -> list[tuple[bytes, str]]:
        if not 0 <= index < len(self.levels[0]):
            raise IndexError("leaf index out of range")
        path = []
        for level in self.levels[:-1]:
            padded = level + [level[-1]] if len(level) % 2 else level
            sibling = index ^ 1
            path.append((padded[sibling], "right" if sibling > index else "left"))
            index //= 2
        return path


def verify(root: bytes, data: bytes, proof: list[tuple[bytes, str]]) -> bool:
    cur = leaf_hash(data)
    for sibling, side in proof:
        cur = node_hash(cur, sibling) if side == "right" else node_hash(sibling, cur)
    return cur == root
