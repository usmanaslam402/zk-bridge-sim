"""Two-chain message bridge simulation.

The source chain batches outgoing transfers into a Merkle tree and commits the root.
A validator quorum signs each root. The destination chain accepts a transfer only if it
comes with a Merkle proof against a root that has enough valid signatures, and it
rejects replays. Signatures are HMAC-based stand-ins so the demo has no dependencies;
a real bridge would use public-key signatures or validity proofs.
"""
import hashlib
import hmac
import json
from dataclasses import dataclass

from .merkle import MerkleTree, verify


@dataclass(frozen=True)
class Transfer:
    nonce: int
    sender: str
    recipient: str
    amount: int
    token: str

    def encode(self) -> bytes:
        return json.dumps(self.__dict__, sort_keys=True).encode()


def sign(secret: bytes, root: bytes) -> bytes:
    return hmac.new(secret, root, hashlib.sha256).digest()


class SourceChain:
    def __init__(self, balances: dict[str, int]):
        self.balances = dict(balances)
        self.pending: list[Transfer] = []
        self.nonce = 0
        self.batches: list[tuple[bytes, list[Transfer], MerkleTree]] = []

    def lock(self, sender: str, recipient: str, amount: int, token: str = "TKN") -> Transfer:
        if amount <= 0 or self.balances.get(sender, 0) < amount:
            raise ValueError("insufficient balance")
        self.balances[sender] -= amount
        t = Transfer(self.nonce, sender, recipient, amount, token)
        self.nonce += 1
        self.pending.append(t)
        return t

    def commit_batch(self) -> int:
        if not self.pending:
            raise ValueError("nothing to commit")
        tree = MerkleTree([t.encode() for t in self.pending])
        self.batches.append((tree.root, self.pending, tree))
        self.pending = []
        return len(self.batches) - 1

    def proof_for(self, batch: int, transfer: Transfer):
        root, transfers, tree = self.batches[batch]
        return root, tree.proof(transfers.index(transfer))


class DestinationChain:
    def __init__(self, validator_keys: dict[str, bytes], threshold: int):
        self.keys = validator_keys
        self.threshold = threshold
        self.trusted_roots: set[bytes] = set()
        self.claimed: set[tuple[bytes, int]] = set()
        self.minted: dict[str, int] = {}

    def submit_root(self, root: bytes, signatures: dict[str, bytes]) -> None:
        valid = sum(
            1 for v, s in signatures.items()
            if v in self.keys and hmac.compare_digest(s, sign(self.keys[v], root))
        )
        if valid < self.threshold:
            raise PermissionError(f"only {valid} valid signatures, need {self.threshold}")
        self.trusted_roots.add(root)

    def claim(self, root: bytes, transfer: Transfer, proof) -> None:
        if root not in self.trusted_roots:
            raise PermissionError("unknown or unattested root")
        if (root, transfer.nonce) in self.claimed:
            raise ValueError("transfer already claimed")
        if not verify(root, transfer.encode(), proof):
            raise ValueError("invalid inclusion proof")
        self.claimed.add((root, transfer.nonce))
        self.minted[transfer.recipient] = self.minted.get(transfer.recipient, 0) + transfer.amount
