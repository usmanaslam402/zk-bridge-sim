import pytest

from zkbridge import DestinationChain, MerkleTree, SourceChain, sign, verify

KEYS = {f"v{i}": f"secret-{i}".encode() for i in range(4)}


def sigs(root, who):
    return {v: sign(KEYS[v], root) for v in who}


def world():
    src = SourceChain({"alice": 100, "bob": 50})
    dst = DestinationChain(KEYS, threshold=3)
    return src, dst


def test_every_leaf_has_a_valid_proof_for_odd_and_even_sizes():
    for n in (1, 2, 3, 5, 8, 13):
        data = [f"tx{i}".encode() for i in range(n)]
        tree = MerkleTree(data)
        for i, d in enumerate(data):
            assert verify(tree.root, d, tree.proof(i))


def test_proof_fails_for_wrong_data_or_root():
    tree = MerkleTree([b"a", b"b", b"c"])
    assert not verify(tree.root, b"x", tree.proof(0))
    assert not verify(MerkleTree([b"z"]).root, b"a", tree.proof(0))


def test_happy_path_transfer():
    src, dst = world()
    t = src.lock("alice", "carol", 40)
    b = src.commit_batch()
    root, proof = src.proof_for(b, t)
    dst.submit_root(root, sigs(root, ["v0", "v1", "v2"]))
    dst.claim(root, t, proof)
    assert dst.minted["carol"] == 40
    assert src.balances["alice"] == 60


def test_root_needs_quorum_of_valid_signatures():
    src, dst = world()
    src.lock("alice", "carol", 1)
    root, *_ = src.batches[src.commit_batch()]
    with pytest.raises(PermissionError):
        dst.submit_root(root, sigs(root, ["v0", "v1"]))
    forged = sigs(root, ["v0", "v1"])
    forged["v2"] = b"\x00" * 32
    with pytest.raises(PermissionError):
        dst.submit_root(root, forged)


def test_replay_is_rejected():
    src, dst = world()
    t = src.lock("alice", "carol", 10)
    root, proof = src.proof_for(src.commit_batch(), t)
    dst.submit_root(root, sigs(root, KEYS))
    dst.claim(root, t, proof)
    with pytest.raises(ValueError, match="already claimed"):
        dst.claim(root, t, proof)


def test_tampered_amount_fails_inclusion():
    from zkbridge import Transfer
    src, dst = world()
    t = src.lock("alice", "carol", 10)
    root, proof = src.proof_for(src.commit_batch(), t)
    dst.submit_root(root, sigs(root, KEYS))
    fake = Transfer(t.nonce, t.sender, t.recipient, 10_000, t.token)
    with pytest.raises(ValueError, match="invalid inclusion proof"):
        dst.claim(root, fake, proof)


def test_unattested_root_is_rejected_and_overdraft_blocked():
    src, dst = world()
    t = src.lock("bob", "dan", 5)
    root, proof = src.proof_for(src.commit_batch(), t)
    with pytest.raises(PermissionError):
        dst.claim(root, t, proof)
    with pytest.raises(ValueError):
        src.lock("bob", "dan", 1000)
