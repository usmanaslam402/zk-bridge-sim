# zk-bridge-sim

A small simulation of how a cross-chain token bridge proves that a transfer really happened on another chain. It runs two in-memory chains and shows the checks a destination chain must make before it releases funds.

## The flow

1. A user locks tokens on the source chain. The transfer gets a nonce and joins a pending batch.
2. The source chain commits the batch as a Merkle root.
3. A set of validators each sign the root. The destination chain accepts the root once it has a threshold number of valid signatures.
4. Anyone can then submit a transfer together with its Merkle proof. The destination chain checks the proof against a trusted root, rejects a transfer it has already paid out, and credits the recipient.

Changing a single field of a transfer changes its hash, so a forged amount fails the proof check. Reusing a proof fails the replay check.

## What this is not

The name nods at zero-knowledge bridges, but this project does not use zero-knowledge proofs. Validator signatures are HMAC stand-ins and the trust model is a signing committee. A real design would swap step 3 for a validity proof or a light-client check. The Merkle tree and the replay protection carry over unchanged.

## Run it

```
pip install pytest
pytest
```

## License

MIT
