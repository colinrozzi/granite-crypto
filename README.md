# granite-crypto

Cryptographic computation written in Granite: sha256, hmac, ed25519 (sign/verify math), x25519, p256. Each algorithm is checked against its official test vectors.

Computation only: no host calls and no secrets. Keys, randomness, signing with held keys and sealing live in Theater's key handler, because Theater records every host call (randomness included) on the actor's chain. See doc/wisp-packages.
