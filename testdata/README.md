Known-answer vectors for crypto-envelope, as JSON arrays with hex fields. They
were computed independently of this module's code, which must reproduce them
byte for byte. All seeds, keys and nonces are counting bytes (00 01 02 ...),
for tests only.

- `wrap-v1.json`: AES-256-GCM sealing with a given nonce. `Sealed` is
  `Nonce || ciphertext || tag`, computed with Python's `cryptography` 51.0.1
  (`AESGCM`). The first vector has the shape of a wrapped k_eph (AAD
  "apocm/keph/v1" || rid); the second has an empty plaintext and AAD.
- `kem-v1.json`: per-item encryption with ML-KEM-1024. `Seed` is a key file
  and `Random` the 32-byte encapsulation randomness. `SharedKey` and `C0` come
  from Go's `crypto/mlkem/mlkemtest.Encapsulate1024`, the only API that takes
  fixed encapsulation randomness; Python's `cryptography` (OpenSSL) rebuilt
  the key from `Seed` and decapsulated `C0` to the same `SharedKey`.
  `KMsg || Nonce` is HKDF-SHA3-256(ikm = SharedKey, no salt, no info), 44
  bytes, and `CT` is AES-256-GCM under them with `AAD`; Python computed both.
  The first vector has a short plaintext, the second a full 2048-byte padded
  block.
- `keyfile-v1.json`: key files and the SHA3-256 hash of the encapsulation key
  each one holds, computed with Python's `cryptography` from the seed.

The vectors are fixed. Do not regenerate them from this module's code: a test
that fails against them means the code now computes something else.
