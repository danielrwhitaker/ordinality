# 3. Profiles, keys and signatures (DRAFT)

> **Status: DRAFT.** Not frozen until M8. Source of truth:
> `crates/pqvcs-kernel-primitives/src/crypto/keys.rs`, `sign.rs`, `backend.rs`.

## 3.1 Profiles

A profile is the signature policy a signed payload declares. A verifier is
configured for one profile and accepts only payloads that declare it
(Req. 7.5, 7.6).

| Profile | Profile ID (ASCII) | Length | Hex | Algorithms |
| --- | --- | --- | --- | --- |
| Default | `pqvcs-profile-default-v1` | 24 | `70717663732d70726f66696c652d64656661756c742d7631` | the two composite algorithms |
| Strict | `pqvcs-profile-strict-v1` | 23 | `70717663732d70726f66696c652d7374726963742d7631` | ML-DSA-87 only |

## 3.2 Signature algorithm IDs

| Algorithm ID (ASCII) | Length | Profile | Construction |
| --- | --- | --- | --- |
| `id-MLDSA87-ECDSA-P384-SHA512` | 28 | Default | RFC 10073 composite, OID 1.3.6.1.5.5.7.6.49. ML-DSA context = the RFC label. |
| `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512` | 39 | Default | The same construction with an **empty** ML-DSA context. Not RFC 10073 compatible, so it has its own ID. |
| `ML-DSA-87` | 9 | Strict | Pure ML-DSA-87 (FIPS 204), empty context |

IDs are compared as exact bytes. Any other value is unknown and MUST be
rejected wherever an algorithm ID is read.

Component algorithm IDs, used only inside component Key_IDs (3.5):

| Component ID (ASCII) | Component |
| --- | --- |
| `ML-DSA-87` | the ML-DSA-87 public key |
| `ECDSA-P384` | the ECDSA P-384 public key |

`ECDSA-P384` is never a signature algorithm on its own: ECDSA alone is not a
profile.

The interim ID exists because some builds (the `aws-lc-rs` backend, and
upstream FIPS modules that ignore ML-DSA context strings) cannot sign with a
context; Ordinality does not ship a FIPS-validated build. Such a build MUST tag
its composite signatures with the interim ID and MUST NOT tag them with the RFC
ID (Req. 6.5, 6.6). Verifiers accept the interim ID indefinitely. A verifier
that cannot verify ML-DSA with a context MUST reject every RFC-ID signature
(fail closed); it MUST NOT try the empty context instead.

## 3.3 Public key encodings

| Key bound to | Encoding | Length |
| --- | --- | --- |
| `ML-DSA-87` (strict) | the FIPS 204 ML-DSA-87 public key | 2,592 |
| either composite ID | ML-DSA-87 public key, then the ECDSA P-384 public point uncompressed: `0x04 \|\| x (48) \|\| y (48)`, as RFC 10073 encodes `mldsaPK \|\| tradPK` (Req. 5.5) | 2,592 + 97 = 2,689 |

A decoder MUST check:

- a strict key is exactly 2,592 bytes;
- a composite key is exactly 2,689 bytes, and byte 2,592 (the first ECDSA
  byte) is `0x04`;
- the ECDSA point `(x, y)` is a point on P-384: `x` and `y`, read as
  big-endian integers, are both less than the field prime `p`, and
  `y² = x³ − 3x + b (mod p)` (Req. 5.11; added after M1, Dec 6, 2026). The
  point at infinity has no `0x04` form, so it is excluded by the prefix.

A key that fails any check is malformed, so a record carrying it does not
decode (`InvalidValue`). Every verifier therefore accepts and rejects the
same records whether or not its library validates points on import.

The kernel does not check that the ML-DSA key is well formed beyond its
length. Such a key fails signature verification later.

## 3.4 Typed public keys

A public key carried inside a record is a **Typed_Public_Key** (Req. 5.9):

| # | Field | Encoding |
| --- | --- | --- |
| 1 | algorithm ID | `bytes`: one of the three IDs in 3.2 |
| 2 | key | `bytes`: the encoding from 3.3 for that algorithm |

The decoder rebuilds the key with exactly the binding field 1 names. It MUST
NOT try another binding. An unknown algorithm ID, or a key of the wrong length
or form for it, is `InvalidValue` (Req. 5.10).

Where a key is optional (only the identity record), absence is **two** empty
byte strings, `00000000 00000000`. If either is non-empty, both are decoded as
a Typed_Public_Key and must be valid.

Each record that carries a typed key adds its own rules (the key's Key_ID
must match a field, and its profile must match the header). See the record
sections in [04-signed-records.md](04-signed-records.md) and the certificate
in [05-logs.md](05-logs.md#56-log-key-certificate).

## 3.5 Key_IDs

A Key_ID is always 48 bytes of SHA-384, whatever hash the repository uses
(Req. 5.3, 5.4). `enc(x)` is the 4-byte length prefix and the bytes.

| Key_ID | Input to SHA-384 |
| --- | --- |
| component | `enc(component ID) \|\| enc(component public key)` |
| composite | `enc(bound composite algorithm ID) \|\| enc(ML-DSA-87 key) \|\| enc(ECDSA point)` |
| strict key | the strict key's ML-DSA-87 component Key_ID |

- The composite Key_ID includes the algorithm the key is bound to, so the same
  key bytes under the RFC ID and under the interim ID have different Key_IDs.
- A key's **component Key_IDs** are, in order: the ML-DSA-87 component Key_ID,
  then (composite only) the ECDSA P-384 component Key_ID. Signed headers carry
  these (see [4.1](04-signed-records.md#41-signed-header)).
- A strict key has one component Key_ID, which is also its Key_ID.

Vector: `vectors/keys/key-ids.txt`, built from the RFC 10073 Appendix E keys.

### Worked example: Key_IDs of the Appendix E keys

Strict key (`strict` case): the 2,592-byte key `983e14eb...` gives

```text
SHA-384( 00 00 00 09  "ML-DSA-87"
         00 00 0a 20  <2,592 key bytes> )
  = 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394
```

Composite key bound to the RFC ID (`composite-rfc-bound` case), ML-DSA part
`549de643...`, ECDSA point `04f2cf94...`:

```text
ML-DSA component:  SHA-384( 00000009 "ML-DSA-87"  00000a20 <ML-DSA key> )
                 = f543aeaa57147b71518d01f3d65e15fee281b7b63634146c97dbe15f5d4258828a15c5131fcc075bdc6faba8b4b42f01
ECDSA component:   SHA-384( 0000000a "ECDSA-P384" 00000061 <97-byte point> )
                 = ae1943125a2ff6710ff3585293c8ff91e7ea0011b5e7557279c1c4b0de0bade966fc6dd157664d3ba565c1b90ee67679
composite:         SHA-384( 0000001c "id-MLDSA87-ECDSA-P384-SHA512"
                            00000a20 <ML-DSA key> 00000061 <97-byte point> )
                 = 102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6
```

The same bytes bound to the interim ID (`composite-interim-bound`) have the
same component Key_IDs and the composite Key_ID
`312f31f4db571bb4e9578e8c34b50901e755f8fe033946cdd882462bb9011f175f66ea22ae5adb51a0b17afbeee08a24`.

## 3.6 One key, one algorithm

RFC 10073 section 3.1 forbids reusing component keys across composite
algorithms, and the RFC and interim algorithms count as different (their
ML-DSA context differs). So (Req. 5.7, 5.8):

- A composite key is bound to exactly one composite algorithm when it is
  generated, and that binding is part of its Key_ID.
- A signer MUST refuse to sign under any other algorithm.
- A verifier MUST reject a signature whose algorithm is not the one the key is
  bound to (`AlgorithmMismatch`).
- Moving from the interim to the RFC algorithm means rotating to new keys.

Nothing in the format can detect two records that bind the same key bytes
under different algorithms. The golden vectors do this on purpose (the
Appendix E keys appear under both composite bindings, and the composite
key's ML-DSA half appears as a strict key in `delegation.txt`) to show the
Key_IDs differ. Real keys MUST NOT be reused this way.

## 3.7 Composite signatures (RFC 10073)

For both composite algorithm IDs, with `payload` the bytes being signed
(Req. 6.1 to 6.3; RFC 10073 sections 3.2 and 3.3):

```text
PREFIX = "CompositeAlgorithmSignatures2025"           32 bytes
LABEL  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"          33 bytes
M'     = PREFIX || LABEL || 0x00 || SHA-512(payload)  130 bytes
         (0x00 is the length of the empty application context; M1 never
          uses a non-empty application context)

mldsa_sig = ML-DSA-87.Sign(mldsa_sk, M', ctx = LABEL)  for id-MLDSA87-ECDSA-P384-SHA512
          = ML-DSA-87.Sign(mldsa_sk, M', ctx = "")     for pqvcs-interim-MLDSA87-ECDSA-P384-SHA512
ecdsa_sig = ECDSA-P384 with SHA-384 over M', DER-encoded

signature = mldsa_sig || ecdsa_sig
```

ML-DSA here is pure ML-DSA (FIPS 204 `ML-DSA.Sign`, not HashML-DSA). It is
randomized, so signing the same payload twice gives different bytes.

Signature layout:

| Offset | Length | Content |
| --- | --- | --- |
| 0 | 4,627 | ML-DSA-87 signature |
| 4,627 | 1 to 104 | ECDSA P-384 signature, strict DER (3.8) |

Total length 4,628 to 4,731 bytes. Most honest signatures have a 102 to
104-byte DER half; it is shorter when `r` or `s` starts with zero bytes.

### Worked example: `M'` for a payload

Take the `org-admin` approval payload in `vectors/records/approval.txt`. Its
SHA-512 is given in that file as its SHA-512 Entry_ID, `795bf3ee...1a102954`.
So:

```text
M' = 436f6d706f73697465416c676f726974686d5369676e61747572657332303235   "CompositeAlgorithmSignatures2025"
     434f4d505349472d4d4c44534138372d45434453412d503338342d534841353132  "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
     00                                                                  empty context length
     795bf3ee0938b52e4572fb7cbbf550ea55f36726836e83d434f6a9d947610a59
     3c4a14088ed64c77d381b8a280ab599f3b11dfa23e0735709cb2d2c31a102954    SHA-512(payload)
```

The RFC 10073 vector (`vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt`)
uses message `m = "The quick brown fox jumps over the lazy dog."`. Its `s`
field is the signature with an empty application context, so it verifies
under the `M'` above built from `SHA-512(m)`. Its `sWithContext` field uses the
non-empty context `ctx` in the file (`M'` then carries `len(ctx)` and `ctx`
before the hash). M1 never produces that form, but a verifier that passes it
shows its `M'` builder handles the length byte.

## 3.8 Strict DER for the ECDSA half

The ECDSA half MUST be the DER encoding of

```text
ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
```

and a verifier MUST reject anything else (Req. 6.9). In particular it MUST
reject: long-form or indefinite lengths, a length that does not match the
content, negative integers, an INTEGER with a redundant leading `0x00` (one
not needed to keep the value positive) or a missing one (high bit set without
it), extra elements, and bytes after the SEQUENCE. `r` and `s` MUST be in
`[1, n − 1]` for the P-384 group order `n`.

High-S values are **accepted**: a verifier MUST NOT require `s <= n/2`. The
RFC 10073 vectors are themselves high-S, and the signature-bytes rule
([4.3](04-signed-records.md#43-the-signature-bytes-rule-e1)) makes the
resulting malleability harmless.

For P-384, every length fits in one byte, so the largest encoding is
`30 66 02 31 00 <48> 02 31 00 <48>`, 104 bytes.

M1 gets this behavior from AWS-LC's `ECDSA_P384_SHA384_ASN1` verifier, which
rejects every non-DER form the kernel's tests try
(`crates/pqvcs-kernel/tests/integration/backend_malleability.rs`).

### Worked example: the RFC vector's ECDSA half

The `s` signature in `id-mldsa87-ecdsa-p384-sha512.txt` is 4,730 bytes. Bytes
4,627 onward are the 103-byte DER half:

```text
30 65                      SEQUENCE, 101 content bytes
   02 30 69ca292b...39da38 INTEGER r, 48 bytes (high bit clear: no 0x00)
   02 31 00 c9c81b72...a14f8e
                           INTEGER s, 49 bytes: 0x00 then 48 bytes,
                           because s's first byte 0xc9 has its high bit set
```

## 3.9 Strict signatures

For `ML-DSA-87`: `signature = ML-DSA-87.Sign(sk, payload, ctx = "")`, pure
ML-DSA with no pre-hash (Req. 6.4). The signature is exactly 4,627 bytes.

## 3.10 Verifying a signature

Given a public key `pk` (with its bound algorithm), the payload bytes, and a
signature (its algorithm ID and bytes), a verifier MUST:

1. Require the signature's algorithm to equal `pk`'s bound algorithm;
   otherwise `AlgorithmMismatch`.
2. For a composite algorithm:
   1. Require the signature to be longer than 4,627 bytes and the part after
      byte 4,627 to be 1 to 104 bytes; otherwise `Malformed`.
   2. Build `M'` from the payload (3.7).
   3. Verify the first 4,627 bytes as an ML-DSA-87 signature over `M'` with
      the context for the algorithm (the label, or empty for interim);
      failure is `MlDsaFailed`.
   4. Verify the rest as a strict-DER ECDSA P-384/SHA-384 signature over
      `M'`; failure is `EcdsaFailed`.
   5. Accept only if both halves verified (Req. 6.8, 7.2, 7.4).
3. For `ML-DSA-87`: require exactly 4,627 bytes (`Malformed` otherwise), then
   verify over the payload with an empty context; failure is `StrictFailed`.

The order of 2.3 and 2.4 only affects which error is reported. A verifier
MUST NOT accept a composite signature when either half fails, and MUST NOT
fall back to one half.

This step checks a signature against a key. Signed records add header checks
before it ([4.4](04-signed-records.md#44-checking-a-signed-payload)).
