# 4. Signed records (DRAFT)

> **Status: DRAFT.** Not frozen until M8. Source of truth:
> `crates/pqvcs-kernel-primitives/src/record/` and `crates/pqvcs-kernel/src/log/checkpoint.rs`.

A signed record is stored as two values: its **payload** (the canonical bytes
that were signed) and its **signature** (an algorithm ID and signature bytes).
M1 defines six signed record types: action, delegation, identity, approval,
local operation and checkpoint. M5 adds three signed record types: agent change
warrant, hosted policy release and hosted policy decision. The checkpoint is
described with the logs in [5.5](05-logs.md#55-checkpoint); everything in 4.1
to 4.4 applies to it and to the M5 signed records too.

## 4.1 Signed header

Every signed payload starts with the same header, then the record's fields:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| H1 | domain tag | tag bytes and `0x00`, not length-prefixed | the record type's tag |
| H2 | profile ID | `bytes` | a known profile ID (3.1) |
| H3 | algorithm ID | `bytes` | a known algorithm ID (3.2) **of the H2 profile** |
| H4 | component Key_IDs | `list<bytes>` | each exactly 48 bytes; exactly 2 for a composite algorithm (ML-DSA-87 first, then ECDSA P-384), exactly 1 for `ML-DSA-87` |

A failure of any H2 to H4 check is `InvalidValue`. The header is the signer's
declaration of how it signed; [4.4](#44-checking-a-signed-payload) checks it
against the real key and signature.

There is no record-type or version field: the tag is both.

For the Appendix E keys used in the vectors, the header after the tag is
always one of these byte strings:

| Key | Header bytes after the tag | Length |
| --- | --- | --- |
| composite, RFC ID | `00000018 "pqvcs-profile-default-v1" 0000001c "id-MLDSA87-ECDSA-P384-SHA512" 00000002 00000030 f543aeaa...b4b42f01 00000030 ae194312...0ee67679` | 168 |
| composite, interim ID | `00000018 "pqvcs-profile-default-v1" 00000027 "pqvcs-interim-MLDSA87-ECDSA-P384-SHA512" 00000002 00000030 f543aeaa...b4b42f01 00000030 ae194312...0ee67679` | 179 |
| strict | `00000017 "pqvcs-profile-strict-v1" 00000009 "ML-DSA-87" 00000001 00000030 4e5859bc...ac363394` | 96 |

## 4.2 Entry_ID

```text
Entry_ID = H(payload)
```

`H` is the log's hash algorithm (Req. 8.3). The payload starts with its tag,
so Entry_IDs of different record types never share an input. The Entry_ID
**never** covers signature bytes: the same payload signed twice has one
Entry_ID (Req. 8.4).

Each record vector file gives `sha384` and `sha512`, the payload's Entry_ID
under each algorithm.

## 4.3 The signature-bytes rule (E1)

Neither profile gives one signature per payload. Anyone can turn an ECDSA
signature `(r, s)` into `(r, n − s)`; halves of two honest composite
signatures of the same payload combine into a third valid one; and ML-DSA is
randomized. So (Req. 8.6):

- Identifiers, references, duplicate detection and chain links MUST use
  payload hashes only. These are: Entry_IDs; the delegation Entry_ID in action
  and local operation records; the approved Entry_ID in approval records; the
  base Entry_ID in action records; and the previous operation hash in local
  operation records.
- The server envelope's signature hash
  ([5.1](05-logs.md#51-server-envelope)) is the **only** value in the format
  that commits to signature bytes. Once an entry is logged, the envelope
  chain, the Merkle tree and the checkpoint fix the exact bytes.
- A cache of verification results MUST be keyed on payload hash, signature
  hash, Key_ID and profile together, never on the Entry_ID alone.
- Verifiers MUST NOT require low-S ECDSA ([3.8](03-keys-and-signatures.md#38-strict-der-for-the-ecdsa-half)).

## 4.4 Checking a signed payload

Given the record type's tag, the verifier's profile, the signer's public key
`pk` and a signature, a verifier MUST check, in this order (Req. 7):

1. The payload starts with the expected tag (`UnknownRecord`, or `Truncated`
   for a cut-off tag).
2. H2 is exactly the verifier's profile ID (`ProfileMismatch`). A strict
   verifier rejects every default-profile payload and the reverse
   (Req. 7.5, 7.6).
3. H3 is exactly the signature's algorithm ID, and that algorithm belongs to
   the verifier's profile (`AlgorithmMismatch`).
4. H4 equals `pk`'s component Key_IDs: same count, same order, same bytes
   (`KeyIdMismatch`, Req. 7.3).
5. The signature verifies under `pk` over the whole payload
   ([3.10](03-keys-and-signatures.md#310-verifying-a-signature)).

Because the algorithm ID and both component Key_IDs are inside what is
signed, the two halves of a composite signature cannot be stripped, swapped
for a half from another key, or mixed from two payloads (Req. 7.2 to 7.4).

These five steps check the signature. Decoding the record's own fields, and
the record-specific checks below, are separate. Where a verifier needs the
record (every log entry does), it MUST also decode the whole payload: header
(4.1), fields, no trailing bytes, then the record's header checks. In M1 logs
the full decode comes **before** the signature check, so a payload that fails
to decode is reported as a decode error even if its signature is also bad.

## 4.5 Action record

Tag `pqvcs/action/v1`. What a person's device or an agent workload signs for
one action (Req. 8.1). Fields after the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | action type | `u64` | 1 to 10 (table below) |
| 2 | actor Key_ID | `bytes` | exactly 48 bytes; a composite or strict Key_ID |
| 3 | device or workload ID | `bytes` | none (may be empty) |
| 4 | delegation Entry_ID | `bytes`, empty = absent | Present only when an agent acts. |
| 5 | agent run ID | `bytes`, empty = absent | present exactly when field 4 is (`InvalidValue`) |
| 6a | scope: repository ID | `bytes` | none |
| 6b | scope: paths | `list<bytes>` | none. Repo-relative, `/`-separated. |
| 7a | base log index | `u64` | see 7b |
| 7b | base Entry_ID | `bytes`, empty = no base | if empty, 7a MUST be 0 (`InvalidValue`) |
| 8 | input Object_IDs | `list<Object_ID>` | each as in [2.2](02-objects.md#22-object_id) |
| 9 | output Object_IDs | `list<Object_ID>` | each as in 2.2 |
| 10 | intent attachment ID | optional Object_ID (below) | |
| 11 | client time | `u64` | none. Informational only. |

There is no log index, previous entry hash or server time: those belong to
the server envelope (Req. 8.2).

**Optional Object_ID (field 10).** Absent is **one** empty byte string,
`00000000`. Present is a full Object_ID, two byte strings. A decoder reads the
first byte string: empty means absent; otherwise it MUST be a known algorithm
name, and the next byte string MUST be a digest of its length. (An algorithm
name is never empty, so the two cases cannot be confused.)

**"No base"** has exactly one encoding: index `0` and an empty Entry_ID. An
empty Entry_ID with any other index is invalid. A base at index 0 with a
non-empty Entry_ID is a real base.

Action type codes (Req. 8.5):

| Code | Action | Code | Action |
| --- | --- | --- | --- |
| 1 | land a change | 6 | redaction |
| 2 | review | 7 | undo |
| 3 | approval | 8 | quarantine decision |
| 4 | permission change | 9 | attestation |
| 5 | agent run start | 10 | key change |

Fields 4 and 5 are both present (an agent acts) or both absent (a person
acts). A decoder MUST reject a record with only one of them
(`InvalidValue`, Req. 8.7; added after M1, Dec 6, 2026). A repository log
treats an action as an agent action exactly when field 4 is present
([6.3](06-verifier.md#63-repository-log)). For an agent action, field 3 is
the workload ID and must equal the delegation's
([6.7](06-verifier.md#67-delegation-coverage)).

Vector: `vectors/records/action.txt`.

### Worked example: `agent-review-strict-profile`

An agent reviews under a delegation, signed with the strict Appendix E key;
no paths, no base, no objects, no intent. 303 bytes:

```text
offset  bytes                                   field
0000    70 71 76 63 73 2f 61 63 74 69 6f 6e     H1 "pqvcs/action/v1" + 0x00
        2f 76 31 00
0010    00 00 00 17 "pqvcs-profile-strict-v1"   H2 (23 bytes)
002b    00 00 00 09 "ML-DSA-87"                 H3
0038    00 00 00 01                             H4: 1 Key_ID
003c    00 00 00 30 4e 58 59 bc ... ac 36 33 94   strict Key_ID (48)
0070    00 00 00 00 00 00 00 02                 1  action type 2 (review)
0078    00 00 00 30 4e 58 59 bc ... ac 36 33 94 2  actor Key_ID (the same key)
00ac    00 00 00 0b "ci-runner-3"               3  workload ID
00bb    00 00 00 30 5a 5a ... 5a                4  delegation Entry_ID (48 × 0x5a)
00ef    00 00 00 08 "run-0001"                  5  agent run ID
00fb    00 00 00 0c "acme/widgets"              6a repository ID
010b    00 00 00 00                             6b no paths
010f    00 00 00 00 00 00 00 00                 7a base index 0
0117    00 00 00 00                             7b no base Entry_ID
011b    00 00 00 00                             8  no inputs
011f    00 00 00 00                             9  no outputs
0123    00 00 00 00                             10 no intent (one empty string)
0127    00 00 00 00 00 00 00 01                 11 client time 1
012f    (end)
```

Entry_ID (SHA-384):
`5de3857db605aa012b5b0e686aba7c37d82b09b50c6dcc9173fe25e4685002f024e7334655251a795dc58ab3a077a0ff`.

The `land-default-profile` case shows every optional field present, an
SHA-512 output Object_ID next to SHA-384 ones, and the composite header.

## 4.6 Delegation record

Tag `pqvcs/delegation/v1`. A grant from a person's device key to an agent key
(Req. 11.4, 11.5). It is logged as its own entry in the repository log, before
the agent's first action. Fields after the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | delegator Key_ID | `bytes` | exactly 48 bytes |
| 2 | agent public key | Typed_Public_Key ([3.4](03-keys-and-signatures.md#34-typed-public-keys)) | known algorithm, right length and form |
| 3 | workload ID | `bytes` | none |
| 4 | agent run ID | `bytes` | none |
| 5 | scopes | `list` of scope (below); minimum item size 12 | |
| 6 | not-before | `u64` | none at decode |
| 7 | expiry | `u64` | none at decode |

Each scope:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 5a | repository ID | `bytes` | none |
| 5b | path patterns | `list<bytes>` | none; entries are allow patterns or `!`-prefixed (`0x21`) deny patterns ([6.6](06-verifier.md#66-path-patterns), [6.7](06-verifier.md#67-delegation-coverage)) |
| 5c | permitted action types | `list<u64>` | each 1 to 10 |

After the fields are read, the agent key's profile (from its algorithm ID)
MUST equal H2 (`InvalidValue`). A default-profile delegation therefore grants
a composite agent key, and a strict one a strict agent key.

Not checked at decode, but checked when the delegation is logged or used:
the delegator's signature and key state, the 7-day limit and coverage
([6.3](06-verifier.md#63-repository-log), [6.7](06-verifier.md#67-delegation-coverage)).
The agent key's Key_ID is not carried in the record; it is compared with the
acting record's actor Key_ID when an agent action is checked.

Vector: `vectors/records/delegation.txt`.

### Worked example: `seven-day-agent-grant`

A strict delegator grants a strict agent key two scopes for exactly 7 days
(604,800,000 ms, the largest window allowed). The payload is 2,906 bytes. The
first 2,777 bytes are the tag (20), the strict header (96), the delegator
Key_ID (4 + 48) and the typed agent key (`00000009 "ML-DSA-87" 00000a20` and
2,592 key bytes). The rest, from offset `0x0ad9`:

```text
offset  bytes                                   field
0ad9    00 00 00 08 "ci/build"                  3  workload ID
0ae5    00 00 00 08 "run-0001"                  4  agent run ID
0af1    00 00 00 02                             5  2 scopes
0af5    00 00 00 0c "acme/widgets"              5a scope 1 repository
0b05    00 00 00 02                             5b 2 patterns
0b09    00 00 00 06 "src/**"
0b13    00 00 00 09 "docs/*.md"
0b20    00 00 00 02                             5c 2 action types
0b24    00 00 00 00 00 00 00 01                    1 (land)
0b2c    00 00 00 00 00 00 00 02                    2 (review)
0b34    00 00 00 0a "acme/infra"                5a scope 2 repository
0b42    00 00 00 00                             5b no patterns
0b46    00 00 00 00                             5c no action types
0b4a    00 00 01 9a f0 f5 50 00                 6  not-before 1,764,979,200,000
0b52    00 00 01 9b 15 01 d4 00                 7  expiry     1,765,584,000,000
0b5a    (end)
```

The second scope grants nothing: it has no action types, so no action is
covered by it.

## 4.7 Identity record

Tag `pqvcs/identity/v1`. One change to an account's keys, logged in the
identity log (Req. 11.1, 11.3). Fields after the header:

| # | Field | Encoding |
| --- | --- | --- |
| 1 | kind | `u64` (table below) |
| 2 | account ID | `bytes` |
| 3 | subject Key_ID | `bytes`, exactly 48 |
| 4 | subject public key | optional Typed_Public_Key: two empty strings when absent ([3.4](03-keys-and-signatures.md#34-typed-public-keys)) |
| 5 | retired Key_ID | `bytes`, empty = absent; exactly 48 when present |
| 6a | suspected-compromise flag | `u64`: 0 or 1 |
| 6b | suspected-compromise time | `u64`: must be 0 when 6a is 0 |
| 7 | client time | `u64`, informational |

Which fields each kind carries. Every record has exactly one encoding, so a
decoder MUST reject any other combination (`InvalidValue`):

| Kind | Code | Field 4 | Field 5 | Fields 6a, 6b |
| --- | --- | --- | --- | --- |
| first-device enrollment | 1 | present | absent | 0, 0 |
| device addition | 2 | present | absent | 0, 0 |
| rotation | 3 | present (the new key) | present (the old key) | 0, 0 |
| expiry | 4 | absent | absent | 0, 0 |
| revocation | 5 | absent | absent | 0, 0, or 1, time |

Other decoder checks:

- A kind other than 1 to 5 is invalid. The pair (6a, 6b) MUST be (0, 0) or
  (1, any time).
- When field 4 is present, the key's Key_ID MUST equal field 3. The key is
  rebuilt with the binding its algorithm ID names, and no other binding is
  tried (Req. 5.10).
- After the fields are read, a carried key's profile MUST equal H2.

The record does not name its signer. The signer is found by matching the
signed header ([6.4](06-verifier.md#64-identity-log)).

Vector: `vectors/records/identity.txt`, one case per kind and both
revocation forms.

### Worked example: `revocation-suspected-compromise`

The RFC-bound composite key revokes itself, with a suspected-compromise time
of 1,764,900,000,000 ms. 291 bytes:

```text
offset  bytes                                   field
0000    "pqvcs/identity/v1" 00                  H1 (18 bytes)
0012    00 00 00 18 "pqvcs-profile-default-v1"  H2
002e    00 00 00 1c "id-MLDSA87-ECDSA-P384-SHA512"
                                                H3
004e    00 00 00 02                             H4: 2 Key_IDs
0052    00 00 00 30 f5 43 ae aa ... b4 2f 01      ML-DSA-87 component Key_ID
0086    00 00 00 30 ae 19 43 12 ... e6 76 79      ECDSA P-384 component Key_ID
00ba    00 00 00 00 00 00 00 05                 1  kind 5 (revocation)
00c2    00 00 00 05 "alice"                     2  account ID
00cb    00 00 00 30 10 28 88 b4 ... 80 22 b6    3  subject: composite Key_ID
00ff    00 00 00 00 00 00 00 00                 4  no public key (two empty strings)
0107    00 00 00 00                             5  no retired Key_ID
010b    00 00 00 00 00 00 00 01                 6a flag 1
0113    00 00 01 9a ec 3c d1 00                 6b time 1,764,900,000,000
011b    00 00 01 9a f0 f9 e3 e0                 7  client time
0123    (end)
```

## 4.8 Approval record

Tag `pqvcs/approval/v1`. One approval of an identity record, named by its
Entry_ID, logged in the identity log before the record it approves
(Req. 11.17). Fields after the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | approved Entry_ID | `bytes` | none (a payload hash, never a signature hash) |
| 2 | approver role | `u64` | 1 account device, or 2 org admin |
| 3 | client time | `u64` | none |

Like an identity record, an approval does not name its signer.

Vector: `vectors/records/approval.txt`.

### Worked example: `org-admin`, with the full signed header

254 bytes:

```text
offset  bytes                                            field
0000    70 71 76 63 73 2f 61 70 70 72 6f 76 61 6c 2f 76  H1 "pqvcs/approval/v1"
0010    31 00                                              + 0x00
0012    00 00 00 18                                      H2 length 24
0016    70 71 76 63 73 2d 70 72 6f 66 69 6c 65 2d 64 65     "pqvcs-profile-default-v1"
        66 61 75 6c 74 2d 76 31
002e    00 00 00 1c                                      H3 length 28
0032    69 64 2d 4d 4c 44 53 41 38 37 2d 45 43 44 53 41     "id-MLDSA87-ECDSA-P384-SHA512"
        2d 50 33 38 34 2d 53 48 41 35 31 32
004e    00 00 00 02                                      H4: 2 Key_IDs
0052    00 00 00 30                                        length 48
0056    f5 43 ae aa ... b4 b4 2f 01                        ML-DSA-87 component Key_ID
0086    00 00 00 30                                        length 48
008a    ae 19 43 12 ... 0e e6 76 79                        ECDSA P-384 component Key_ID
00ba    00 00 00 30 c3 c3 ... c3                         1 approved Entry_ID (48 × 0xc3)
00ee    00 00 00 00 00 00 00 02                          2 role 2 (org admin)
00f6    00 00 01 9a f0 f5 50 00                          3 client time 1,764,979,200,000
00fe    (end)
```

Entry_IDs: SHA-384 `887fce60...c4ff57c1`, SHA-512 `795bf3ee...1a102954`. The
SHA-512 value is also the hash inside this payload's composite `M'`
([3.7](03-keys-and-signatures.md#37-composite-signatures-rfc-10073)).

## 4.9 Local operation record

Tag `pqvcs/localop/v1`. One operation in a device's own operation log (Req.
12.1). Local operations have no server envelope; each links to the previous
one by payload hash. Fields after the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | operation type | `u64` | none. M1 fixes the field; [docs/m2/format.md](../m2/format.md) and [docs/m3/format.md](../m3/format.md) document operation codes 1 through 16, matching `crates/pqvcs-kernel-primitives/src/record/localop.rs`. |
| 2 | repository ID | `bytes` | none |
| 3 | signer Key_ID | `bytes` | exactly 48. A device key, or an agent key for an agent run. |
| 4 | delegation Entry_ID | `bytes`, empty = absent | Absent for people. |
| 5 | agent run ID | `bytes`, empty = absent | Absent for people. Present exactly when field 4 is (`InvalidValue`, Req. 12.7; added after M1, Dec 6, 2026). |
| 6 | previous operation hash | `bytes` | none at decode |
| 7 | input Object_IDs | `list<Object_ID>` | each as in 2.2 |
| 8 | output Object_IDs | `list<Object_ID>` | each as in 2.2 |
| 9 | client time | `u64` | none |

The previous operation hash (Req. 12.2, 12.5) is:

```text
previous = H(previous record's payload)   (never covering its signature)
         = H's all-zero hash              for a signer's first operation
```

so re-signing an earlier record never breaks the chain (Req. 12.6).

Vector: `vectors/records/localop.txt`. Its two cases form a chain:
`first-operation` has `previous` = 48 zero bytes, and `second-operation` has
`previous` = `62c9bb25...f81e6f11`, which is the SHA-384 of
`first-operation`'s `encoding` (its `sha384` value).

## 4.10 Agent change warrant

Tag `pqvcs/agent-change-warrant/v1`. A device-authorized, one-use authorization
for one exact proposed agent change (M5). Fields after the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | warrant ID | `bytes` | raw SHA-384 (48 bytes) or SHA-512 (64 bytes) digest (`InvalidValue`) |
| 2 | nonce | `bytes` | 16 to 64 bytes (`MIN_NONCE_LEN` to `MAX_NONCE_LEN`; `InvalidValue`) |
| 3 | repository ID | `bytes` | exactly 16 bytes (`REPOSITORY_ID_LEN`; `InvalidValue`) |
| 4 | branch or target | `bytes` | non-empty and at most 4,096 bytes (`MAX_BRANCH_OR_TARGET_BYTES`; `InvalidValue`) |
| 5 | agent run ID | `bytes` | non-empty and at most 64 bytes (`MAX_RUN_BYTES`; `InvalidValue`) |
| 6 | delegation Entry_ID | `bytes` | raw SHA-384 (48 bytes) or SHA-512 (64 bytes) digest (`InvalidValue`) |
| 7 | agent Key_ID | `bytes` | exactly 48 bytes (`InvalidValue`) |
| 8 | delegator device Key_ID | `bytes` | exactly 48 bytes (`InvalidValue`) |
| 9 | action type | `u64` | 1 to 10 (same codes as [4.5](#45-action-record); `InvalidValue` otherwise) |
| 10 | paths | `list<bytes>` | at most 65,536 items (`MAX_WARRANT_PATHS`, minimum item size 4); each a valid W3 path; strictly ascending unsigned byte order (`InvalidValue`) |
| 11 | previous revision | `Object_ID` ([2.2](02-objects.md#22-object_id)) | known hash algorithm and matching digest length |
| 12 | previous tree | `Object_ID` | as in 2.2 |
| 13 | proposal/result digest | `Object_ID` | as in 2.2 |
| 14 | policy digest | `Object_ID` | as in 2.2 |
| 15 | policy epoch | `u64` | none at decode |
| 16 | not-before | `u64` | none at decode (inclusive start of validity window, ms since Unix epoch) |
| 17 | expiry | `u64` | none at decode (inclusive end of validity window, ms since Unix epoch) |
| 18 | maximum one-use window | `u64` | none at decode (ms) |
| 19 | one-use key | `Object_ID` | as in 2.2 |

Exact structural bounds (`crates/pqvcs-kernel-primitives/src/record/agent_change_warrant.rs`):

| Constant | Value | Applies to |
| --- | --- | --- |
| `REPOSITORY_ID_LEN` | `16` | field 3 (`repository ID`), exact length in bytes |
| `MIN_NONCE_LEN` | `16` | field 2 (`nonce`), minimum length in bytes |
| `MAX_NONCE_LEN` | `64` | field 2 (`nonce`), maximum length in bytes |
| `MAX_BRANCH_OR_TARGET_BYTES` | `4096` | field 4 (`branch or target`), maximum length in bytes (must be non-empty) |
| `MAX_RUN_BYTES` | `64` | field 5 (`agent run ID`), maximum length in bytes (must be non-empty) |
| `MAX_WARRANT_PATHS` | `65536` | field 10 (`paths`), maximum list count (checked before allocation) |
| `MAX_WARRANT_PATH_BYTES` | `4096` | each item in field 10 (`paths`), maximum length in bytes |
| `MAX_WARRANT_PATH_SEGMENT_BYTES` | `255` | each `/`-separated segment of a path in field 10, maximum length in bytes |

**W3 path validation and canonical order (field 10).** A declared count greater
than `MAX_WARRANT_PATHS` (65,536) is rejected before allocation with
`InvalidValue` (if within the bound but larger than the remaining input permits
at 4 bytes per item, `CountExceedsInput`). An empty path list is structurally
valid at decode. Every path item MUST satisfy all of the following W3 rules
(`InvalidValue` otherwise):

- Non-empty and at most `MAX_WARRANT_PATH_BYTES` (4,096) bytes.
- Split on `/` (`0x2f`): every segment MUST be non-empty (forbidding leading
  `/`, trailing `/`, and `//`), at most `MAX_WARRANT_PATH_SEGMENT_BYTES` (255)
  bytes, neither `.` nor `..`, and composed solely of ASCII alphanumeric bytes
  (`0-9`, `A-Z`, `a-z`) or `.`, `_`, `-`.
- The list MUST be in strictly ascending lexicographic unsigned byte order
  (`paths[i] < paths[i + 1]`), which also forbids duplicate paths.

**One-use key (`use_key`, field 19).** The one-use key binds the warrant to the
repository, warrant ID and proposal digest:

```text
use_key = Object_ID(alg, alg(repository || warrant_id || proposal.digest()))
```

where `repository` is the 16-byte repository ID (field 3), `warrant_id` is the
raw 48- or 64-byte digest (field 1), and `proposal.digest()` is the raw digest
bytes of field 13. The concatenation is unambiguous for well-formed warrants
because `repository` is fixed-width (16 bytes) and `warrant_id` is a
fixed-width digest.

**Structural decoding vs. M5 enforcement semantics.** Decoding is structural
and fail-closed: malformed canonical bytes, unknown action codes, out-of-bound
fields, invalid W3 paths, duplicate paths and non-canonical path order fail
with `DecodeError` (`InvalidValue`, `Truncated`, `LengthExceedsInput`,
`CountExceedsInput`, `TrailingBytes` or `UnknownRecord`). Every known action
code (1 to 10) decodes. Checking that the action type is `1` (land), that the
validity window is usable, that field 19 equals `use_key`, that the signing
device key equals field 8 and verifies the signature ([4.4](#44-checking-a-signed-payload)),
and that the warrant falls within its delegation belongs to M5 enforcement, not
payload decoding.

The warrant's object identifier (`warrant_object_id`) is `Object_ID(H, H(payload))`,
the typed form of Entry_ID ([4.2](#42-entry_id)); signature bytes are excluded
([4.3](#43-the-signature-bytes-rule-e1)).

Vector: `crates/pqvcs-kernel/vectors/records/agent-change-warrant.txt`
(`vectors/records/agent-change-warrant.txt`).

### Worked example: `land-strict-sha512`

Strict profile, ML-DSA-87 device key, SHA-512 digest IDs and Object_IDs, 3
sorted W3 paths. 959 bytes (`0x03bf`):

```text
offset  bytes                                   field
0000    "pqvcs/agent-change-warrant/v1" 00      H1 (30 bytes)
001e    00 00 00 17 "pqvcs-profile-strict-v1"   H2 (23 bytes)
0039    00 00 00 09 "ML-DSA-87"                 H3
0046    00 00 00 01                             H4: 1 Key_ID
004a    00 00 00 30 4e 58 59 bc ... ac 36 33 94   strict Key_ID (48)
007e    00 00 00 40 aa aa ... aa                1  warrant ID (64 × 0xaa)
00c2    00 00 00 20 00 11 22 33 ... dc ed fe 0f 2  nonce (32 bytes)
00e6    00 00 00 10 a0 b1 c2 d3 ... 6c 7d 8e 9f 3  repository ID (16 bytes)
00fa    00 00 00 19 "refs/ord/heads/release-m5" 4  branch or target (25 bytes)
0117    00 00 00 15 "agent-run-sha512-0002"     5  agent run ID (21 bytes)
0130    00 00 00 40 bb bb ... bb                6  delegation Entry_ID (64 × 0xbb)
0174    00 00 00 30 10 28 88 b4 ... f6 80 22 b6 7  agent Key_ID (48)
01a8    00 00 00 30 4e 58 59 bc ... ac 36 33 94 8  delegator device Key_ID (48)
01dc    00 00 00 00 00 00 00 01                 9  action type 1 (land)
01e4    00 00 00 03                             10 paths: 3 items
01e8    00 00 00 0a "Cargo.toml"
01f6    00 00 00 11 "docs/m5/design.md"
020b    00 00 00 0a "src/lib.rs"
0219    00 00 00 06 "sha512"                    11 previous revision alg
0223    00 00 00 40 cc cc ... cc                   digest (64 × 0xcc)
0267    00 00 00 06 "sha512"                    12 previous tree alg
0271    00 00 00 40 dd dd ... dd                   digest (64 × 0xdd)
02b5    00 00 00 06 "sha512"                    13 proposal/result alg
02bf    00 00 00 40 ee ee ... ee                   digest (64 × 0xee)
0303    00 00 00 06 "sha512"                    14 policy digest alg
030d    00 00 00 40 ff ff ... ff                   digest (64 × 0xff)
0351    00 00 00 00 00 00 00 2a                 15 policy epoch 42
0359    00 00 01 8b cf e5 68 00                 16 not-before 1,700,000,000,000
0361    00 00 01 8b cf ee 8f c0                 17 expiry     1,700,000,600,000
0369    00 00 00 00 00 09 27 c0                 18 max one-use window 600,000
0371    00 00 00 06 "sha512"                    19 one-use key alg
037b    00 00 00 40 fe 68 90 66 ... f0 d0 21 9a    digest (SHA-512 of repo||id||proposal)
03bf    (end)
```

Entry_IDs: SHA-384
`e3e3e084ecd140f2d515d35053be3b8f9fa5e5d31f8574b0b29f2bd68bbf1d54234267beb43d48ece9364baea83d17f3`,
SHA-512
`0c4f9e88cdb98a35b1eae03ed1a850c7e894d19097a94fa7bfda29883268cfa0b6fa5a34849465d1999df552a381fa98a6fc0804b083914f06774c7f89e61b95`.

The `land-default-sha384` case shows the default-profile composite header with
SHA-384 digest IDs and Object_IDs.

## 4.11 Hosted policy release

Tag `pqvcs/hosted-policy-release/v2`. A team-bound, signed, portable release of
the exact canonical policy bytes for one pinned repository policy version (M5).
Fields after the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | team ID | `bytes` | exactly 16 bytes (`HOSTED_POLICY_TEAM_LEN`; `InvalidValue`) |
| 2 | repository ID | `bytes` | exactly 16 bytes (`HOSTED_POLICY_REPOSITORY_LEN`; `InvalidValue`) |
| 3 | branch or target | `bytes` | non-empty and at most 4,096 bytes (`MAX_HOSTED_POLICY_TARGET_BYTES`; `InvalidValue`) |
| 4 | policy ID | `bytes` | exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`; `InvalidValue`) |
| 5 | policy epoch | `u64` | see field 8 |
| 6 | policy version | `u64` | none at decode |
| 7 | declared policy digest | `bytes` | exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`; `InvalidValue`) |
| 8 | predecessor policy digest | `bytes`, empty = absent | empty for epoch 0 (`InvalidValue` if non-empty when field 5 is 0); otherwise empty or exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`; `InvalidValue`) |
| 9 | canonical policy bytes | `bytes` | non-empty and at most 262,144 bytes (`MAX_HOSTED_POLICY_BYTES`; `InvalidValue`) |

Exact structural bounds (`crates/pqvcs-kernel-primitives/src/record/hosted_policy.rs`):

| Constant | Value | Applies to |
| --- | --- | --- |
| `HOSTED_POLICY_TEAM_LEN` | `16` | field 1 (`team ID`), exact length in bytes |
| `HOSTED_POLICY_REPOSITORY_LEN` | `16` | field 2 (`repository ID`), exact length in bytes |
| `HOSTED_POLICY_DIGEST_LEN` | `48` | fields 4, 7 and non-empty field 8, exact length in bytes (SHA-384) |
| `MAX_HOSTED_POLICY_TARGET_BYTES` | `4096` | field 3 (`branch or target`), maximum length in bytes (must be non-empty) |
| `MAX_HOSTED_POLICY_BYTES` | `262144` | field 9 (`canonical policy bytes`), maximum length in bytes (must be non-empty) |

**Epoch-zero empty predecessor rule.** When field 5 (`policy epoch`) is `0`,
field 8 (`predecessor policy digest`) MUST be empty (`00000000`); any non-empty
value is rejected with `InvalidValue`. Whenever field 8 is non-empty, it MUST
be exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`). The predecessor field is a
binding input for the epoch-chain validator; this record does not itself prove
epoch continuity.

**Decoder check order.** Fields 2 through 7 (the shared repository/policy
scope) are validated immediately after reading field 7; fields 1, 8 and 9 are
validated after all 9 fields have been read.

**Offline portability guarantees and scope of decoding.** The payload carries
the complete canonical policy bytes directly in field 9. It contains no URL,
object reference, clock reading, retention handle or other host-dependent
input, so a local evaluator can use the signed bytes completely offline once
received. Signature bytes are transported separately (for example in a
`StoredRecord`), never inside the signed preimage ([4.3](#43-the-signature-bytes-rule-e1)).
Decoding is structural only: cryptographic verification, signer authorization,
recomputing `declared policy digest` over `canonical policy bytes`, epoch-chain
continuity and binding to the evaluated repository or proposal are verifier and
adapter responsibilities.

Vector: `crates/pqvcs-kernel/vectors/records/hosted-policy-release.txt`
(`vectors/records/hosted-policy-release.txt`).

### Worked example: `epoch-zero-genesis`

Strict profile, epoch 0, version 0, empty predecessor digest, 9-byte policy
`"policy-v0"`. 323 bytes (`0x0143`):

```text
offset  bytes                                   field
0000    "pqvcs/hosted-policy-release/v2" 00     H1 (31 bytes)
001f    00 00 00 17 "pqvcs-profile-strict-v1"   H2 (23 bytes)
003a    00 00 00 09 "ML-DSA-87"                 H3
0047    00 00 00 01                             H4: 1 Key_ID
004b    00 00 00 30 4e 58 59 bc ... ac 36 33 94   strict Key_ID (48)
007f    00 00 00 10 01 01 ... 01                1  team ID (16 × 0x01)
0093    00 00 00 10 07 07 ... 07                2  repository ID (16 × 0x07)
00a7    00 00 00 0f "refs/heads/main"           3  branch or target (15 bytes)
00ba    00 00 00 30 08 08 ... 08                4  policy ID (48 × 0x08)
00ee    00 00 00 00 00 00 00 00                 5  policy epoch 0
00f6    00 00 00 00 00 00 00 00                 6  policy version 0
00fe    00 00 00 30 09 09 ... 09                7  declared policy digest (48 × 0x09)
0132    00 00 00 00                             8  predecessor policy digest (empty)
0136    00 00 00 09 "policy-v0"                 9  canonical policy bytes (9 bytes)
0143    (end)
```

Entry_IDs: SHA-384
`efe0488496cf80625d089c2ac081c1e67ee957e165dc799ef1aed10824334afb0d7fb53d559f0168590409bf23ce9703`,
SHA-512
`aad2b2e8c193b120858ef26468bc455a7b638cabc5a38a00107d740b5adbc794e1b6d14a0501dbce2ac245906cd3eb32969cc663a84d744b0f82a20d9061fab5`.

The `epoch-one-chained` case shows the default-profile composite header with
epoch 1, version 3 and a 48-byte `predecessor policy digest`.

## 4.12 Hosted policy decision

Tag `pqvcs/hosted-policy-decision/v1`. Signed, portable rule-decision frames
for one proposal under one pinned repository policy version (M5). Fields after
the header:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | repository ID | `bytes` | exactly 16 bytes (`HOSTED_POLICY_REPOSITORY_LEN`; `InvalidValue`) |
| 2 | branch or target | `bytes` | non-empty and at most 4,096 bytes (`MAX_HOSTED_POLICY_TARGET_BYTES`; `InvalidValue`) |
| 3 | policy ID | `bytes` | exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`; `InvalidValue`) |
| 4 | policy epoch | `u64` | none at decode |
| 5 | policy version | `u64` | none at decode |
| 6 | policy digest | `bytes` | exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`; `InvalidValue`) |
| 7 | proposal digest | `bytes` | exactly 48 bytes (`HOSTED_POLICY_DIGEST_LEN`; `InvalidValue`) |
| 8 | decision frames | `list<bytes>` | 1 to 256 items (`MAX_HOSTED_POLICY_DECISION_FRAMES`, minimum item size 4); each non-empty and at most 4,096 bytes (`MAX_HOSTED_POLICY_DECISION_FRAME_BYTES`); strictly ascending unsigned byte order (`InvalidValue`) |

Exact structural bounds (`crates/pqvcs-kernel-primitives/src/record/hosted_policy.rs`):

| Constant | Value | Applies to |
| --- | --- | --- |
| `HOSTED_POLICY_REPOSITORY_LEN` | `16` | field 1 (`repository ID`), exact length in bytes |
| `HOSTED_POLICY_DIGEST_LEN` | `48` | fields 3, 6 and 7, exact length in bytes (SHA-384) |
| `MAX_HOSTED_POLICY_TARGET_BYTES` | `4096` | field 2 (`branch or target`), maximum length in bytes (must be non-empty) |
| `MAX_HOSTED_POLICY_DECISION_FRAMES` | `256` | field 8 (`decision frames`), maximum list count (checked before allocation; must be non-empty) |
| `MAX_HOSTED_POLICY_DECISION_FRAME_BYTES` | `4096` | each item in field 8 (`decision frames`), maximum length in bytes (must be non-empty) |

**Decision frame ordering and bounds (field 8).** A declared count greater than
`MAX_HOSTED_POLICY_DECISION_FRAMES` (256) is rejected before allocation with
`InvalidValue` (if within the bound but larger than the remaining input permits
at 4 bytes per item, `CountExceedsInput`). After reading the items, the decoder
checks that:

- The list is non-empty (at least 1 frame).
- Every frame is non-empty and at most `MAX_HOSTED_POLICY_DECISION_FRAME_BYTES`
  (4,096) bytes.
- Frames are in strictly ascending lexicographic unsigned byte order
  (`frames[i] < frames[i + 1]`), forbidding both out-of-order and duplicate
  frames.

Any violation fails with `InvalidValue`.

**Structural decoding vs. local replay semantics.** Each frame carries the
canonical framed `(rule, decision, reason)` byte string used by the local M5
evaluator. Like [4.11](#411-hosted-policy-release), the record contains no URL,
object reference, clock reading or host-dependent handle, and signature bytes
are transported separately. Decoding is structural only: it checks canonical
framing, field bounds and strict byte ordering of frames. The frames are
evidence inputs to local replay, not a hosted verdict; cryptographic
verification, signer authorization, internal frame parsing, policy-digest
matching and local replay against the policy release and proposal belong to the
verifier and local evaluator.

Vector: `crates/pqvcs-kernel/vectors/records/hosted-policy-decision.txt`
(`vectors/records/hosted-policy-decision.txt`).

### Worked example: `multi-frame-strict`

Strict profile, epoch 2, version 5, 2 strictly byte-ordered decision frames
(frame 1 starts with `00000003 0000000a`, which sorts before frame 2's
`00000003 0000000f`). 448 bytes (`0x01c0`):

```text
offset  bytes                                   field
0000    "pqvcs/hosted-policy-decision/v1" 00    H1 (32 bytes)
0020    00 00 00 17 "pqvcs-profile-strict-v1"   H2 (23 bytes)
003b    00 00 00 09 "ML-DSA-87"                 H3
0048    00 00 00 01                             H4: 1 Key_ID
004c    00 00 00 30 4e 58 59 bc ... ac 36 33 94   strict Key_ID (48)
0080    00 00 00 10 17 17 ... 17                1  repository ID (16 × 0x17)
0094    00 00 00 12 "refs/ord/protected"        2  branch or target (18 bytes)
00aa    00 00 00 30 18 18 ... 18                3  policy ID (48 × 0x18)
00de    00 00 00 00 00 00 00 02                 4  policy epoch 2
00e6    00 00 00 00 00 00 00 05                 5  policy version 5
00ee    00 00 00 30 19 19 ... 19                6  policy digest (48 × 0x19)
0122    00 00 00 30 15 15 ... 15                7  proposal digest (48 × 0x15)
0156    00 00 00 02                             8  decision frames: 2 items
015a    00 00 00 34 00 00 00 03 ... 65 66 69 78    frame 1 (52 bytes)
0192    00 00 00 2a 00 00 00 03 ... 6f 66 20 32    frame 2 (42 bytes)
01c0    (end)
```

Entry_IDs: SHA-384
`648499edff61080c284fa034c1735b728ad3d76184ef969a9b68fe8ee900ef9598813e4a1241d267297241ddc9be5392`,
SHA-512
`2d5b85ee9fc7cbda256fb0bb261b742c7b3654e06cf31597428a2117a9bc6967d278ab6f9d9b08ed9afa257cf317d243a56d4cd0a396717eac65fd735328a8fb`.

The `single-frame-composite` case shows the default-profile composite header
with one decision frame.
