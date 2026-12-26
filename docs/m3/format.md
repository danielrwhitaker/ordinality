# M3 colocated Git bridge formats (DRAFT)

> **Status: DRAFT (Dec 7, 2026).** Like the rest of the [file-format specification](../format-spec/README.md), these formats are not frozen until M8.

This document defines the Git bridge objects and the bytes that tie Git commits to Revisions. An independent verifier needs this document, the [M1 specification](../format-spec/README.md) and the [M2 formats](../m2/format.md). Existing layouts are not repeated here.

Sources, highest first: the kernel ([Git formats](../../crates/pqvcs-kernel/src/git.rs), [object dispatch](../../crates/pqvcs-kernel/src/object.rs), [entry kinds](../../crates/pqvcs-kernel/src/history.rs) and [Operation types](../../crates/pqvcs-kernel-primitives/src/record/localop.rs)), and the [golden vectors](../../crates/pqvcs-kernel/vectors/git/) and their [reference encoder](../../crates/pqvcs-kernel/tests/integration/reference/git.rs). Historical requirement numbers such as "Requirement N.M" below are internal milestone labels not shipped in this repository.

## 1. Conventions

The three objects use the [M1 canonical encoding](../format-spec/01-encoding.md): ASCII tag and one NUL byte, then the fields in table order. `bytes` is a 4-byte big-endian length followed by that many bytes; `u64` is an 8-byte big-endian unsigned integer; `list<T>` is a 4-byte big-endian count followed by the items. A compound list item is its fields in order with no prefix of its own. An embedded [Object_ID](../format-spec/02-objects.md#22-object_id) is the algorithm name and raw digest, each encoded as `bytes`.

Byte sorting is lexicographic on unsigned bytes, with a proper prefix before the longer value. The M1 [decoder rules](../format-spec/01-encoding.md#12-decoder-rules) apply. In particular, a strict prefix of a valid object can fail with `Truncated`, `LengthExceedsInput` or `CountExceedsInput`, depending on where it ends; extra bytes fail with `TrailingBytes`. The list prechecks use minimum item sizes of 16 bytes for a Foreign_Entry, 4 bytes for a boundary parent Git_ID, and 8 bytes each for a ref pair and an Object_ID. The value errors added here are `InvalidValue`.

**Worked examples.** A block opened with ```` ```hex <vector file> <tcId> <field> ```` names a case and field in `crates/pqvcs-kernel/vectors/git/`. Remove each `;` comment and join the hex across spaces and lines to recover exactly that field. The short Git known answers give the same fields in a table, with `(empty)` for zero bytes.

## 2. Domain tags

These three tags extend the [M1](../format-spec/01-encoding.md#13-domain-tags) and [M2](../m2/format.md#2-domain-tags) tables (Requirements 2.1, 2.9):

| Constant | Tag | Kind | Hashed? |
| --- | --- | --- | --- |
| `GIT_COMMIT` | `pqvcs/gitcommit/v1` | Git_Commit_Record | Yes: Object_ID |
| `GIT_SYNC` | `pqvcs/gitsync/v1` | Git_Sync_Record | Yes: Object_ID |
| `GIT_LINK` | `pqvcs/gitlink/v1` | Git_Link | Yes: Object_ID |

These are unsigned objects in `.ord/objects/`. The object store selects the decoder by tag. The repository's object hash covers the entire canonical encoding, including the tag and its NUL. The Git_ID inside an object is a different kind of ID.

## 3. Git object formats and IDs

| Object_Format (`u64`) | Git name and hash | Raw Git_ID length | Hex length in commit headers |
| --- | --- | --- | --- |
| 1 | `sha1` (SHA-1) | 20 bytes | 40 characters |
| 2 | `sha256` (SHA-256) | 32 bytes | 64 characters |

A bridge record stores its Object_Format once. Its Git_IDs are length-prefixed raw `bytes`, not hex and not Object_IDs. Undefined format numbers and Git_IDs of the wrong length are `InvalidValue` (Requirement 2.7). There is no conversion between Git_ID and Object_ID. SHA-1 is used only for Git_IDs of SHA-1 repositories, never for a `pqvcs` Object_ID, Op_ID or signature (Requirement 1.3).

`git_object_id` hashes the ASCII object type (`blob`, `tree`, `commit` or `tag`), one space, the body length in ASCII decimal with no padding, a NUL byte, and the exact body bytes, in that order. The header is not part of the body. Use the hash selected by Object_Format, not the repository's `pqvcs` object hash (Requirement 2.8).

### Worked examples: Git known answers

[Vector `object-ids.txt`](../../crates/pqvcs-kernel/vectors/git/object-ids.txt) records the `git hash-object` command for each case. `format` and `type` are inputs to the hash calculation; their vector representations are not themselves prepended to the body. The empty blob and empty tree have the same body but different type headers. The other blob ends with LF.

| Case (`tcId`) | `format` | `type` | `body` | `id` |
| --- | --- | --- | --- | --- |
| `sha1-empty-blob` | `0000000000000001` | `626c6f62` | (empty) | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| `sha1-hello-blob` | `0000000000000001` | `626c6f62` | `68656c6c6f0a` | `ce013625030ba8dba906f756967f9e9ca394464a` |
| `sha1-empty-tree` | `0000000000000001` | `74726565` | (empty) | `4b825dc642cb6eb9a060e54bf8d69288fbee4904` |
| `sha256-empty-blob` | `0000000000000002` | `626c6f62` | (empty) | `473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813` |
| `sha256-hello-blob` | `0000000000000002` | `626c6f62` | `68656c6c6f0a` | `2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4` |
| `sha256-empty-tree` | `0000000000000002` | `74726565` | (empty) | `6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321` |

The fixed commit cases have no parents. Each names the empty tree of its own format, has author and committer lines, one `ord-change` line, the empty separator line and an LF-terminated message. The tree text grows from 40 to 64 hex characters in the SHA-256 case. Both bodies are also the inputs to the Git_Commit_Record examples in section 4.

**Case `sha1-fixed-commit` (`object-ids.txt`).**

```hex object-ids.txt sha1-fixed-commit format
0000000000000001 ; object format code
```

```hex object-ids.txt sha1-fixed-commit type
636f6d6d6974 ; Git object type as ASCII
```

```hex object-ids.txt sha1-fixed-commit body
747265652034623832356463363432636236656239613036306535346266386436393238386662656534 ; tree
3930340a
617574686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e203137303030 ; author
3030303030202b303030300a
636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f ; committer
6d3e2031373030303030303030202b303030300a
6f72642d6368616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c ; ord-change
6b0a
0a                       ; empty line
4d3320676f6c64656e20636f6d6d69740a ; message
```

```hex object-ids.txt sha1-fixed-commit id
64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; expected Git_ID
```

**Case `sha256-fixed-commit` (`object-ids.txt`).**

```hex object-ids.txt sha256-fixed-commit format
0000000000000002 ; object format code
```

```hex object-ids.txt sha256-fixed-commit type
636f6d6d6974 ; Git object type as ASCII
```

```hex object-ids.txt sha256-fixed-commit body
747265652036656631396234313232356335333639663163313034643435643864383565666139623035 ; tree
3762353362313462346239623933396464373464656363353332310a
617574686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e203137303030 ; author
3030303030202b303030300a
636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f ; committer
6d3e2031373030303030303030202b303030300a
6f72642d6368616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c ; ord-change
6b0a
0a                       ; empty line
4d3320676f6c64656e20636f6d6d69740a ; message
```

```hex object-ids.txt sha256-fixed-commit id
7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; expected Git_ID
```

## 4. Git_Commit_Record (`pqvcs/gitcommit/v1`)

One Git commit, with its exact body, tied to one Revision (Requirement 2.2).

| # | Field | Encoding | Meaning and decoder checks |
| --- | --- | --- | --- |
| 1 | object format | `u64` | 1 `sha1`, 2 `sha256` |
| 2 | Git_ID | `bytes` | Raw commit ID, length fits the object format |
| 3 | body | `bytes` | Exact Git commit body after `commit <length>\0` |
| 4 | revision | Object_ID | The Revision (a Change) |
| 5 | origin | `u64` | 1 exported (the bridge wrote it), 2 observed (written outside the bridge) |
| 6 | foreign entries | `list<Foreign_Entry>` | Strictly ascending by path bytes, no repeated path |
| 7 | boundary parents | `list<Git_ID>` | Raw `bytes` matching the record's Object_Format; strictly ascending by Git_ID bytes, no repeats |

Each Foreign_Entry records a Git tree entry that the [M2 Tree](../m2/format.md#3-tree-pqvcstreev1) cannot hold:

| # | Field | Encoding | Meaning and decoder checks |
| --- | --- | --- | --- |
| 1 | path | `bytes` | Full `/`-separated path; the decoder checks order, not path syntax |
| 2 | mode | `u64` | Numeric Git mode; must fit in `u32`, with no check for specific Git modes |
| 3 | Git_ID | `bytes` | Raw entry ID, length fits the record's object format |

In addition to an undefined format, wrong Git_ID length or invalid Object_ID, the decoder rejects an undefined origin, a mode above `u32::MAX`, out-of-order or repeated foreign entry paths, or out-of-order or repeated boundary parent Git_IDs. Both foreign path order and boundary parent order are checked after the end-of-record check. The writer's constructor (`GitCommitRecord::with_boundary_parents`) sorts foreign entries by path and boundary parents by Git_ID bytes, and refuses duplicates and foreign or boundary parent Git_IDs of another format.

Decoding does not parse the body, recompute the Git_ID or resolve the Revision. Those are verification checks: hash the body as a `commit`, parse it as in section 5, resolve the Revision as a Change, and compare its parents in order with the body's parents that were mapped when the record was added. Across the Operation_Log one Git_ID must not map to two Revisions (Requirement 15).

### Worked examples: SHA-1 commit records

[Vector `commit-records.txt`](../../crates/pqvcs-kernel/vectors/git/commit-records.txt) uses the fixed Git commit for both origins and both foreign-list sizes. In the populated cases `.ord/notes` sorts before `vendor/module`. The body and its Git_ID stay the same as the origin and list change; the record's Object_ID does not. Revision digests and the foreign entries are fixtures for encoding, not a complete repository history.

**Case `sha1-exported-empty` (`commit-records.txt`).**

```hex commit-records.txt sha1-exported-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a6f72642d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000000                 ; 6 foreign entry count
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha1-exported-empty sha384
4f6c57b3c3afb1acbc7748f970e975d0a778fad8df747bb901512bf24a9202885737c847a4b2cbe8a7bcd8470ea5f905 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-exported-empty sha512
50dd2153d0d72b06e09473cc0051157f3cb54b12d69ecd3145d72afe33f2c566b0370158a081cd946632341819c000797542f3563d23d90714ffe65d683afb77 ; SHA-512 Object_ID digest
```

**Case `sha1-exported-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha1-exported-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a6f72642d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000002                 ; 6 foreign entry count
0000000a 2e6f72642f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000014 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ;   Git_ID
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha1-exported-foreign sha384
ce713fa11480d0425e8629512c46a3f9367bc09acf3816ff5313d3415fde9cf162a61dee1d25800ccf5a422b46c6b650 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-exported-foreign sha512
5f72e6caa248e9d186f3432086c647b462fbba5e1f6c5da6fc9ceb2e86141c1aba840e374d24713a02917b40b4f407fa5f74c99a3fdc2186a91ac89b4bdb2df5 ; SHA-512 Object_ID digest
```

**Case `sha1-observed-empty` (`commit-records.txt`).**

```hex commit-records.txt sha1-observed-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a6f72642d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000000                 ; 6 foreign entry count
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha1-observed-empty sha384
9b2eab9922544dc8eac4b94107ca62733df870c29a513614c13c25d16ffe1fd33ff2c0ac5062d142da4e29eebeaaac78 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-observed-empty sha512
74e0bedba459e3956ba5eb8c54c4321cddccf5f8125c2e7b4dacb92f94c85cdec2e77fc75c8a69d984fafaa621471d9cadec65c0d4993bd9187997d7ea516aae ; SHA-512 Object_ID digest
```

**Case `sha1-observed-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha1-observed-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a6f72642d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000002                 ; 6 foreign entry count
0000000a 2e6f72642f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000014 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ;   Git_ID
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha1-observed-foreign sha384
c109bf17791249a120f9a78ce26c092e8cd78d63fb9f557ba20f0390bc3f3d91364142445427d5f40bd2210715ada6de ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-observed-foreign sha512
6a7c6ec6666f2231cefff44218dc17a56c21cc9d7093f0e0a3a8b89613742bba9e014786a31bf1011ecdc631d8a575854e146a7cdabce5ad52ead6d6bac9f754 ; SHA-512 Object_ID digest
```

### Worked examples: SHA-256 commit records

The same coverage in `commit-records.txt`, with the SHA-256 commit body and 32-byte Git_IDs. The vector's Revision Object_ID still uses SHA-384: the two hash choices are independent.

**Case `sha256-exported-empty` (`commit-records.txt`).**

```hex commit-records.txt sha256-exported-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a6f72642d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000000                 ; 6 foreign entry count
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha256-exported-empty sha384
1e2a4a21b0e29668982159973db379b8c0f4f9f9922be343b363e079549db9c88895c89a6e59737aa8f528fcd29a4bde ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-exported-empty sha512
926b1348f20dbaec0ebf56878b831ede5fbebe2ea158fa06afa1fbf1c14e6b382f23a633aa0ebc89e9062783abf0cec25ea96cb3d96d91742e6a9b0bd7638f95 ; SHA-512 Object_ID digest
```

**Case `sha256-exported-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha256-exported-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a6f72642d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000002                 ; 6 foreign entry count
0000000a 2e6f72642f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000020 473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ;   Git_ID
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha256-exported-foreign sha384
79fcbd621fffbc6400caf3a97f1fbbf01854d0fbfbd542868e85f7a9a2f11d8012f18fbfd7b1e9a39170fcbac433295b ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-exported-foreign sha512
803753658c562515c3a0e7be27796a2ba3c295939ee49bdd37ef1795dacc000637929b2bfcee7ebb8eb30710ed9323549dab6148f68d842a1884f2aed4d41d4b ; SHA-512 Object_ID digest
```

**Case `sha256-observed-empty` (`commit-records.txt`).**

```hex commit-records.txt sha256-observed-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a6f72642d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000000                 ; 6 foreign entry count
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha256-observed-empty sha384
90cefe994b4b20488d02bc90a1d9077f8845a98df61e59fb2ea2985aee8eba8d9e0498b4a816f0a4e95b29259eda9da9 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-observed-empty sha512
3c28a02427730e8d911ac9dd4b3e78719587d115c51ae9407b3c3bd2967ca0dc3224239c5fa99510b29508260ac9a2cd4d57b59cd5edb0a980acd2cae3692888 ; SHA-512 Object_ID digest
```

**Case `sha256-observed-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha256-observed-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a6f72642d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000002                 ; 6 foreign entry count
0000000a 2e6f72642f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000020 473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ;   Git_ID
00000000                 ; 7 boundary parent count
```

```hex commit-records.txt sha256-observed-foreign sha384
d513ba251bf0029a3708fadf6f919c9602cf68e1c6ea6552a58d34c6b245b14774214addb64bff899651d8948a1ea13e ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-observed-foreign sha512
06050d72a99dc80ac597fc50db5df0cb30bc79c12b2698bb20678f92391491c30754830d919401ba4c29037657a4d47fd65203a8afcf6ae1de80715a81f639ac ; SHA-512 Object_ID digest
```

## 5. Parsing a Git commit body

[The kernel parser](../../crates/pqvcs-kernel/src/git.rs#L686) takes the Object_Format and the body, not the loose-object header. It scans bytes up to the first empty LF-terminated line. A line ends at LF and excludes that LF; nothing else is stripped. In particular, CRLF is not normalized, a line containing only spaces or CR is not empty, and bodies need not be UTF-8. The message is all bytes after the empty line, unchanged. It can be empty, can contain header-like text and need not end in LF.

A nonempty line must pass the rule for the current stage in this order:

| Stage | Accepted input | Failure (`InvalidValue` field) |
| --- | --- | --- |
| First line | `tree` followed by one ASCII space and the tree ID | `commit tree` for a missing prefix or bad ID |
| After tree | Zero or more `parent` lines, each with one space and a parent ID; preserve their order and allow repeats. The first non-parent line must start with `author ` | `commit parent` for a bad ID after `parent `; `commit author` if a non-parent line lacks `author ` |
| After author | A line beginning `committer ` | `commit committer` for a missing prefix |
| After committer | Optional lines as described below, then the empty line | See below |

The ID must fill the entire value and be exactly 40 or 64 ASCII hex digits as selected by Object_Format, accepting either case. Extra spaces, CR, a non-hex byte, or a wrong length make that ID invalid. The author and committer values are everything after their respective prefixes, possibly empty, with no identity or timezone validation. A continuation is not recognized during the required-header stages.

If the next header line has no LF, including if the body ends without the empty separator, the parser returns `Truncated`. If it reads an empty line before accepting the committer, it returns `InvalidValue` with field `commit headers` instead of applying the stage's nonempty-line rule.

After the committer:

- A line starting with ASCII space is a continuation. It is rejected with `InvalidValue` (`commit header continuation`) until at least one optional non-continuation line has been seen. Otherwise it is skipped, including additional continuation lines. A tab is not a continuation marker.
- On a non-continuation line a reserved header matches only if the whole line is its name or the name is immediately followed by ASCII space. `tree`, `parent`, `author` and `committer` are then rejected, with fields `commit tree`, `commit parent`, `commit author` and `commit committer`, respectively. Other lines are accepted even without a name/value separator; there is no general header grammar check.
- A matching `ord-change` line replaces any earlier claim. Its value is everything after `ord-change ` or empty for the bare name. It must be exactly 32 ASCII lowercase letters from `k` to `z` in the [M2 Change_ID text form](../m2/format.md#5-change-pqvcschangev1-and-the-change_id). Any malformed value (including non-UTF-8), or any continuation on that header, makes this claim absent, not a decode error. A later `ord-change` can replace it again. With no matching header the claim is absent; even a valid claim is unverified.

The parser derives `committer_time` from the second-to-last nonempty field of the committer value after splitting on Rust ASCII whitespace (space, HT, LF, FF and CR, not VT). It skips the last field without checking it. Fewer than two fields, invalid UTF-8 in the time field, or anything that fails unsigned decimal `u64` parsing gives no time, not a decode error. Decimal digits with an optional leading `+` are accepted if in range; negative values and overflow are not. The raw committer value is returned in either case.

The `sha1-fixed-commit` and `sha256-fixed-commit` examples in section 3 exercise the required headers, the Change_ID claim and the message separator. The parser does not verify Git signatures or the existence of any named object.

### Advisory provenance trailers on export

When `git_provenance_trailers` is enabled in `.ord/config` (default `false`), Git commit export (`crates/pqvcs-cli-git/src/git/objects.rs` and `crates/pqvcs-cli-git/src/git/export.rs`) appends optional Git trailers to the exported commit message:

- `Ord-Signer: <Key_ID hex>`: 96 lowercase ASCII hex digits for the change's signing `Key_ID`.
- `Ord-Agent-Run: <Run_ID hex>`: lowercase ASCII hex digits for the agent `Run_ID` (emitted only when the change was recorded inside an agent run).

When `git_provenance_trailers` is disabled (or when neither trailer value is present), the raw Change description bytes are copied byte-for-byte unchanged.

When one or more trailers are emitted, the exporter follows standard Git trailer spacing and deduplication rules:

- Trailing `\r` and `\n` bytes are stripped only to inspect the final paragraph. If nothing remains, each trailer is emitted directly, terminated by LF.
- If every line of the final paragraph (after the last `\n\n`, ignoring a trailing `\r` per line) is a Git trailer line (`Token: value`, where `Token` is nonempty ASCII alphanumeric or `-`), any wanted trailer already present verbatim in that paragraph is skipped. If all wanted trailers are already present, the original message bytes are copied unchanged; otherwise the missing trailers are appended after a single LF.
- Otherwise (the message does not end in a trailer paragraph), all wanted trailers are appended after a blank line (`\n\n`), each terminated by LF.

Like Git author/committer fields and the `ord-change` header, `Ord-Signer` and `Ord-Agent-Run` Git trailers are unverified advisory claims until verified offline against signed operations with `ord verify` or `ord proof verify`.

## 6. Git_Sync_Record (`pqvcs/gitsync/v1`)

Git-side state read back after a sync, and what its Operation added (Requirement 2.3).

| # | Field | Encoding | Meaning and decoder checks |
| --- | --- | --- | --- |
| 1 | object format | `u64` | 1 `sha1`, 2 `sha256` |
| 2 | head kind | `u64` | 1 attached, 2 detached, 3 unborn |
| 3 | head value | `bytes` | Ref name for 1 (attached) or 3 (unborn); raw commit Git_ID of the proper length for 2 (detached) |
| 4 | refs | `list` of (name `bytes`, Git_ID `bytes`) | Managed refs other than `HEAD`; strictly ascending by name bytes, no repeats |
| 5 | commits | `list<Object_ID>` | Git_Commit_Records added by this Operation, parents first |
| 6 | revisions | `list<Object_ID>` | Revisions created by this Operation, in creation order |

Attached `HEAD` names its ref; unborn `HEAD` names the ref that does not yet exist. A ref in field 4 must be one of four Managed_Ref forms (`is_managed_ref_name` and `is_remote_tracking_ref_name` in `crates/pqvcs-kernel/src/git.rs`): `refs/heads/<name>` with a nonempty suffix; `refs/tags/<name>` with a nonempty suffix; `refs/remotes/<remote>/<branch>` (split at the **first** slash after `refs/remotes/`) with a nonempty `<remote>` and a nonempty `<branch>` excluding `HEAD`; or `refs/ord/parked/<branch>/<n>` with a nonempty branch and a nonempty suffix of ASCII decimal digits. Split the parked suffix at its **last** slash, so the branch can itself contain slashes. The decoder does not parse the digits as an integer or apply Git's general refname rules. It does not apply this check to `HEAD` values of kinds 1 and 3, which are accepted as raw bytes. Nor does it check that `HEAD` agrees with the ref list.

An undefined object format or `HEAD` kind, an incorrect detached or ref Git_ID length, an invalid Object_ID, or a ref name outside the above rule is a decode error. The decoder checks ref order and then ref names after the end-of-record check. The writer's constructor sorts refs by name and refuses duplicates, invalid names and detached or ref Git_IDs of another format. Lists 5 and 6 are not sorted by Object_ID; the decoder preserves their order and checks only the encoding of each ID, not uniqueness, ancestry, object kind or existence. It does not require empty lists for unborn `HEAD`.

### Worked examples: SHA-1 sync records

In [vector `sync-records.txt`](../../crates/pqvcs-kernel/vectors/git/sync-records.txt), attached and detached `HEAD` have the same two refs and point to the same Git commit. The `commits` entry is the SHA-384 Object_ID of `commit-records.txt` case `sha1-exported-foreign`. The unborn case names a ref in `head_value` but all three lists are empty. The Revision digests are illustrative.

**Case `sha1-attached` (`sync-records.txt`).**

```hex sync-records.txt sha1-attached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000001         ; 1 object format: sha1
0000000000000001         ; 2 HEAD kind: attached
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ;   Git_ID
00000016 726566732f6f72642f7061726b65642f6d61696e2f31 ;   ref name
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 ce713fa11480d0425e8629512c46a3f9367bc09acf3816ff5313d3415fde9cf162a61dee1d25800ccf5a422b46c6b650 ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha1-attached sha384
880ffb44ea1a0d81976ac08e2cc8b3df88f531d03d3e46c437ee1d200cb737de7d7462df1d3e4bb1d09bb9b0f14de024 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha1-attached sha512
979716b58ad5cd55848aac653780ff6244b2d1bdcd2cd65639d680d7c28c5b6cdedb7ba220938440f7ef1ad06838a5683cb4bb824bc1534f077f2d882dc8d5b1 ; SHA-512 Object_ID digest
```

**Case `sha1-detached` (`sync-records.txt`).**

```hex sync-records.txt sha1-detached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000001         ; 1 object format: sha1
0000000000000002         ; 2 HEAD kind: detached
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; 3 HEAD Git_ID
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ;   Git_ID
00000016 726566732f6f72642f7061726b65642f6d61696e2f31 ;   ref name
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 ce713fa11480d0425e8629512c46a3f9367bc09acf3816ff5313d3415fde9cf162a61dee1d25800ccf5a422b46c6b650 ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha1-detached sha384
eb72b81d930c2d05eed06b266f3070a76a411c3d8632359eded1d6eefca634c7f55884dac63adf1664f10ebfd085527c ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha1-detached sha512
be4a531c0bc070db4d01a92f3621da912cd349bba129e041ea6cb3cbf5e3bb6f39515789a69a3205fdaaf21a5dab5c216067f001e760675abedaa2cca5ce4ae5 ; SHA-512 Object_ID digest
```

**Case `sha1-unborn` (`sync-records.txt`).**

```hex sync-records.txt sha1-unborn encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000001         ; 1 object format: sha1
0000000000000003         ; 2 HEAD kind: unborn
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000000                 ; 4 managed ref count
00000000                 ; 5 Git_Commit_Record count
00000000                 ; 6 Revision count
```

```hex sync-records.txt sha1-unborn sha384
177f8ce9c9ebb345c9cf8f96298cf7c154a8facf78f139f0b9961d04e594369ff2963f81ff4979712f8385fd64a96a39 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha1-unborn sha512
da78c9112f351f3f2bdf3cb4dedeb18ea17b3befeede68bad14fa8551ccfa1651e08c52150e7142acc9b03ec3b300e3759ffd9a9ee40dfb636d3238427078b3c ; SHA-512 Object_ID digest
```

### Worked examples: SHA-256 sync records

The corresponding `sync-records.txt` cases use the SHA-256 Git_ID in the ref list and for detached `HEAD`. The `commits` entry when present is the SHA-384 Object_ID of `commit-records.txt` case `sha256-exported-foreign`.

**Case `sha256-attached` (`sync-records.txt`).**

```hex sync-records.txt sha256-attached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000002         ; 1 object format: sha256
0000000000000001         ; 2 HEAD kind: attached
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ;   Git_ID
00000016 726566732f6f72642f7061726b65642f6d61696e2f31 ;   ref name
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 79fcbd621fffbc6400caf3a97f1fbbf01854d0fbfbd542868e85f7a9a2f11d8012f18fbfd7b1e9a39170fcbac433295b ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha256-attached sha384
ddc1e0c326d22d04799438007144b1d05cfee401e111ccd91a20b47ef4a0ded8ce174517f82466390e121981ddb0830c ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha256-attached sha512
e2a3837f6ccbdd4f43982033a187bbb034fcdf99bd7f7308e920c54873b499ec00438c48d5e1663e625d6f3b35a9028ff7a85f2741066e5e422546e1deb3ca5d ; SHA-512 Object_ID digest
```

**Case `sha256-detached` (`sync-records.txt`).**

```hex sync-records.txt sha256-detached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000002         ; 1 object format: sha256
0000000000000002         ; 2 HEAD kind: detached
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; 3 HEAD Git_ID
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ;   Git_ID
00000016 726566732f6f72642f7061726b65642f6d61696e2f31 ;   ref name
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 79fcbd621fffbc6400caf3a97f1fbbf01854d0fbfbd542868e85f7a9a2f11d8012f18fbfd7b1e9a39170fcbac433295b ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha256-detached sha384
6ad7633ac0c6d5ec1a05893a1bd95a8acf5139bed8fd30be52b8b3b66ee4b939783eaefabba7608e787da943912feb6a ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha256-detached sha512
23be2e25f0b7189c07378a84ab985906316d75d173b9e84a5f010d0d950ed5bc51d0eb59a1eff5690fa9d3c156afd6e3f3f7c18d302943d90d24e79c896167c6 ; SHA-512 Object_ID digest
```

**Case `sha256-unborn` (`sync-records.txt`).**

```hex sync-records.txt sha256-unborn encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000002         ; 1 object format: sha256
0000000000000003         ; 2 HEAD kind: unborn
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000000                 ; 4 managed ref count
00000000                 ; 5 Git_Commit_Record count
00000000                 ; 6 Revision count
```

```hex sync-records.txt sha256-unborn sha384
bc0cf692d21fdf45eaf2514b1ae99e657f3dc508450a8cbe0bc923e16ad5d9a84be53abf6244333ab5ad4f18c420e368 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha256-unborn sha512
9c13e23d87a5d07e6ed32d6f1826cb17379e3deda800cdf60129c4a49731f0b43478d2113b05524732bbbd8d56186d67e017141b2d8f35e8e3dc2c96aa3da671 ; SHA-512 Object_ID digest
```

## 7. Git_Link (`pqvcs/gitlink/v1`) and Entry_Kind 6

A Git_Link holds a submodule's commit ID (Requirement 2.4):

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | object format | `u64` | 1 `sha1`, 2 `sha256` |
| 2 | Git_ID | `bytes` | Raw commit ID of the proper length; the referenced Git object is not read |

M3 adds one kind to the [M2 Tree](../m2/format.md#3-tree-pqvcstreev1) (Requirement 2.5):

| Code | Entry_Kind | Target | Git tree mode |
| --- | --- | --- | --- |
| 6 | submodule | Object_ID of a Git_Link | `160000` (octal) |

The Tree decoder accepts any well-formed target Object_ID for kind 6, without reading the target or requiring its tag to be `pqvcs/gitlink/v1`. A verifier must not reject such a Tree as malformed just because the target has a different kind; checkout treats a non-Git_Link target as a kind mismatch. An M2 reader rejects the new kind. The kernel's shared kind decoder also accepts kind 6 with a present Object_ID on a [Conflict side](../m2/format.md#7-conflict-pqvcsconflictv1).

### Worked examples: submodule IDs and a Tree entry

In [vector `links.txt`](../../crates/pqvcs-kernel/vectors/git/links.txt), each link holds the ID of the `object-ids.txt` fixed commit of its format. In [vector `tree-submodule.txt`](../../crates/pqvcs-kernel/vectors/git/tree-submodule.txt), the `module` entry names the SHA-384 Object_ID from `links.txt` case `sha1`: it stores the link object's ID, not the Git_ID inside it.

**Case `sha1` (`links.txt`).**

```hex links.txt sha1 encoding
70717663732f6769746c696e6b2f763100 ; domain tag pqvcs/gitlink/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 64ae1fb64118eb18ff1b9ba6924a86923bcf276e ; 2 submodule commit Git_ID
```

```hex links.txt sha1 sha384
f9d30d71f83c9a310e3df97d275aada240497c677236bbf5659ecd2336d7fcc8d1ad93a78a82e81f2793445f5ce1f38d ; SHA-384 Object_ID digest
```

```hex links.txt sha1 sha512
21ae678e706546df9dccf09f17bcdf0aeabb355d428ac878c0fee6dc57944f1ed3dd16d5eaefdbf3564f45de5ff830a6a084fddebe1ddbb0c3a016cec8fd73c6 ; SHA-512 Object_ID digest
```

**Case `sha256` (`links.txt`).**

```hex links.txt sha256 encoding
70717663732f6769746c696e6b2f763100 ; domain tag pqvcs/gitlink/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a ; 2 submodule commit Git_ID
```

```hex links.txt sha256 sha384
1369c6223b45c2a064c2229d1bfc183fd020dcfd557f3d09c0a28cc059fcc19913b0c9a965ad506d17f93c7b0b855598 ; SHA-384 Object_ID digest
```

```hex links.txt sha256 sha512
20be86becfb812bd28e4cd5310bdb2374f46c0359084147036a97f64287983824f1278d70b016823b52d4fb4f7bc997dce49b24341d44c19ee4c7ea3b5047f5e ; SHA-512 Object_ID digest
```

**Case `submodule` (`tree-submodule.txt`).**

```hex tree-submodule.txt submodule encoding
70717663732f747265652f763100 ; domain tag pqvcs/tree/v1, then NUL
00000001                 ; entry count
00000006 6d6f64756c65    ;   entry name: module
0000000000000006         ;   Entry_Kind 6: submodule
00000006 736861333834    ;   Git_Link target Object_ID: hash algorithm
00000030 f9d30d71f83c9a310e3df97d275aada240497c677236bbf5659ecd2336d7fcc8d1ad93a78a82e81f2793445f5ce1f38d ;   Git_Link target Object_ID: digest
```

```hex tree-submodule.txt submodule sha384
8e67f6ea21351b3805b87337a241e13da64f10321462440d88bdfe1378701fdb3c5f2acee52ff28e65635893ede82766 ; SHA-384 Object_ID digest
```

```hex tree-submodule.txt submodule sha512
efc0e155b47ebd9fed32f5875cb25744c1c71500c8e2b04b4d6f48def5a2c1899ff746333012f341c7878aa709a0bbb132fb547a8ff939ba8a9870f4c0e01764 ; SHA-512 Object_ID digest
```

## 8. Operation types

These are new values of `operation type` in the unchanged [M1 Local_Operation_Record](../format-spec/04-signed-records.md#49-local-operation-record). They extend the [M2 Operation table](../m2/format.md#operation-types) (Requirements 2.6, 15.3):

| Type | Signer | Inputs | Outputs |
| --- | --- | --- | --- |
| 11 git import (`GIT_IMPORT`) | Device or Agent | [previous View] | [View, Git_Sync_Record] |
| 12 git export (`GIT_EXPORT`) | Device or Agent | [previous View] | [View (unchanged), Git_Sync_Record] |

The second output names the sync object, not a Revision. Use that object's `commits` and `revisions` lists to find what the Operation added. The generic kernel payload decoder reads the type as a `u64`; it does not enforce the bridge's input, output or unchanged-View rules. Index rescue uses the unchanged [M2 rescue Operation](../m2/format.md#operation-types).

### Worked examples: import then export

[Vector `operations.txt`](../../crates/pqvcs-kernel/vectors/git/operations.txt) contains payloads only, with fixed device and View fields. The import changes the View and names `sync-records.txt` case `sha1-attached`. The export takes the import's output View as its input, outputs the same View and names `sha1-detached`. The `previous` field in the export is the import's SHA-384 Op_ID; neither hash includes a signature. The `sha384` and `sha512` blocks give payload digests, not Git_IDs.

**Case `git-import` (`operations.txt`).**

```hex operations.txt git-import encoding
70717663732f6c6f63616c6f702f763100 ; domain tag pqvcs/localop/v1, then NUL
00000017 70717663732d70726f66696c652d7374726963742d7631 ; H2 profile ID
00000009 4d4c2d4453412d3837 ; H3 signature algorithm ID
00000001                 ; H4 component Key_ID count
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ;    device component Key_ID
000000000000000b         ; 1 Operation type: git import
00000010 736f722d7265706f2d69642d30303031 ; 2 repository ID
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ; 3 device signer Key_ID
00000000                 ; 4 delegation: absent
00000000                 ; 5 agent run: absent
00000030 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 ; 6 previous: first Operation
00000001                 ; 7 input count
00000006 736861333834    ;   previous View Object_ID: hash algorithm
00000030 101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010 ;   previous View Object_ID: digest
00000002                 ; 8 output count
00000006 736861333834    ;   changed View Object_ID: hash algorithm
00000030 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 ;   changed View Object_ID: digest
00000006 736861333834    ;   Git_Sync_Record Object_ID: hash algorithm
00000030 880ffb44ea1a0d81976ac08e2cc8b3df88f531d03d3e46c437ee1d200cb737de7d7462df1d3e4bb1d09bb9b0f14de024 ;   Git_Sync_Record Object_ID: digest
000001a249f01300         ; 9 client time
```

```hex operations.txt git-import sha384
ee7d03842fcafe81ba9cf5ebe8e318a0620f605288e1db96924cc3f283d468264f846b3fca7b3b69f3d35306faec1795 ; SHA-384 Op_ID digest
```

```hex operations.txt git-import sha512
93a42f34d00691f7ba72847fbf0e96a41da51cf147efddc3132a7db96f70d13c44668262dabe467624d1e46d1ff10ee894a870715031aafae2786b6c0f261674 ; SHA-512 Op_ID digest
```

**Case `git-export` (`operations.txt`).**

```hex operations.txt git-export encoding
70717663732f6c6f63616c6f702f763100 ; domain tag pqvcs/localop/v1, then NUL
00000017 70717663732d70726f66696c652d7374726963742d7631 ; H2 profile ID
00000009 4d4c2d4453412d3837 ; H3 signature algorithm ID
00000001                 ; H4 component Key_ID count
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ;    device component Key_ID
000000000000000c         ; 1 Operation type: git export
00000010 736f722d7265706f2d69642d30303031 ; 2 repository ID
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ; 3 device signer Key_ID
00000000                 ; 4 delegation: absent
00000000                 ; 5 agent run: absent
00000030 ee7d03842fcafe81ba9cf5ebe8e318a0620f605288e1db96924cc3f283d468264f846b3fca7b3b69f3d35306faec1795 ; 6 previous: git import Op_ID
00000001                 ; 7 input count
00000006 736861333834    ;   previous View Object_ID: hash algorithm
00000030 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 ;   previous View Object_ID: digest
00000002                 ; 8 output count
00000006 736861333834    ;   unchanged View Object_ID: hash algorithm
00000030 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 ;   unchanged View Object_ID: digest
00000006 736861333834    ;   Git_Sync_Record Object_ID: hash algorithm
00000030 eb72b81d930c2d05eed06b266f3070a76a411c3d8632359eded1d6eefca634c7f55884dac63adf1664f10ebfd085527c ;   Git_Sync_Record Object_ID: digest
000001a249f016e8         ; 9 client time
```

```hex operations.txt git-export sha384
beab5bf037da2913bffd8870c5b997b7e5156d5ecc54fe42e87b45e93907986480655db96faece5a78d3bd9e38cdfed1 ; SHA-384 Op_ID digest
```

```hex operations.txt git-export sha512
4ae7a9aa70df57fa11c05e7b7f0f93e1d709a8d1ce5661f581113ff17ad14b110e38273115f890a739757c330ad748e817e62b3030e026b75a95b45f50f397b7 ; SHA-512 Op_ID digest
```

## 9. Local bridge files

The CLI bridge (`crates/pqvcs-cli-git/src/git/sync.rs` and `crates/pqvcs-cli-git/src/git/config.rs`) reads and writes these local files. They are not canonical objects or inputs to offline verification.

| File | Text layout | Notes |
| --- | --- | --- |
| `.ord/git/config` | `format = 1`, then `object_format = sha1` or `object_format = sha256` | `key = value` lines with LF endings; unknown and repeated keys refused |
| `.ord/git/export-pending` | `sync = <planned Git_Sync_Record Object_ID>`, `from = <previous Git_Sync_Record Object_ID or none>`, optional `before-head = attached\|unborn <hex ref>` or `detached <hex Git_ID>`, optional `before-head-commit = <hex Git_ID or none>`, zero or more `before-ref = <hex ref> <hex Git_ID or none>`, optional `rescue = <Object_ID>` with optional `rescue-tree = <hex Git tree ID>`, optional `exported = <recorded Git_Sync_Record Object_ID>`, optional `operation-cursor = <decimal Operation_Log index>`, and when index work is pending: `index = pending`, `index-stage = capture\|reset\|mark`, optional `index-head = <hex Git_ID>\|empty`, optional `index-staged = <hex Git tree ID>`, and zero or more `index-sparse = <hex path>` | Local export recovery marker (`write_marker` in `crates/pqvcs-cli-git/src/git/sync.rs`); recovery replays a ref or `HEAD` only while it still holds its `before-` value, and tracks post-export index capture/reset/mark stages |
| `.ord/git/config-cache` | Deterministic `format = 3` `key = value` lines with LF endings: `format = 3`, `version = <major>.<minor>.<patch>`, `binary = <size> <mtime ns> <escaped path>`, `autocrlf = false\|true\|input`, `eol = native\|lf\|crlf`, `symlinks = true\|false`, `ignorecase = true\|false`, `name`, `email`, `editor`, `excludes_file`, `attributes_file` (each `some <escaped>` or `none`), `object_format = sha1\|sha256`, `ref_storage = files\|reftable`, `sparse_checkout = true\|false`, `worktree = some <escaped>\|none`, `bare = true\|false`, zero or more `filter = <escaped key>=<escaped command>`, `home`, `xdg_config_home`, `git_config_nosystem`, `userprofile` (each `some <escaped>` or `none`), zero or more `file = <size> <mtime ns> <escaped path>`, and zero or more `candidate = present <size> <mtime ns> <escaped path>\|absent <escaped path>` | Rebuildable (`render_cache` in `crates/pqvcs-cli-git/src/git/config.rs`); arbitrary bytes and paths use `display::escape_ascii` so the file is printable ASCII, and an unparseable or stale cache is ignored and rewritten |

## 10. How the worked examples were checked

All 27 cases in the six vector files are shown (Requirements 2.10, 19.2). The worked blocks and known-answer table are verified byte for byte against `crates/pqvcs-kernel/vectors/git/` by the automated integration test in [`format_doc_git.rs`](../../crates/pqvcs-kernel/tests/integration/format_doc_git.rs). The object and payload digests were recomputed over the canonical encodings; the Git_IDs were recomputed over the Git object headers and bodies and checked with `git hash-object`. The repository's [golden tests](../../crates/pqvcs-kernel/tests/integration/golden_git.rs) check all six vector files against both the reference encoder and the kernel.
