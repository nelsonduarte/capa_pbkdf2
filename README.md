# capa_pbkdf2

Pure-Capa **PBKDF2-HMAC-SHA256** (RFC 8018), a password-based key
derivation function. Zero capabilities: every entry point is a
`(List<Int>, ...) -> List<Int>` (or `Bool`) over bytes. Nothing here can
touch the filesystem, the network, the clock, randomness, or anything
else; the library holds no authority and reads no global state.
`capa --manifest` proves it (see [Audit claim](#audit-claim)). Output is
byte-identical on the Python and Wasm backends.

This library **composes [`capa_hash`](https://github.com/nelsonduarte/capa_hash)**:
its `hmac_sha256_bytes` is the pseudorandom function (PRF) that PBKDF2
iterates, and its `@constant_time` `bytes_equal` is the comparison in
the password-check path. `capa_hash` is itself pure, so depending on it
adds no capability.

This is a **reference implementation, verified against the well-known
PBKDF2-HMAC-SHA256 test vectors and against Python's
`hashlib.pbkdf2_hmac` over many inputs**, but **not audited by a
cryptographer**. See [Honest posture](#honest-posture) before relying on
this for anything security-critical.

## Status

v0.1 (seed library). Scope, fixed by design:

- **PBKDF2-HMAC-SHA256** (RFC 8018 section 5.2): derive a key of any
  length from a password, a salt, and an iteration count, over bytes or
  a UTF-8 String.
- **Constant-time verify**: re-derive and compare against a stored key
  with no early-out and no branch on byte content (via `capa_hash`).

Out of scope, by design:

- **Other PRFs (PBKDF2-HMAC-SHA1, -SHA512).** SHA-256 is the PRF here.
  SHA-1 is deprecated; SHA-512's 64-bit lanes are out of scope in
  `capa_hash`.
- **bcrypt, scrypt, Argon2.** Memory-hard KDFs are separate designs with
  separate guarantees. PBKDF2 is CPU-hard only; prefer Argon2id for new
  systems where available.
- **Salt generation.** A salt must be random and unique per password.
  Generating one needs a randomness capability, which a pure library
  cannot (and should not) hold. Generate the salt in your capability-
  holding code and pass it in as bytes.

## Quick start

```capa
import capa_pbkdf2.pbkdf2

fun main(stdio: Stdio)
    let password = "correct horse battery staple"
    let salt = "per-user-random-salt".bytes()   // random + unique per user
    let iterations = 600000                       // tune to your hardware
    let dk_len = 32

    // Derive a 32-byte key and render it as hex for storage.
    let key = pbkdf2_sha256_hex(password.bytes(), salt, iterations, dk_len)
    stdio.println(key)

    // At login: re-derive and compare in CONSTANT TIME.
    let stored = pbkdf2_sha256(password.bytes(), salt, iterations, dk_len)
    stdio.println("${verify(password.bytes(), salt, iterations, stored)}")  // true
```

The full runnable example is [`example.capa`](./example.capa); it
derives a key, prints it hex, and verifies a correct and a wrong
password.

```bash
capa --run example.capa
capa --wasm --run example.capa   # byte-identical output
```

## Install via capa.toml

```toml
[dependencies.capa_pbkdf2]
git = "https://github.com/nelsonduarte/capa_pbkdf2"
tag = "v0.1.0"
verify_key = "6C1D222D491FB88031E041A536CFB426101AA24B"
```

`capa install` also fetches this library's own runtime dependency,
`capa_hash` (pinned to `v0.1.2` and verified against the same publisher
key), and runs `git verify-tag` on each. Import the publisher's key
first (see [`SECURITY.md`](SECURITY.md) for the fingerprint provenance
and `gpg --import` instructions).

## API surface

From `capa_pbkdf2.pbkdf2`:

```capa
// PBKDF2-HMAC-SHA256: `iterations` rounds, `dk_len` output bytes.
pub fun pbkdf2_sha256(password: List<Int>, salt: List<Int>, iterations: Int, dk_len: Int) -> List<Int>

// Same, rendered as lowercase hex (two chars per byte).
pub fun pbkdf2_sha256_hex(password: List<Int>, salt: List<Int>, iterations: Int, dk_len: Int) -> String

// Convenience: UTF-8-encode the String password, then pbkdf2_sha256.
pub fun derive(password: String, salt: List<Int>, iterations: Int, dk_len: Int) -> List<Int>

// Re-derive dk_len = length(expected) and CONSTANT-TIME compare.
pub fun verify(password: List<Int>, salt: List<Int>, iterations: Int, expected: List<Int>) -> Bool
```

Bytes are `List<Int>`, each element in `0..255`. `derive` takes the
password as a `String` and hashes its UTF-8 bytes via `String.bytes()`;
the salt is always raw bytes, because a salt is not text (build it from
a random source and pass it in, or use `"...".bytes()` for a fixed test
salt).

`verify` is the password-check path: it re-derives a key of
`length(expected)` bytes under the same salt and iteration count and
compares it to `expected` with `capa_hash`'s `bytes_equal`, **never
`==`**. The ordinary `==` short-circuits at the first differing byte, so
its run time leaks the length of the matching prefix (CWE-208);
`bytes_equal` XORs every byte pair and OR-accumulates across the whole
input with no early return. Always verify a password this way.

> **`verify` compares exactly `expected.length()` bytes.** The caller
> **MUST** store a **full-length** key derived with the **same iteration
> count**, and pass it whole as `expected`. A **short** `expected` only
> checks that many leading bytes, so the check is weakened in proportion
> to how much you truncated (a 1-byte `expected` is a ~1-in-256 check).
> An **empty** `expected` is rejected outright (`verify` returns `false`
> for any password): see [Error posture](#error-posture).

> **Byte contract (read this if you pass `List<Int>` directly).** Every
> element of a byte input **must be in `0..255`**. A value outside that
> range is **silently masked to its low 8 bits** (`x & 0xFF`) by the
> underlying HMAC, with no error, identically on both backends. Derive
> bytes from a `String` (via `derive` or `String.bytes()`) or from a
> source you have already constrained to `0..255`.

### Error posture

`pbkdf2_sha256` requires `iterations >= 1` and `dk_len >= 1`. If either
is `<= 0` it returns an **empty list** rather than trapping: a caller
that passes a degenerate parameter gets a defined, backend-identical
result instead of a partial key dressed up as valid.

`verify` **fails closed**: it returns `false` outright when `expected`
is empty or `iterations <= 0`, so a degenerate parameter can never
accept. This matters because the derivation length is taken from
`expected`: an **empty** stored key would otherwise re-derive an
**empty** key that trivially "matches", accepting **any** password (the
classic fail-open password check). The guard turns that into a hard
reject in the code, not a caveat the caller has to remember. A real,
non-empty stored key verifies exactly as before.

## Implementation notes

PBKDF2 (RFC 8018 section 5.2) derives the key as
`DK = T_1 || T_2 || ...`, truncated to `dk_len`, where each 32-byte
block is

```
T_i = U_1 xor U_2 xor ... xor U_c
U_1 = HMAC(password, salt || INT(i))
U_j = HMAC(password, U_(j-1))
```

`INT(i)` is the 4-octet big-endian encoding of the 1-based block index,
and `c` is `iterations`. The PRF is HMAC-SHA256 from `capa_hash`, so
`hLen = 32` and each block is 32 bytes; the implementation derives whole
blocks until it has at least `dk_len` bytes, then truncates. Every XOR
result and salt byte is masked to 8 bits (`& 0xFF`) for backend parity.
There is no secret-dependent control flow: the loops are bounded by the
public `iterations`, `dk_len`, and block count.

## Verification

The algorithm was written **oracle-first**: a from-scratch Python
reference ([`tools/pbkdf2_ref.py`](./tools/pbkdf2_ref.py)) mirrors the
exact decomposition used in Capa (the `INT(i)` encoding, the `U_1..U_c`
chain, the `T_i` XOR fold, block concatenation and truncation) and is
cross-checked against Python's `hashlib.pbkdf2_hmac` before any Capa
code was written. It is a debug anchor that lives in `tools/`: it is
**not Capa code**, the toolchain only ever loads `.capa` modules, so it
is never parsed, type-checked, or executed and has no effect on a
consumer of this library. (`.gitattributes` also marks `tools/`
`export-ignore`, so it is left out of the SLSA-attested release
tarball.) The Capa suite then re-asserts the same vectors on both
backends:

- **Standard PBKDF2-HMAC-SHA256 vectors:** `P="password"`, `S="salt"`
  with `c = 1`, `c = 2`, and `c = 4096` at `dkLen = 32`, plus the longer
  `P="passwordPASSWORD..."`, `S="saltSALT..."` at `c = 4096`,
  `dkLen = 40`.
- **Block concatenation:** `dkLen = 64` (exactly two 32-byte PRF blocks)
  and `dkLen = 20` (truncation inside the first block), each
  oracle-checked, plus explicit length assertions.
- **`derive`:** a UTF-8 password (`café`) hashed over the same bytes as
  the oracle, and shown equal to `pbkdf2_sha256` over `.bytes()`.
- **`verify`:** correct full-length key accepts; wrong password, wrong
  salt, wrong iteration count, and a single flipped expected byte all
  reject; a degenerate `iterations = 0` rejects a real stored key; and
  an **empty** `expected` is rejected at every iteration count
  (`c = 4, 0, -1`), so an empty stored key never accepts.
- **Error posture:** `iterations <= 0` and `dk_len <= 0` both yield an
  empty list.

Iteration counts in the suite are small (`1, 2, 4, 4096`) so `capa test`
stays fast.

```bash
capa test          # Python backend
capa test --both   # Python + Wasm, byte-identical stdout required
```

Current output of `capa test --both`:

```
capa test: 1 file(s) under .../capa_pbkdf2/tests [backend: python+wasm]
test_pbkdf2.capa ... ok
1 test(s): 1 passed, 0 failed
```

`capa_test` is declared under `[dev-dependencies]` with the same
git + tag + verify_key shape as any published dependency, so
`capa install` runs the full three-layer check (lockfile SHA + GPG tag
signature + SLSA L2 provenance) on it. Dev-dependencies are resolved
only when this repository is the install root, so a consumer of
`capa_pbkdf2` never fetches the test library.

## Audit claim

A key-derivation library is exactly the kind of dependency a
supply-chain attacker wants to own, so this one proves the empty claim
about itself. `capa --manifest` over the library module reports, for
every function in `pbkdf2`:

```
declared_capabilities:                []
transitively_reachable_capabilities:  []
has_unsafe:                           false
user_defined_capabilities:            []
```

0 functions with capabilities, 0 crossing `unsafe`, including through
the composed `capa_hash` PRF and comparison (both themselves pure). The
only capabilities anywhere in this repository are in the example and are
the example's own (`Stdio` to print). A program using `capa_pbkdf2`
declares only the authority its own code needs.

## Honest posture

- **Verified, not audited.** The output is checked against the well-known
  PBKDF2-HMAC-SHA256 vectors and against Python's `hashlib.pbkdf2_hmac`
  over many inputs, on both backends. It has **not** been reviewed by a
  cryptographer, fuzzed, or hardened against implementation attacks
  beyond what the language model provides.
- **PBKDF2 is CPU-hard, not memory-hard.** It resists brute force only
  by making each guess cost `iterations` PRF calls. Choose a large count
  (hundreds of thousands for HMAC-SHA256 on current hardware) and raise
  it over time. For new systems, a memory-hard KDF (Argon2id, scrypt)
  resists GPU/ASIC attackers better; PBKDF2 remains the right choice for
  FIPS-constrained or interoperability contexts.
- **Salt handling is the caller's job.** Use a cryptographically random,
  unique salt per password (at least 16 bytes) and store it alongside
  the derived key. This library takes the salt as bytes and never
  generates one (generating randomness needs a capability a pure library
  cannot hold).
- **What `@constant_time` does and does not promise.** The `verify`
  comparison uses `capa_hash`'s `bytes_equal`, which carries the
  `@constant_time` marker: no `@secret`-labelled value steers a branch
  or indexes memory inside it. That removes the source-level
  prefix-length oracle. It does **not** promise constant time against
  cache effects or micro-architectural side channels, and the
  derivation itself is not marked constant-time (its cost is
  deliberately data-independent but proportional to `iterations`). See
  `capa_hash`'s README for the precise scope.

## License

MIT. See [`LICENSE`](./LICENSE). Release tags are GPG-signed; see
[`SECURITY.md`](./SECURITY.md) for the fingerprint and verification
instructions.
