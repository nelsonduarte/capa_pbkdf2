# Security

## Using `verify` safely (read before storing keys)

`verify(password, salt, iterations, expected)` re-derives a key of
**exactly `expected.length()` bytes** and constant-time-compares it to
`expected`. The comparison length is taken from the stored key, which
has two consequences you must design around:

- **Store a FULL-LENGTH key, derived with the SAME iteration count.**
  `verify` only checks as many bytes as `expected` holds. A **short**
  `expected` checks only that many leading bytes and weakens the check
  in proportion: a 1-byte stored key is roughly a 1-in-256 check (a
  measured 2/256 wrong passwords passed a 1-byte check), a 2-byte key
  1-in-65536, and so on. Use a full-width key (32 bytes for
  HMAC-SHA256) so the check has full strength. Verifying with a
  different iteration count than the key was derived under always
  rejects.

- **An EMPTY stored key is rejected outright (fail closed).** If
  `expected` is empty (or `iterations <= 0`), `verify` returns `false`
  for **any** password. Length is taken from `expected`, so an empty
  stored key would otherwise re-derive an empty key and trivially
  "match", accepting every password (the classic fail-open password
  check). This library rejects that case in code rather than leaving it
  to a caller caveat, but you should still never store an empty key: an
  empty stored key means every login attempt fails, which is a bug in
  your provisioning, not a safe state.

## Verifying the signature of a release

Published release tags are GPG-signed. The publisher's key:

- **Name**: Nelson Duarte (capa-language publisher)
- **Email**: nelson.duarte31@gmail.com
- **Fingerprint**:
  `6C1D 222D 491F B880 31E0  41A5 36CF B426 101A A24B`
- **Public key**: [`publisher.asc`](./publisher.asc) in this
  repository.

The full 40-character fingerprint without spaces:
`6C1D222D491FB88031E041A536CFB426101AA24B`. Use this exact
form in your `capa.toml`'s `verify_key` field (spaces and
colons are also accepted; the manifest parser normalises).

### Import the key

Out-of-band trust path (recommended): clone this repository,
inspect `publisher.asc`, then:

```bash
gpg --import publisher.asc
gpg --fingerprint nelson.duarte31@gmail.com
# Verify the printed fingerprint matches the one above.
```

Or fetch from a keyserver (less trustworthy; verify the
fingerprint independently):

```bash
gpg --recv-keys 6C1D222D491FB88031E041A536CFB426101AA24B
```

### Verify a tag manually

```bash
git clone https://github.com/nelsonduarte/capa_pbkdf2
cd capa_pbkdf2
git verify-tag v0.1.0
# Look for: "Good signature from "Nelson Duarte <...>" [ultimate]"
# and the fingerprint above.
```

### Verify automatically via `capa install`

Declare the fingerprint in your project's `capa.toml`:

```toml
[dependencies.capa_pbkdf2]
git = "https://github.com/nelsonduarte/capa_pbkdf2"
tag = "v0.1.0"
verify_key = "6C1D222D491FB88031E041A536CFB426101AA24B"
```

`capa install` runs `git verify-tag` against your keyring and
refuses to install when the signature is absent, invalid, or
from a different key. Details:
[docs/packages.md in the main Capa repo](https://github.com/nelsonduarte/capa-language/blob/main/docs/packages.md#sources-in-detail).

## Reporting a vulnerability

Use GitHub's private vulnerability reporting channel:

  https://github.com/nelsonduarte/capa_pbkdf2/security/advisories/new

Please include a reproducer if possible and allow up to 7 days
for an initial reply.
