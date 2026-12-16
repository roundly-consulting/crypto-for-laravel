# Changelog

All notable changes to `crypto-for-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

## 2.2.0 - 2026-12-16

### Added

- `Jws::verify()` takes an optional `maxEncodedBytes` cap (default `Jws::MAX_ENCODED_BYTES`, 8 KiB), so a caller verifying a larger signed document, such as an App Store notification, keeps the size check instead of working around it.

## 2.1.0 - 2026-11-08

### Added

- `Crypto::digest()->file($path, $pepper = null)` and `Crypto::digest()->stream($stream, $pepper = null)`
  (`Hash\Digest::file()` / `stream()`): the lower-case hex digest of a file or stream, read in
  fixed-size chunks so memory stays flat for any input size. Same value as `hex()` /
  `withPepper()` for the same bytes, for every `HashAlgorithm`; the optional pepper keys an HMAC
  exactly as `withPepper()` does (only `null` is plain, an empty pepper stays keyed) and is
  `#[SensitiveParameter]`. Hex only: hex-decode the result for raw bytes.
- `stream()` reads from the stream's current position to its end, never rewinds and never closes
  the caller's stream (it is left at its end). `file()` opens anything `fopen()` reads and closes
  its own handle.
- `Hash\UnreadableInputException` (a `CryptoException`): thrown instead of a partial digest for an
  empty or NUL-byte path, a missing file, a directory, a file that cannot be opened, a value that
  is not an open stream, a directory handle, a write-only stream, or a read that stops early.

### Changed

- Maintenance: the PHP 8.6 test job runs on Laravel 13.32 or later (earlier 13.x releases predate
  PHP 8.6).

## 2.0.0 - 2026-11-07

### Changed

- **Breaking:** requires Laravel 13; Laravel 12 is no longer supported. Upgrade the application to Laravel 13 before updating.
- Requires the 2.x releases of the Roundly packages it builds on (their Laravel 13 releases).
- Maintenance: tested on PHP 8.4, 8.5 and 8.6; the test suite runs on Pest 5.

## 1.2.1 - 2026-10-20

### Changed

- `Hmac` signing with an empty key throws: `Hmac::sign()` and `Hmac::signHex()` (and so
  `Crypto::hmac()->sign()` / `signHex()`) raise `Signature\WeakKeyException` ("The HMAC secret
  is empty."), the same exception `HmacSecret::fromString('')` throws. A blank secret is never
  valid. Any non-empty key still works; the 32-byte floor stays on `HmacSecret` only.
- Maintenance: the Composer package description (shown on Packagist) reads "tested" instead of
  "audited".

### Security

- `ConstantTime::equals()` / `constantTimeEquals()` never match an empty known value, and `Hmac`
  verification with an empty key fails, so a blank configured secret can no longer be satisfied by
  an empty submission or a MAC forged with the empty key.

## 1.2.0 - 2026-10-11

### Added

- `Crypto::hkdf($algorithm = Sha256)->derive($ikm, $length, $info = '', $salt = '')`: HKDF
  (RFC 5869) per-purpose subkeys from one root secret, byte-identical to `hash_hkdf()` and pinned
  by the RFC 5869 Appendix A vectors. The input keying material is `#[SensitiveParameter]`, and the
  length is always explicit: `0` (which `hash_hkdf()` reads as one hash length) and anything above
  255 × the hash length throw the new `Hash\InvalidHkdfParameterException`, as does empty input
  keying material.

## 1.1.3 - 2026-10-11

### Changed

- Maintenance: requires the latest roundly packages — package-toolkit `^1.3.0`; dev: testing
  `^1.2.1`.

## 1.1.2 - 2026-10-11

### Security

- Signatures are now `#[SensitiveParameter]` in every frame that receives one, as `Hs::verify()`
  already was: `Rs::verify()`, `Es::verify()`, `EdDSA::verify()`, the `Verifier` contract,
  `KeyVerifier::verify()`, the `Crypto::ecDer()` codec (`fromRaw()`, `toRaw()`, `isValid()`) and
  the `FlattenedJws` constructor. An exception thrown inside a verifier no longer leaves the
  signature in its stack trace, where beside the signing input (`header.payload`) it rebuilt the
  bearer token. The message stays visible; on its own it is no credential. A custom `Verifier`
  implementation must mark its own `$signature` `#[\SensitiveParameter]` too: PHP does not carry
  the attribute over from the interface.

## 1.1.1 - 2026-10-10

### Changed

- Maintenance: `roundly-consulting/package-toolkit-for-laravel` is now required at `^1.3` (was
  `^1.0`); the facade fix below builds on it, so `composer update` pulls it in.

### Security

- Flat `Crypto::` facade calls no longer leave `#[SensitiveParameter]` arguments in the facade's
  stack frame: the key and certificate loaders (`jwkFromArray()`, `jwkFromJson()`,
  `certificate()`, `chainFromX5c()`, `chainFromPemBundle()`), `constantTimeEquals()`,
  `provisioningUri()` and the codecs now hide them there too, as the manager already did; the
  other arguments stay visible. Requires package-toolkit `^1.3`.

## 1.1.0 - 2026-10-10

### Added

- `OkpKey::publicPem()` exports an Ed25519 public key as an RFC 8410 SubjectPublicKeyInfo PEM
  (`-----BEGIN PUBLIC KEY-----`), the same shape `EcKey::publicPem()` and `RsaKey::publicPem()`
  return, so a verifier that loads public keys from PEM can take an EdDSA key too. It works on a
  public-only key and needs neither ext-sodium nor ext-openssl.

### Changed

- Documentation: the `Secret` docblock states that `Totp` and `Hotp` need a secret of at least 16
  base32 characters (80 bits); the default 32 qualifies.

### Security

- `ConstantTime::equals()` and `Crypto::constantTimeEquals()` mark the known value
  `#[\SensitiveParameter]` as well as the user value. The expected secret, MAC, token or OTP no
  longer shows up in stack traces, error reports or `debug_backtrace()` output. `Hmac::verify()` and
  `Hs::verify()` also mark the submitted signature.
- Secrets no longer leak through a frame below a marked parameter. The codecs (`Base32`, `Base64`,
  `Base64Url`, `Hex` and the `Crypto::*Encode()` / `*Decode()` methods), the data passed to
  `Digest::raw()`, `hex()` and `withPepper()`, and the token passed to `Jws::verify()` are now
  marked too. Before, an OTP secret that failed to decode (one copied with spaces, say) appeared in
  the exception trace of `Totp::verify()`, `Hotp::at()` and `ProvisioningUri::totp()`.
- Loaders of public material mark their input too, because private keys come in the same
  formats: `RsaKey::public()`, `EcKey::public()`, `OkpKey::ed25519()`, `Jwk::fromArray()` /
  `fromJson()`, `Certificate::fromPem()` / `fromDer()` / `fromBase64()` and `Chain::fromPems()` /
  `fromX5c()` / `fromPemBundle()`, with their `Crypto::keys()`, `Crypto::x509()`,
  `Crypto::jwkFrom*()`, `Crypto::certificate()` and `Crypto::chainFrom*()` forms. A private key
  handed to one by mistake (the wrong file, a key-only bundle, a private or symmetric JWK) no
  longer shows up in the trace of the exception that refuses it.

## 1.0.1 - 2026-10-05

### Changed

- `TestCertificateChain::fingerprints()` and `pinnedFingerprints()` default to SHA-256, like
  `Chain::fingerprints()`. Pass `HashAlgorithm::Sha1` where your verifier pins SHA-1.
- `ProvisioningUri::totp()` (and `Crypto::provisioningUri()`) writes the secret uppercase and
  unpadded. Update any snapshot that pinned a lowercase or padded secret in the URI.
- On a local disk, `fromStorageOrGenerate()` keeps an empty `<key>.lock` file next to the key it
  generates. Leave it in place.
- Maintenance: `composer.json` `homepage` and `support.docs` now point to the documentation site.
- Documentation: the README banner uses an absolute image URL, so it also renders on Packagist and
  other sites.

### Fixed

- Concurrent first boots calling `fromStorageOrGenerate()` (`HmacSecret`, `RsaKey`, `EcKey`,
  `OkpKey`) now share one key: generation runs under a lock, re-checks the disk and returns the key
  read back from it. Before, the last write won and the other processes kept signing with a key
  that was no longer on disk.
- `OkpKey::fromSecretKey()` throws `KeyLoadException` when the secret key's public half does not
  belong to its seed, instead of loading a key whose signatures nothing verifies.
- `Jws::sign()` always encodes the claims as a JSON object. Claims keyed `0, 1, …` used to become a
  JSON array that `verify()` rejected.
- `Chain`, `Chain::fromX5c()` and `Chain::fromPems()` (and `Crypto::x509()->chain()`) throw
  `InvalidChainException` for a gapped or string-keyed array, or an entry of the wrong type,
  instead of failing later with an undefined index or a `TypeError`.
- `ProvisioningUri::totp()` rejects an empty or non-base32 secret instead of building a URI an
  authenticator app enrols but `Totp` can never verify.

### Security

- `Hotp` and `Totp` throw `InvalidOtpParameterException` for a secret that is empty, shorter than
  10 bytes (80 bits) or all zero bytes. Those secrets produced codes anyone could compute. Secrets
  from `Secret::base32()` (160 bits by default) and the common 16-character secrets are unaffected.
- `fromStorageOrGenerate()` on a local disk writes a new key to an owner-only temporary file and
  renames it into place, so the key is never readable by others or half-written, and a failed
  write leaves nothing behind for the next boot to adopt.
- `HmacSecret::fromString()` no longer opens a `file://` path passed in as the secret.
- `HmacSecret::$value` and `OkpKey::$secretKey` are `private(set)`: still readable, but no longer
  writable from outside, so a validated key cannot be swapped for an unchecked one.

## 1.0.0 - 2026-10-03

Initial public release.

### Added

- JWS / JOSE compact and flattened signing with strict verification: HS256/384/512,
  RS256/384/512, ES256/384/512 and EdDSA (Ed25519).
- JWK (RFC 7517) public-key serialization both ways, with RFC 7638 thumbprints and a strict parser.
- X.509 certificate and chain primitives — fingerprints, subject/issuer/SAN, validity dates,
  public keys, extensions, `x5c` / PEM / DER — plus a strict, bounded ASN.1 / DER decoder.
- HOTP and TOTP one-time passwords (RFC 4226 / RFC 6238) on a native base32 codec.
- WebAuthn support: COSE key parsing (P-256/384/521, RSA, Ed25519), a defensive CBOR decoder and
  signature verification.
- HMAC signing and verification, deterministic digests with an optional pepper, and
  constant-time comparisons.
- Authenticated encryption, RFC 5116 `AEAD_AES_256_GCM` (`Aead\Aes256Gcm`, `Crypto::aes256Gcm()`):
  associated data binds a ciphertext to its context; proven against the GCM specification's
  AES-256 vectors and Wycheproof's AES-256-GCM corpus.
- CSPRNG helpers for random bytes, URL-safe / numeric / alphanumeric tokens and base32 secrets.
- Strict codecs: base64url, standard padded base64, base32 and hex.
- Key classes (`HmacSecret`, `RsaKey`, `EcKey`, `OkpKey`) with validated loaders from a
  filesystem disk or your own config key, plus key generators.
- A `Crypto` facade fronting the whole toolbox; every primitive also works on its own, with no
  config file and no env keys — keys are always explicit arguments.
- Facade sub-accessors, so the facade can build every key its own signers take:
  `Crypto::keys()->rsa()` / `ec()` / `ed25519()` / `hmac()` (load from PEM, disk or your config,
  generate, or generate-and-persist on first boot), `Crypto::random()` (bytes, URL-safe /
  numeric / alphanumeric / custom-alphabet tokens, base32 secrets), `Crypto::x509()` (PEM, DER
  and `x5c` certificates, plus `chain()`) and `Crypto::ecDer()` (ECDSA raw ↔ DER).
- Testing helpers: ephemeral keys, known OTP vectors and opt-in Pest expectations for your suites.
