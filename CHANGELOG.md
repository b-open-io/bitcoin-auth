# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.9] - 2026-12-22

### Security
- **Everyone who verifies `brc77` tokens must update to 0.0.9.** It fixes how a token's signature is tied to the public key it names. `bsm` is not affected. Honest tokens stay valid. A range such as `^0.0.8` does not pick up 0.0.9, so change it yourself.

### Added
- `verifyAuthToken(token, target, timePad, bodyEncoding, { maxAgeMinutes })`: refuses a token whose timestamp is further than `maxAgeMinutes` from now. Default unchanged: without it a token does not expire.

### Changed
- A malformed token or signature (either scheme) returns `false` instead of throwing.
- `typescript` is an optional peer dependency.
- `@bsv/sdk` peer range is `^2.0.6 || ^3.0.0 || ^4.0.0`. Tests run against 2.0.6, 2.8.11, 3.2.1 and 4.3.0.
- A BRC-77 signature made for one chosen verifier never verified as a request token; it now returns `false` instead of throwing.
- Development dependencies updated (`@bsv/sdk` 4.3.0, `bun-plugin-dts` 0.4.0).

## [0.0.8] - 2026-03-09

### Changed
- Updated `@bsv/sdk` peer dependency to `^2.0.6` (latest) to fix CVE GHSA-vjpq-xx5g-qvmm (Authentication Signature Data Preparation Vulnerability)

## [0.0.7] - 2026-01-18

### Removed
- Removed encryption module added in 0.0.6 - use `@bsv/sdk` `EncryptedMessage` instead
- bitcoin-auth is now focused solely on authentication (X-Auth-Token)

## [0.0.6] - 2026-01-18

### Added
- Encryption module (removed in 0.0.7 - use `@bsv/sdk` `EncryptedMessage` instead)

## [0.0.5] - 2025-10-21

### Fixed
- Fixed "no secure random number generator" error by marking `@bsv/sdk` as external in the build configuration, preventing it from being bundled and allowing it to properly access Node.js crypto module at runtime.

## [0.0.4] - 2025-05-15

### Added
- Added `test/brc77-tampering.test.ts` to specifically verify that the BRC-77 implementation is not vulnerable to payload tampering.
- Added `test/static-vectors.test.ts` with a comprehensive suite of static test vectors for `getAuthToken` and `verifyAuthToken`, covering various scenarios for BRC-77 and BSM schemes, including timestamp validation and different tampering attempts.
- Enhanced `AuthConfig` to accept an optional `timestamp` parameter, allowing for fixed timestamps during token generation, primarily to support stable static test vector creation.

### Changed
- Modified `getAuthToken`, `getAuthTokenBSM`, and `getAuthTokenBRC77` to utilize the optional `timestamp` from `AuthConfig` if provided, defaulting to the current time otherwise.

### Fixed
- Corrected issues in `test/static-vectors.test.ts` related to the generation and validation of tokens with fixed timestamps, ensuring accurate testing of time-based verification logic.
- Resolved an "Invalid checksum" error in static test vector generation by ensuring valid WIFs are used.

## [0.0.3] - 2025-05-14

### Added
-   Introduced `bodyEncoding` option in `AuthConfig` and related functions (`getAuthToken`, `verifyAuthToken`). This allows the request `body` to be treated as `utf8` (default), `hex`, or `base64` when generating the signature.

### Changed
-   Updated test suite in `test/auth.test.ts` to reflect the new token format and to include comprehensive tests for different `bodyEncoding` options.

### Fixed
-   Removed redundant outer Base64 encoding previously applied to the entire token. The signature within the token remains Base64 encoded as per BSM or BRC-77 requirements.
-   Removed an unused `toUTF8` import from `src/auth.ts`.

---
_Please replace YYYY-MM-DD with the actual release date._ 