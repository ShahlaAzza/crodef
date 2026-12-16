# Security Policy

## Supported Versions

Security fixes are provided for the latest release on the `main` branch:

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report vulnerabilities privately via GitHub Security Advisories:

- **Private Report:** https://github.com/ShahlaAzza/crodef/security/advisories/new

Include as much detail as possible to help reproduce and assess the issue:
- Affected OS and package (`.deb`, `.exe`, `.apk`, or CLI)
- Steps to reproduce or proof-of-concept
- Potential impact on local shares, pairing trust, or LAN transport

## Architecture & Threat Model

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/PROTOCOL.md](docs/PROTOCOL.md) for details on Crodef's Ed25519 identity pinning, 128-bit single-use QR tokens, X25519 + HKDF-SHA256 SAS pairing, symlink-safe VFS path canonicalization, and per-device ACL enforcement.
