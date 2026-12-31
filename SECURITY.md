# Security Policy

## Security Overview

Harbor is designed as an offline-first, local-only Windows desktop application:

- **Authenticated Encryption**: Local records, notes, attachments, audit logs, and backups are encrypted with modern industry-standard authenticated encryption and a memory-hard key derivation function.
- **Zero Cloud & Offline Runtime**: Harbor opens no local network servers, makes no outbound network requests, and does not collect telemetry.
- **OS-Level Protections**: Harbor applies owner-only local directory permissions, restricts screen capture by default, excludes copied secrets from clipboard history and cloud sync with automatic clearing, and locks down the embedded WebView2 surface with a strict Content Security Policy.
- **Safe Media Handling**: Imported files are validated before processing, and redacted image exports are re-encoded from flattened pixels without original metadata.

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details. Instead, report it privately to the repository maintainer with a brief summary, affected version, and reproduction steps so it can be assessed and patched responsibly.

## Supported Versions

Security updates are provided for the latest release on the `main` branch.
