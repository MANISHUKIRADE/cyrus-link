# Security Policy

## Security Architecture

Cyrus Link is designed local-first with defense-in-depth:

- **End-to-End Encryption (`PGB-E2EE-v1`)**: Phone-to-laptop traffic uses ephemeral X25519 key exchange, Ed25519 device identity signatures, HKDF-SHA256 session keys, and AES-256-GCM authenticated encryption with SAS verification. Even when using an internet relay, the relay sees only opaque ciphertext.
- **Loopback & CSRF Protection**: `/api/local/*` endpoints bind strictly to `127.0.0.1`, enforce `Host` DNS-rebinding checks, and require `X-Cyrus-Local: 1` on state-changing `POST` requests.
- **Automatic Secret Redaction**: `devops.redact_secrets()` scrubs API keys (`sk-*`, `AIza*`, `AKIA*`, `ghp_*`, `github_pat_*`), Bearer tokens, JWTs, PEM blocks, and `.env` secret assignments from shell outputs, Docker logs, and log watchers before sending context to any LLM.
- **100% Local Biometric Voice Lock**: Speaker verification (`resemblyzer` 256-dim neural GE2E embeddings) runs strictly offline; voiceprint vectors stay on disk under `~/.config/pixel-gemini-bridge/` (chmod `0600`) and are never uploaded.
- **Guarded Execution**: Destructive shell patterns are blocked by default, and protected system ports/services cannot be killed.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Use GitHub's **Private Vulnerability Reporting** ("Security" → "Report a vulnerability") on this repository, and we will respond promptly.
