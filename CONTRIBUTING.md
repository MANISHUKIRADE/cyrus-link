# Contributing to Cyrus Link

Contributions are welcome — bug fixes, new Linux/DevOps tools, MCP presets, Wayland/Android improvements, and docs!

## Local Development Setup

```bash
# Run Python unit & E2EE integration tests
PYTHONPATH=laptop-daemon python3 -m unittest discover -s laptop-daemon/tests -v

# Check Web PWA JS syntax & WebCrypto <-> Python E2EE interop
node --check web-pwa/app.js
node tests/test_webcrypto_interop.mjs
```

## Guidelines
- Never commit API keys, service account JSONs, `.env` files, or personal voiceprints.
- All shell/DevOps outputs must pass through `redact_secrets()`.
- Add a unit test in `laptop-daemon/tests/test_bridge.py` for new tools or protocol changes.
- Keep PRs focused and small.
