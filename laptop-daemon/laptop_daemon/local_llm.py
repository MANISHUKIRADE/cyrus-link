"""
Local LLM Connector for Cyrus Central-Brain Orchestration.

Allows Claude or Gemini (the central orchestrator brain) to assign heavy, bulk,
private, or offline subtasks (summarization, drafting, log parsing, entity extraction)
to a local LLM running on the laptop at $0 API cost.

Supports:
- Ollama (default http://127.0.0.1:11434 -> /api/tags & /api/chat)
- Any OpenAI-compatible local server (llama.cpp, LM Studio, vLLM -> /v1/models & /v1/chat/completions)
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any


def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


class LocalLLMConnector:
    """Zero-dependency HTTP connector for Ollama and OpenAI-compatible local LLMs."""

    def __init__(self, base_url: str = "http://127.0.0.1:11434", default_model: str = ""):
        self.base_url = (base_url or "http://127.0.0.1:11434").rstrip("/")
        self.default_model = default_model.strip()

    def _get_json(self, url: str, timeout: float = 2.5) -> dict[str, Any] | None:
        try:
            req = urllib.request.Request(url, method="GET")
            with _no_proxy_opener().open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except Exception:
            return None

    def _post_json(self, url: str, body: dict[str, Any], timeout: float = 90.0) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with _no_proxy_opener().open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}")

    def status(self, base_url: str | None = None, preferred_model: str | None = None) -> dict[str, Any]:
        url = (base_url or self.base_url).rstrip("/")
        pref = (preferred_model if preferred_model is not None else self.default_model).strip()

        # 1. Try Ollama (/api/tags)
        ollama = self._get_json(f"{url}/api/tags", timeout=2.0)
        if isinstance(ollama, dict) and isinstance(ollama.get("models"), list):
            models = [str(m.get("name") or m.get("model") or "") for m in ollama["models"] if m]
            models = [m for m in models if m]
            active = pref if (pref and pref in models) else (models[0] if models else pref)
            return {
                "ok": True,
                "online": True,
                "api_type": "ollama",
                "base_url": url,
                "models": models,
                "active_model": active,
            }

        # 2. Try OpenAI-compatible (/v1/models)
        oai = self._get_json(f"{url}/v1/models", timeout=2.0)
        if isinstance(oai, dict) and isinstance(oai.get("data"), list):
            models = [str(m.get("id") or "") for m in oai["data"] if m.get("id")]
            active = pref if (pref and pref in models) else (models[0] if models else pref)
            return {
                "ok": True,
                "online": True,
                "api_type": "openai_compat",
                "base_url": url,
                "models": models,
                "active_model": active,
            }

        return {
            "ok": True,
            "online": False,
            "api_type": "none",
            "base_url": url,
            "models": [],
            "active_model": pref,
        }

    def delegate_task(
        self,
        task: str,
        context: str = "",
        model: str = "",
        system_prompt: str = "",
        base_url: str | None = None,
        timeout: float = 90.0,
    ) -> dict[str, Any]:
        """Execute a delegated subtask on the local LLM and return reply + token counts."""
        t0 = time.time()
        st = self.status(base_url=base_url, preferred_model=model or self.default_model)
        if not st["online"]:
            return {
                "ok": False,
                "error": f"Local LLM server not reachable at {st['base_url']}. Start Ollama or configure a local endpoint.",
            }
        chosen_model = (model or st["active_model"] or "").strip()
        if not chosen_model:
            return {"ok": False, "error": "No local LLM models available. Pull a model in Ollama first."}

        sys_text = (
            system_prompt.strip()
            or "You are a fast local worker LLM executing a delegated subtask for Cyrus. "
            "Be accurate, concise, and return plain text without markdown clutter."
        )
        user_msg = f"Task:\n{task.strip()}"
        if context.strip():
            user_msg += f"\n\nContext:\n{context.strip()[:12000]}"

        messages = [
            {"role": "system", "content": sys_text},
            {"role": "user", "content": user_msg},
        ]

        try:
            if st["api_type"] == "ollama":
                resp = self._post_json(
                    f"{st['base_url']}/api/chat",
                    {
                        "model": chosen_model,
                        "messages": messages,
                        "stream": False,
                        "options": {"temperature": 0.3},
                    },
                    timeout=timeout,
                )
                reply = str((resp.get("message") or {}).get("content") or "").strip()
                in_tok = int(resp.get("prompt_eval_count") or 0)
                out_tok = int(resp.get("eval_count") or 0)
            else:
                resp = self._post_json(
                    f"{st['base_url']}/v1/chat/completions",
                    {
                        "model": chosen_model,
                        "messages": messages,
                        "temperature": 0.3,
                        "stream": False,
                    },
                    timeout=timeout,
                )
                choices = resp.get("choices") or []
                reply = str(((choices[0].get("message") or {}).get("content") if choices else "") or "").strip()
                usage = resp.get("usage") or {}
                in_tok = int(usage.get("prompt_tokens") or 0)
                out_tok = int(usage.get("completion_tokens") or 0)

            return {
                "ok": True,
                "provider": "local_llm",
                "api_type": st["api_type"],
                "model": chosen_model,
                "reply": reply,
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cost_usd": 0.0,
                "duration_ms": int((time.time() - t0) * 1000),
            }
        except (urllib.error.URLError, TimeoutError, Exception) as exc:
            return {"ok": False, "error": f"Local LLM error: {exc}", "model": chosen_model}
