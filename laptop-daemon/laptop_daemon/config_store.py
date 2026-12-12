"""
Persistent Assistant Configuration & Voice Activity Store.

Stores user-friendly settings in ~/.config/pixel-gemini-bridge/assistant_config.json
and safely writes API keys into ~/.config/pixel-gemini-bridge/env (chmod 0600).
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .google_cloud_voice import CHIRP3_HD_VOICES, CloudBudgetGuard, GoogleCloudVoiceClient
from .speaker_auth import VoiceprintStore
from .tls import load_env_file

GEMINI_TTS_VOICES = ["Aoede", "Kore", "Puck", "Charon", "Fenrir", "Zephyr"]
SUGGESTED_NAMES = [
    {"name": "Cyrus", "wake_word": "hey cyrus", "note": "Crisp, clear, and easy for voice STT"},
    {"name": "Nova", "wake_word": "hey nova", "note": "Crisp 2-syllable name, 99%+ STT accuracy"},
    {"name": "Atlas", "wake_word": "hey atlas", "note": "Distinct consonants, never confused with Siri"},
    {"name": "Orion", "wake_word": "hey orion", "note": "Cosmic star theme matching COSMIC OS"},
    {"name": "Aria", "wake_word": "hey aria", "note": "Warm, natural conversational feel"},
]

DEFAULT_CONFIG: dict[str, Any] = {
    "owner_name": "",
    "assistant_name": "Cyrus",
    "wake_word": "hey cyrus",
    "ai_provider": "auto",  # auto | claude | gemini
    "gemini_model": "gemini-2.5-flash",
    "claude_model": "claude-sonnet-4-6",
    "claude_haiku_model": "claude-haiku-4-5",
    "claude_opus_model": "claude-opus-4-6",
    "smart_routing_enabled": True,
    "stt_engine": "whisper_local",  # whisper_local (default, offline) | cloud_chirp3_hybrid | cloud_chirp3_always | gemini_audio
    "stt_free_tier_only": True,  # Use Google Chirp 3 strictly within 60 free min/mo, then auto-fallback to local GPU Whisper
    "stt_language": "en-IN",
    "whisper_model": "small",
    "tts_engine": "kokoro",  # kokoro (default, offline 24kHz GPU/CPU) | piper | spd_say | google_cloud_tts | edge_tts | gemini_tts
    "tts_voice": "am_michael",
    "gcp_project_id": "",
    "gcp_region": "us",
    "monthly_budget_usd": 8.50,
    "speak_replies": True,
    "screen_share_enabled": True,
    "followup_seconds": 60,
    "vad_sensitivity": 1.55,
    "voiceprint_enabled": True,
    "voiceprint_threshold": 0.78,
    "local_llm_enabled": False,
    "local_llm_url": "http://127.0.0.1:11434",
    "local_llm_model": "",
    "mic_device": "",
}


class AssistantConfigStore:
    """Thread/process-safe JSON config + env secret updater + voice activity feed."""

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.config_path = config_dir / "assistant_config.json"
        self.env_path = config_dir / "env"
        self.voice_log_path = config_dir / "voice_history.jsonl"

    def load(self) -> dict[str, Any]:
        cfg = dict(DEFAULT_CONFIG)
        if self.config_path.is_file():
            try:
                raw = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    cfg.update({k: v for k, v in raw.items() if k in DEFAULT_CONFIG})
            except Exception:
                pass
        return cfg

    def save(self, updates: dict[str, Any]) -> dict[str, Any]:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        cfg = self.load()
        for k, v in updates.items():
            if k not in DEFAULT_CONFIG:
                continue
            if k == "followup_seconds":
                cfg[k] = max(0, min(180, int(v)))
            elif k == "vad_sensitivity":
                cfg[k] = max(1.15, min(4.0, float(v)))
            elif k == "voiceprint_threshold":
                cfg[k] = round(max(0.25, min(0.95, float(v))), 2)
            elif k == "monthly_budget_usd":
                cfg[k] = round(max(0.50, min(10.0, float(v))), 2)
            elif k in ("speak_replies", "screen_share_enabled", "voiceprint_enabled", "local_llm_enabled", "smart_routing_enabled", "stt_free_tier_only"):
                cfg[k] = bool(v)
            elif isinstance(v, str):
                cfg[k] = v.strip()

        # Optional Google Cloud Service Account JSON (stored chmod 600, auto-detects project_id)
        sa_raw = updates.get("GCP_SERVICE_ACCOUNT_JSON")
        if isinstance(sa_raw, str) and sa_raw.strip():
            gcp_client = GoogleCloudVoiceClient(self.config_dir)
            meta = gcp_client.save_service_account_json(sa_raw.strip())
            if meta.get("project_id") and not cfg.get("gcp_project_id"):
                cfg["gcp_project_id"] = meta["project_id"]

        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        os.replace(tmp, self.config_path)

        # Optional API keys written strictly to chmod 600 env file
        secret_updates = {}
        for key_name in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_CLOUD_API_KEY", "PGB_RELAY_URL"):
            if key_name in updates and isinstance(updates[key_name], str) and updates[key_name].strip():
                secret_updates[key_name] = updates[key_name].strip()
        if secret_updates:
            self._update_env_secrets(secret_updates)
            for k, v in secret_updates.items():
                os.environ[k] = v
        return cfg

    def _update_env_secrets(self, secrets_map: dict[str, str]) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
        if self.env_path.is_file():
            lines = self.env_path.read_text(encoding="utf-8").splitlines()
        remaining = dict(secrets_map)
        new_lines: list[str] = []
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k = stripped.split("=", 1)[0].strip()
                if k in remaining:
                    new_lines.append(f"{k}={remaining.pop(k)}")
                    continue
            new_lines.append(line)
        for k, v in remaining.items():
            new_lines.append(f"{k}={v}")

        tmp = self.env_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, ("\n".join(new_lines) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, self.env_path)
        os.chmod(self.env_path, 0o600)

    def public_state(self) -> dict[str, Any]:
        load_env_file(self.env_path)
        cfg = self.load()
        gcp = GoogleCloudVoiceClient(self.config_dir)
        vp = VoiceprintStore(self.config_dir)
        budget = CloudBudgetGuard(self.config_dir, cap_usd=float(cfg.get("monthly_budget_usd", 8.50)))
        return {
            "config": cfg,
            "voiceprint": vp.status(),
            "keys": {
                "gemini_api_key_set": bool(os.environ.get("GEMINI_API_KEY")),
                "anthropic_api_key_set": bool(os.environ.get("ANTHROPIC_API_KEY")),
                "google_cloud_api_key_set": bool(os.environ.get("GOOGLE_CLOUD_API_KEY")),
                "ant_oauth_logged_in": (Path.home() / ".config/anthropic/credentials/default.json").is_file(),
            },
            "cloud_auth": gcp.auth_info(),
            "cloud_budget": budget.status(cap_override=float(cfg.get("monthly_budget_usd", 8.50))),
            "chirp3_hd_voices": CHIRP3_HD_VOICES,
            "gemini_tts_voices": GEMINI_TTS_VOICES,
            "suggested_names": SUGGESTED_NAMES,
        }

    def append_voice_event(self, event_type: str, **fields: Any) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        entry = {"ts": int(time.time()), "type": event_type, **fields}
        try:
            with self.voice_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
            # Keep file compact (last 100 events)
            lines = self.voice_log_path.read_text(encoding="utf-8").splitlines()
            if len(lines) > 120:
                self.voice_log_path.write_text("\n".join(lines[-80:]) + "\n", encoding="utf-8")
        except OSError:
            pass

    def read_voice_history(self, limit: int = 30) -> list[dict[str, Any]]:
        if not self.voice_log_path.is_file():
            return []
        try:
            lines = self.voice_log_path.read_text(encoding="utf-8").splitlines()[-limit:]
            return [json.loads(line) for line in lines if line.strip()]
        except Exception:
            return []
