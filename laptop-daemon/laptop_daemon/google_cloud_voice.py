"""
Google Cloud Speech-to-Text V2 (Chirp 3) + Cloud Text-to-Speech (Chirp 3: HD)
with Zero-Bloat Direct REST Auth (Service Account RS256 JWT / ADC) and a
Hard Monthly Budget Guardrail (keeps spending strictly under $10/month).
"""

from __future__ import annotations

import base64
import datetime
import io
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import wave
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# Conservative pricing constants (Google Cloud STT V2 chirp_3 + TTS Chirp 3: HD)
STT_USD_PER_SECOND = 0.016 / 60.0        # $0.016 / min
TTS_FREE_CHARS_PER_MONTH = 1_000_000     # 1M characters/month free tier for Chirp 3: HD
TTS_USD_PER_CHAR_OVER_FREE = 30.0 / 1_000_000.0
DEFAULT_MONTHLY_CAP_USD = 8.50           # Hard app cap with safety buffer below $10/mo

CHIRP3_HD_VOICES = [
    "en-IN-Chirp3-HD-Charon",
    "en-IN-Chirp3-HD-Aoede",
    "en-IN-Chirp3-HD-Puck",
    "en-IN-Chirp3-HD-Kore",
    "en-IN-Chirp3-HD-Fenrir",
    "en-IN-Chirp3-HD-Leda",
    "en-US-Chirp3-HD-Charon",
    "en-US-Chirp3-HD-Aoede",
    "en-US-Chirp3-HD-Puck",
    "en-US-Chirp3-HD-Kore",
]


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class CloudBudgetGuard:
    """Tracks monthly Google Cloud STT/TTS usage and enforces a hard USD cap."""

    def __init__(self, config_dir: Path, cap_usd: float = DEFAULT_MONTHLY_CAP_USD):
        self.path = config_dir / "cloud_usage.json"
        self.cap_usd = max(0.50, min(10.0, float(cap_usd)))

    @staticmethod
    def _month_key() -> str:
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")

    def _load(self) -> dict[str, Any]:
        month = self._month_key()
        default = {"month": month, "stt_seconds": 0.0, "tts_chars": 0, "stt_requests": 0, "tts_requests": 0}
        if not self.path.is_file():
            return default
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if data.get("month") != month:
                return default
            return {**default, **data}
        except Exception:
            return default

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    @staticmethod
    def compute_costs(stt_seconds: float, tts_chars: int) -> tuple[float, float, float]:
        stt_usd = max(0.0, float(stt_seconds)) * STT_USD_PER_SECOND
        billable_chars = max(0, int(tts_chars) - TTS_FREE_CHARS_PER_MONTH)
        tts_usd = billable_chars * TTS_USD_PER_CHAR_OVER_FREE
        return stt_usd, tts_usd, stt_usd + tts_usd

    def has_free_stt(self, est_seconds: float) -> bool:
        """True if this STT call stays strictly within Google Cloud's 60 free minutes/month."""
        d = self._load()
        return (float(d["stt_seconds"]) + max(1.0, float(est_seconds))) <= 3600.0

    def can_spend_stt(self, est_seconds: float, cap_override: float | None = None) -> bool:
        cap = self.cap_usd if cap_override is None else max(0.50, min(10.0, float(cap_override)))
        d = self._load()
        _, _, projected = self.compute_costs(d["stt_seconds"] + max(1.0, est_seconds), d["tts_chars"])
        return projected <= cap

    def can_spend_tts(self, char_count: int, cap_override: float | None = None) -> bool:
        cap = self.cap_usd if cap_override is None else max(0.50, min(10.0, float(cap_override)))
        d = self._load()
        # Within the 1M/mo free tier, TTS costs $0.00!
        if d["tts_chars"] + max(0, char_count) <= TTS_FREE_CHARS_PER_MONTH:
            return True
        _, _, projected = self.compute_costs(d["stt_seconds"], d["tts_chars"] + max(0, char_count))
        return projected <= cap

    def record_stt(self, seconds: float) -> dict[str, Any]:
        d = self._load()
        d["stt_seconds"] = round(float(d["stt_seconds"]) + max(1.0, float(seconds)), 2)
        d["stt_requests"] = int(d["stt_requests"]) + 1
        self._save(d)
        return self.status()

    def record_tts(self, chars: int) -> dict[str, Any]:
        d = self._load()
        d["tts_chars"] = int(d["tts_chars"]) + max(0, int(chars))
        d["tts_requests"] = int(d["tts_requests"]) + 1
        self._save(d)
        return self.status()

    def status(self, cap_override: float | None = None) -> dict[str, Any]:
        cap = self.cap_usd if cap_override is None else max(0.50, min(10.0, float(cap_override)))
        d = self._load()
        stt_usd, tts_usd, total_usd = self.compute_costs(d["stt_seconds"], d["tts_chars"])
        return {
            "month": d["month"],
            "stt_seconds": round(float(d["stt_seconds"]), 1),
            "stt_minutes": round(float(d["stt_seconds"]) / 60.0, 2),
            "stt_free_remaining_minutes": round(max(0.0, 3600.0 - float(d["stt_seconds"])) / 60.0, 2),
            "stt_requests": int(d["stt_requests"]),
            "stt_usd": round(stt_usd, 4),
            "tts_chars": int(d["tts_chars"]),
            "tts_free_remaining": max(0, TTS_FREE_CHARS_PER_MONTH - int(d["tts_chars"])),
            "tts_requests": int(d["tts_requests"]),
            "tts_usd": round(tts_usd, 4),
            "total_usd": round(total_usd, 4),
            "cap_usd": round(cap, 2),
            "pct_used": round(min(100.0, (total_usd / cap) * 100.0), 1) if cap > 0 else 100.0,
            "capped": total_usd >= cap,
        }


class GoogleCloudVoiceClient:
    """Direct REST client for Google Cloud STT V2 (chirp_3) and TTS (Chirp 3: HD)."""

    def __init__(
        self,
        config_dir: Path,
        budget_guard: CloudBudgetGuard | None = None,
        http_fn: Callable[[str, dict[str, Any], dict[str, str]], dict[str, Any]] | None = None,
    ):
        self.config_dir = config_dir
        self.sa_path = config_dir / "gcp_service_account.json"
        self.budget = budget_guard or CloudBudgetGuard(config_dir)
        self._http_fn = http_fn or self._default_http_post
        self._cached_token: str = ""
        self._token_expires: float = 0.0

    def save_service_account_json(self, raw_json: str) -> dict[str, str]:
        parsed = json.loads(raw_json)
        if parsed.get("type") != "service_account" or not parsed.get("private_key") or not parsed.get("client_email"):
            raise ValueError("Invalid Google Cloud Service Account JSON (missing private_key/client_email)")
        self.config_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.sa_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(parsed, indent=2).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, self.sa_path)
        os.chmod(self.sa_path, 0o600)
        self._cached_token = ""
        self._token_expires = 0.0
        return {
            "project_id": str(parsed.get("project_id", "")),
            "client_email": str(parsed.get("client_email", "")),
        }

    def _find_credentials_file(self) -> Path | None:
        if self.sa_path.is_file():
            return self.sa_path
        env_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
        if env_path and Path(env_path).is_file():
            return Path(env_path)
        adc_path = Path.home() / ".config/gcloud/application_default_credentials.json"
        if adc_path.is_file():
            return adc_path
        return None

    def auth_info(self) -> dict[str, Any]:
        cred_file = self._find_credentials_file()
        project = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        kind = None
        if cred_file is not None:
            try:
                data = json.loads(cred_file.read_text(encoding="utf-8"))
                kind = data.get("type")
                if not project:
                    project = str(data.get("project_id") or data.get("quota_project_id") or "")
            except Exception:
                pass
        return {
            "configured": bool(cred_file or os.environ.get("GOOGLE_CLOUD_API_KEY")),
            "stt_v2_ready": bool(cred_file and project),
            "tts_ready": bool(cred_file or os.environ.get("GOOGLE_CLOUD_API_KEY")),
            "auth_type": kind or ("api_key" if os.environ.get("GOOGLE_CLOUD_API_KEY") else None),
            "project_id": project,
        }

    def _default_http_post(
        self, url: str, body: dict[str, Any], headers: dict[str, str]
    ) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _exchange_form(self, url: str, form: dict[str, str]) -> dict[str, Any]:
        encoded = urllib.parse.urlencode(form).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=encoded,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_access_token_and_project(self, project_override: str = "") -> tuple[str | None, str]:
        cred_file = self._find_credentials_file()
        project = project_override.strip() or os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        if not cred_file:
            return None, project

        data = json.loads(cred_file.read_text(encoding="utf-8"))
        if not project:
            project = str(data.get("project_id") or data.get("quota_project_id") or "")

        now = time.time()
        if self._cached_token and now < self._token_expires - 60:
            return self._cached_token, project

        if data.get("type") == "service_account":
            header = _b64u(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
            iat = int(now)
            claims = _b64u(
                json.dumps(
                    {
                        "iss": data["client_email"],
                        "scope": "https://www.googleapis.com/auth/cloud-platform",
                        "aud": data.get("token_uri", "https://oauth2.googleapis.com/token"),
                        "iat": iat,
                        "exp": iat + 3600,
                    },
                    separators=(",", ":"),
                ).encode()
            )
            signing_input = f"{header}.{claims}".encode("ascii")
            priv_key = serialization.load_pem_private_key(
                data["private_key"].encode("utf-8"), password=None
            )
            sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
            assertion = f"{header}.{claims}.{_b64u(sig)}"
            tok = self._exchange_form(
                data.get("token_uri", "https://oauth2.googleapis.com/token"),
                {
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                },
            )
            self._cached_token = str(tok["access_token"])
            self._token_expires = now + int(tok.get("expires_in", 3600))
            return self._cached_token, project

        if data.get("type") == "authorized_user" and data.get("refresh_token"):
            tok = self._exchange_form(
                "https://oauth2.googleapis.com/token",
                {
                    "client_id": data["client_id"],
                    "client_secret": data["client_secret"],
                    "refresh_token": data["refresh_token"],
                    "grant_type": "refresh_token",
                },
            )
            self._cached_token = str(tok["access_token"])
            self._token_expires = now + int(tok.get("expires_in", 3600))
            return self._cached_token, project

        return None, project

    def recognize_chirp3(
        self,
        pcm_16k_mono: bytes,
        language_code: str = "en-IN",
        region: str = "us",
        project_override: str = "",
        cap_override: float | None = None,
        free_tier_only: bool = False,
    ) -> tuple[str | None, str | None]:
        """
        Transcribe 16kHz LINEAR16 mono PCM with Google Cloud Speech-to-Text V2 (chirp_3).
        Returns (transcript, error_or_reason). Enforces free-tier-only OR hard monthly budget cap!
        """
        duration_sec = max(1.0, len(pcm_16k_mono) / (16000.0 * 2.0))
        if free_tier_only and not self.budget.has_free_stt(duration_sec):
            return None, "stt_free_tier_exhausted"
        if not self.budget.can_spend_stt(duration_sec, cap_override=cap_override):
            return None, "monthly_budget_cap_reached"

        try:
            token, project = self.get_access_token_and_project(project_override)
        except Exception as exc:
            return None, f"auth_error: {exc}"
        if not token or not project:
            return None, "google_cloud_not_configured"

        reg = region if region in ("us", "eu", "global") else "us"
        host = f"{reg}-speech.googleapis.com" if reg != "global" else "speech.googleapis.com"
        url = f"https://{host}/v2/projects/{project}/locations/{reg}/recognizers/_:recognize"
        body = {
            "config": {
                "explicitDecodingConfig": {
                    "encoding": "LINEAR16",
                    "sampleRateHertz": 16000,
                    "audioChannelCount": 1,
                },
                "languageCodes": [language_code or "en-IN"],
                "model": "chirp_3",
            },
            "content": base64.b64encode(pcm_16k_mono).decode("ascii"),
        }
        headers = {"Authorization": f"Bearer {token}"}
        if project:
            headers["x-goog-user-project"] = project

        try:
            resp = self._http_fn(url, body, headers)
            self.budget.record_stt(duration_sec)
            parts: list[str] = []
            for res in resp.get("results", []):
                alts = res.get("alternatives") or []
                if alts and alts[0].get("transcript"):
                    parts.append(str(alts[0]["transcript"]).strip())
            return " ".join(parts).strip(), None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            return None, f"chirp3_http_{exc.code}: {detail}"
        except Exception as exc:
            return None, f"chirp3_error: {exc}"

    def synthesize_chirp3_hd(
        self,
        text: str,
        voice_name: str = "en-IN-Chirp3-HD-Charon",
        project_override: str = "",
        cap_override: float | None = None,
    ) -> tuple[bytes | None, int, str | None]:
        """
        Synthesize natural human speech using Google Cloud TTS Chirp 3: HD.
        Returns (raw_pcm_bytes, sample_rate, error_or_reason).
        """
        if not self.budget.can_spend_tts(len(text), cap_override=cap_override):
            return None, 24000, "monthly_budget_cap_reached"

        token = None
        project = project_override.strip() or os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        api_key = os.environ.get("GOOGLE_CLOUD_API_KEY", "").strip()
        try:
            token, project = self.get_access_token_and_project(project)
        except Exception:
            token = None

        if not token and not api_key:
            return None, 24000, "google_cloud_not_configured"

        vname = voice_name if "-Chirp3-HD-" in voice_name or "-Neural2-" in voice_name else "en-IN-Chirp3-HD-Charon"
        lang = "-".join(vname.split("-")[:2]) if "-" in vname else "en-IN"
        url = "https://texttospeech.googleapis.com/v1/text:synthesize"
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
            if project:
                headers["x-goog-user-project"] = project
        else:
            url = f"{url}?key={api_key}"

        body = {
            "input": {"text": text},
            "voice": {"languageCode": lang, "name": vname},
            "audioConfig": {
                "audioEncoding": "LINEAR16",
                "sampleRateHertz": 24000,
                "speakingRate": 1.05,
            },
        }
        try:
            resp = self._http_fn(url, body, headers)
            b64 = resp.get("audioContent")
            if not b64:
                return None, 24000, "empty_audio"
            self.budget.record_tts(len(text))
            wav_bytes = base64.b64decode(b64)
            with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
                return wf.readframes(wf.getnframes()), wf.getframerate(), None
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            return None, 24000, f"tts_http_{exc.code}: {detail}"
        except Exception as exc:
            return None, 24000, f"tts_error: {exc}"
