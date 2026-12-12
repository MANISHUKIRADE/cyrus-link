"""
Multi-Turn Voice Assistant for Linux (PipeWire + DC-Removed VAD + Local Whisper / Gemini STT +
Natural Gemini Neural TTS / Google Cloud Neural2 TTS / spd-say).

Key improvements:
- Removes hardware mic DC offset (+805 bias on AMD HD Audio) before VAD and transcription!
- True multi-turn conversation window: after replying, stays awake for `followup_seconds` (20s)
  so you can ask follow-up questions ("What is my CPU consumption?", "Lower volume to 40%")
  WITHOUT repeating the wake word!
- Natural human voice via Gemini Neural TTS (`gemini-2.5-flash-preview-tts`, voices Aoede/Kore/Puck/etc.)
  or Google Cloud Neural2 TTS (plays uncompressed PCM directly via `paplay`), with `spd-say` fallback.
- Hot-reloads `assistant_config.json` on every turn so changes in the Settings UI apply immediately!
"""

from __future__ import annotations

import base64
import collections
import difflib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import wave
from pathlib import Path
from typing import Any

from .config_store import AssistantConfigStore
from .controllers import SystemController
from .gemini_agent import GeminiLaptopAgent
from .google_cloud_voice import GoogleCloudVoiceClient
from .hud_overlay import publish_hud_state
from .speaker_auth import (
    VOICEPRINT_EXTRACTOR_CODE,
    VoiceprintStore,
    check_live_voice_acoustics,
    extract_voiceprint_from_pcm,
)
from .tls import load_env_file

SAMPLE_RATE = 16000
FRAME_MS = 200
FRAME_SAMPLES = int(SAMPLE_RATE * FRAME_MS / 1000)  # 3200 samples
FRAME_BYTES = FRAME_SAMPLES * 2  # 16-bit mono = 6400 bytes

# Extra phonetic variants Whisper sometimes produces for common wake names
WAKE_ALIASES: dict[str, list[str]] = {
    "cyrus": [
        "cyrus", "syrus", "sirius", "sirus", "serious", "cirus", "cyprus", "citrus",
        "cyril", "siris", "sirous", "sire", "सायरस", "साइरस", "सिरियस", "सिरस",
    ],
    "sirius": ["sirius", "sirus", "serious", "cyrus", "series", "ceres", "syrus", "siri us", "सिरियस", "सायरस"],
    "nova": ["nova", "nover", "noah"],
    "atlas": ["atlas", "atlus"],
    "orion": ["orion", "o ryan", "ryan"],
    "aria": ["aria", "arya", "area"],
}

STOP_CONVERSATION_PHRASES = {
    "stop",
    "cancel",
    "goodbye",
    "good bye",
    "bye",
    "bye bye",
    "thanks",
    "thank you",
    "thanks cyrus",
    "thank you cyrus",
    "that's all",
    "thats all",
    "that is all",
    "that's it",
    "thats it",
    "all good",
    "i'm good",
    "im good",
    "i'm done",
    "im done",
    "no thanks",
    "no thank you",
    "nothing else",
    "never mind",
    "nevermind",
    "go to sleep",
    "sleep",
    "shut up",
    "be quiet",
    "quiet",
    "mute",
    "take care",
    "see you",
    "see ya",
    "talk later",
    "catch you later",
    "have a good day",
    "have a nice day",
    "good night",
    "goodnight",
    "go now",
    "you can go",
    "go away",
    "sleep now",
    "dismiss",
    "that's enough",
    "so ja",
    "ab jao",
    "jao",
    "bas",
    "ho gaya",
    "theek hai",
    "thik hai",
    "shukriya",
    "dhanyavaad",
    "dhanyawad",
    "chalo bye",
    "बस",
    "हो गया",
    "ठीक है",
    "शुक्रिया",
}

_STOP_SUBSTRINGS = (
    "take care",
    "have a good day",
    "have a nice day",
    "see you later",
    "talk to you later",
    "catch you later",
    "that's all",
    "thats all",
    "that's it",
    "all good",
    "i'm good",
    "im good",
    "i'm done",
    "im done",
    "nothing else",
    "no thanks",
    "no thank you",
    "go to sleep",
    "stop listening",
    "shut up",
    "be quiet",
    "goodbye",
    "good night",
    "go now",
    "you can go",
    "go away",
    "sleep now",
    "so ja",
    "ab jao",
    "dismiss",
)

WHISPER_WORKER_CODE = (
    r"""
import json, os, sys, warnings, wave
warnings.filterwarnings("ignore")
os.environ.setdefault("OMP_NUM_THREADS", "4")
os.environ.setdefault("MKL_NUM_THREADS", "4")
import numpy as np
try:
    from faster_whisper import WhisperModel as _FasterWhisperModel
except Exception:
    _FasterWhisperModel = None
if _FasterWhisperModel is None:
    import torch
    torch.set_num_threads(2)
    import whisper
try:
    import librosa
except Exception:
    librosa = None
"""
    + "\n"
    + VOICEPRINT_EXTRACTOR_CODE.split("if __name__", 1)[0].split("import librosa", 1)[-1]
    + r"""

model_name = sys.argv[1] if len(sys.argv) > 1 else "small"
if _FasterWhisperModel is not None:
    use_gpu = False
    try:
        import ctranslate2 as _ct2
        use_gpu = _ct2.get_cuda_device_count() > 0
    except Exception:
        use_gpu = False
    if use_gpu:
        ctype = "int8_float16" if "large" in model_name else "float16"
        backend = f"faster_whisper_cuda_{ctype}"
        try:
            model = _FasterWhisperModel(model_name, device="cuda", compute_type=ctype, local_files_only=True)
        except Exception:
            model = _FasterWhisperModel(model_name, device="cuda", compute_type=ctype)
    else:
        backend = "faster_whisper_cpu_int8"
        try:
            model = _FasterWhisperModel(model_name, device="cpu", compute_type="int8", cpu_threads=4, local_files_only=True)
        except Exception:
            model = _FasterWhisperModel(model_name, device="cpu", compute_type="int8", cpu_threads=4)
else:
    backend = "openai_whisper"
    model = whisper.load_model(model_name)
print(json.dumps({"ready": True, "model": model_name, "backend": backend}), flush=True)

for line in sys.stdin:
    raw_line = line.strip()
    if not raw_line:
        continue
    try:
        req = json.loads(raw_line) if raw_line.startswith("{") else {"wav": raw_line}
        wav_path = req["wav"]
        prompt = req.get("prompt") or ""
        want_emb = bool(req.get("want_embedding", True))
        with wave.open(wav_path, "rb") as wf:
            raw = wf.readframes(wf.getnframes())
        audio = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
        if audio.size > 0:
            audio = audio - float(np.mean(audio))
            peak = float(np.max(np.abs(audio)))
            if 0.015 < peak < 0.7:
                audio = np.clip(audio * (0.7 / peak), -1.0, 1.0)

        if backend.startswith("faster_whisper"):
            lang_arg = "en" if model_name.endswith(".en") else None
            seg_iter, info = model.transcribe(
                audio,
                language=lang_arg,
                beam_size=2,
                temperature=0.0,
                initial_prompt=prompt or None,
                condition_on_previous_text=False,
                vad_filter=True,
                vad_parameters={"min_silence_duration_ms": 350, "threshold": 0.45},
                no_speech_threshold=0.60,
                compression_ratio_threshold=2.2,
                log_prob_threshold=-1.15,
            )
            # Restrict multilingual output strictly to English / Hindi / Hinglish (never Welsh/German gibberish!)
            det_lang = getattr(info, "language", "en") or "en"
            if lang_arg is None and det_lang not in ("en", "hi"):
                seg_iter, info = model.transcribe(
                    audio,
                    language="en",
                    beam_size=2,
                    temperature=0.0,
                    initial_prompt=prompt or None,
                    condition_on_previous_text=False,
                    vad_filter=True,
                    vad_parameters={"min_silence_duration_ms": 350, "threshold": 0.45},
                    no_speech_threshold=0.60,
                    compression_ratio_threshold=2.2,
                    log_prob_threshold=-1.15,
                )
                det_lang = "en"
            segs = list(seg_iter)
            text_out = " ".join((s.text or "").strip() for s in segs).strip()
            no_speech = max((float(getattr(s, "no_speech_prob", 0.0)) for s in segs), default=1.0 if not segs else 0.0)
            avg_lp = min((float(getattr(s, "avg_logprob", 0.0)) for s in segs), default=0.0)
            comp_ratio = max((float(getattr(s, "compression_ratio", 1.0)) for s in segs), default=1.0)
        else:
            transcribe_kwargs = {
                "fp16": False,
                "temperature": 0.0,
                "beam_size": 2,
                "best_of": 1,
                "initial_prompt": prompt or None,
                "condition_on_previous_text": False,
                "no_speech_threshold": 0.60,
                "compression_ratio_threshold": 2.2,
                "logprob_threshold": -1.15,
            }
            if model_name.endswith(".en"):
                transcribe_kwargs["language"] = "en"
            else:
                mel = whisper.log_mel_spectrogram(whisper.pad_or_trim(audio)).to(model.device)
                _, probs = model.detect_language(mel)
                hi_p = float(probs.get("hi", 0.0))
                en_p = float(probs.get("en", 0.0))
                transcribe_kwargs["language"] = "hi" if (hi_p > en_p * 1.35 and hi_p > 0.25) else "en"
            det_lang = transcribe_kwargs["language"]
            res = model.transcribe(audio, **transcribe_kwargs)
            segs = res.get("segments") or []
            text_out = (res.get("text") or "").strip()
            no_speech = max((float(s.get("no_speech_prob", 0.0)) for s in segs), default=0.0)
            avg_lp = min((float(s.get("avg_logprob", 0.0)) for s in segs), default=0.0)
            comp_ratio = max((float(s.get("compression_ratio", 1.0)) for s in segs), default=1.0)

        skip_emb = not text_out or no_speech > 0.58 or avg_lp < -1.05 or comp_ratio > 2.2
        emb = extract_voiceprint(wav_path) if (want_emb and not skip_emb and librosa is not None) else None
        print(json.dumps({
            "ok": True,
            "text": text_out,
            "lang": det_lang,
            "backend": backend,
            "no_speech_prob": round(no_speech, 3),
            "avg_logprob": round(avg_lp, 3),
            "compression_ratio": round(comp_ratio, 3),
            "embedding": emb,
        }), flush=True)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), flush=True)
"""
)


def find_recorder() -> str | None:
    for tool in ("parecord", "pw-record", "arecord"):
        if shutil.which(tool):
            return tool
    return None


def find_whisper_python() -> str | None:
    candidates = [sys.executable]
    pyenv_versions = Path.home() / ".pyenv" / "versions"
    if pyenv_versions.is_dir():
        for py in sorted(pyenv_versions.glob("*/bin/python")):
            candidates.append(str(py))
    for cand in candidates:
        if not cand or not Path(cand).is_file():
            continue
        rc = subprocess.run(
            [cand, "-c", "import importlib.util as u; exit(0 if (u.find_spec('faster_whisper') or u.find_spec('whisper')) else 1)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        if rc == 0:
            return cand
    return None


def pcm_ac_rms(pcm_bytes: bytes) -> float:
    """Compute AC RMS after subtracting DC offset (crucial for mics with hardware DC bias!)."""
    n = len(pcm_bytes) // 2
    if n == 0:
        return 0.0
    samples = struct.unpack(f"<{n}h", pcm_bytes[: n * 2])
    mean = sum(samples) / n
    return math.sqrt(sum((s - mean) ** 2 for s in samples) / n)


def pcm_rms(pcm_bytes: bytes) -> float:
    return pcm_ac_rms(pcm_bytes)


def remove_dc_offset(pcm_bytes: bytes) -> bytes:
    """Subtract DC mean from 16-bit mono PCM so STT receives clean centered audio."""
    n = len(pcm_bytes) // 2
    if n == 0:
        return pcm_bytes
    samples = struct.unpack(f"<{n}h", pcm_bytes[: n * 2])
    mean = int(round(sum(samples) / n))
    if abs(mean) < 20:
        return pcm_bytes
    centered = [max(-32768, min(32767, s - mean)) for s in samples]
    return struct.pack(f"<{n}h", *centered)


def pcm_to_wav_bytes(pcm_bytes: bytes) -> bytes:
    clean = remove_dc_offset(pcm_bytes)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(SAMPLE_RATE)
        wf.writeframes(clean)
    return buf.getvalue()


def write_pcm_to_wav(pcm_bytes: bytes, wav_path: Path) -> None:
    wav_path.write_bytes(pcm_to_wav_bytes(pcm_bytes))


def _clean_for_speech(text: str) -> str:
    clean = re.sub(r"```.*?```", " ", text, flags=re.DOTALL)
    clean = re.sub(r"^\s*\d+\.\s+", "", clean, flags=re.MULTILINE)
    clean = re.sub(r"[`*_#|~]", " ", clean)
    clean = re.sub(r"https?://\S+", "the link", clean)
    clean = re.sub(r"\s*—\s*", ", ", clean)
    # Turn line breaks into sentence pauses so Chirp 3 HD never rejects multi-line lists as "sentence too long"!
    clean = re.sub(r"(?<![.!?।:])\s*\n+\s*", ". ", clean)
    clean = re.sub(r"\s*\n+\s*", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()[:500]
    # Safety: ensure no single sentence exceeds ~200 chars (Chirp 3 HD strict sentence-length limit)
    out_parts: list[str] = []
    for sent in re.split(r"(?<=[.!?।])\s+", clean):
        s = sent.strip()
        while len(s) > 200:
            cut = s.rfind(", ", 80, 200)
            if cut == -1:
                cut = s.rfind(" ", 80, 200)
            if cut == -1:
                cut = 200
            out_parts.append(s[:cut].rstrip(" ,:") + ".")
            s = s[cut:].lstrip(" ,:")
        if s:
            out_parts.append(s)
    return " ".join(out_parts)


def _play_raw_pcm(pcm_bytes: bytes, sample_rate: int = 24000) -> bool:
    if shutil.which("paplay"):
        proc = subprocess.run(
            ["paplay", "--raw", f"--rate={sample_rate}", "--channels=1", "--format=s16le"],
            input=pcm_bytes,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    if shutil.which("aplay"):
        proc = subprocess.run(
            ["aplay", "-q", "-t", "raw", "-f", "S16_LE", "-r", str(sample_rate), "-c", "1"],
            input=pcm_bytes,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    return False


def _speak_gemini_tts(text: str, api_key: str, voice_name: str = "Aoede") -> bool:
    """Natural human voice via Gemini 2.5 Flash TTS (returns 24kHz 16-bit PCM)."""
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.5-flash-preview-tts:generateContent?key={api_key}"
    )
    body = {
        "contents": [{"parts": [{"text": text}]}],
        "generationConfig": {
            "responseModalities": ["AUDIO"],
            "speechConfig": {
                "voiceConfig": {
                    "prebuiltVoiceConfig": {"voiceName": voice_name or "Aoede"}
                }
            },
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for cand in data.get("candidates", []):
            for part in cand.get("content", {}).get("parts", []):
                inline = part.get("inlineData") or {}
                b64 = inline.get("data")
                if b64:
                    pcm = base64.b64decode(b64)
                    mime = str(inline.get("mimeType", ""))
                    rate_m = re.search(r"rate=(\d+)", mime)
                    rate = int(rate_m.group(1)) if rate_m else 24000
                    return _play_raw_pcm(pcm, sample_rate=rate)
    except Exception:
        return False
    return False


def _speak_google_cloud_tts(text: str, api_key: str, voice_name: str = "en-US-Neural2-F") -> bool:
    """Natural human voice via Google Cloud Text-to-Speech (LINEAR16 PCM)."""
    url = f"https://texttospeech.googleapis.com/v1/text:synthesize?key={api_key}"
    lang = "-".join(voice_name.split("-")[:2]) if "-" in voice_name else "en-US"
    body = {
        "input": {"text": text},
        "voice": {"languageCode": lang, "name": voice_name},
        "audioConfig": {"audioEncoding": "LINEAR16", "sampleRateHertz": 24000},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        b64 = data.get("audioContent")
        if b64:
            wav_bytes = base64.b64decode(b64)
            with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
                return _play_raw_pcm(wf.readframes(wf.getnframes()), sample_rate=wf.getframerate())
    except Exception:
        return False
    return False


def find_edge_tts_binary() -> str | None:
    found = shutil.which("edge-tts")
    if found:
        return found
    pyenv_versions = Path.home() / ".pyenv" / "versions"
    if pyenv_versions.is_dir():
        for bin_path in sorted(pyenv_versions.glob("*/bin/edge-tts")):
            if bin_path.is_file():
                return str(bin_path)
    return None


def _play_audio_file(audio_path: Path) -> bool:
    if shutil.which("gst-play-1.0"):
        proc = subprocess.run(
            ["gst-play-1.0", "--quiet", "--no-interactive", str(audio_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    if shutil.which("mpv"):
        proc = subprocess.run(
            ["mpv", "--no-video", "--really-quiet", str(audio_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    if shutil.which("paplay"):
        proc = subprocess.run(
            ["paplay", str(audio_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    return False


def _speak_edge_tts(text: str, voice_name: str = "en-US-AndrewMultilingualNeural") -> bool:
    """Free, studio-quality human neural voice via edge-tts + GStreamer/PipeWire."""
    bin_path = find_edge_tts_binary()
    if not bin_path:
        return False
    # Map short Gemini voice names gracefully to a matching human neural voice if user kept default
    edge_voice = voice_name if "Neural" in voice_name else "en-US-AndrewMultilingualNeural"
    ram_dir = Path("/dev/shm") if Path("/dev/shm").is_dir() else Path(tempfile.gettempdir())
    mp3_path = ram_dir / f"cyrus-tts-{os.getpid()}.mp3"
    try:
        proc = subprocess.run(
            [bin_path, "--voice", edge_voice, "--text", text, "--write-media", str(mp3_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
            check=False,
        )
        if proc.returncode == 0 and mp3_path.exists() and mp3_path.stat().st_size > 100:
            return _play_audio_file(mp3_path)
    except Exception:
        return False
    finally:
        mp3_path.unlink(missing_ok=True)
    return False


def _set_tts_state(cfg_dir: Path, speaking: bool) -> None:
    try:
        cfg_dir.mkdir(parents=True, exist_ok=True)
        state_path = cfg_dir / "tts_speaking.state"
        now = time.time()
        payload = {"speaking": speaking, "ts": now, "pid": os.getpid()}
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, state_path)
    except Exception:
        pass


def is_tts_active_or_recent(cfg_dir: Path, cooldown_sec: float = 0.75) -> bool:
    """Return True if ANY Cyrus process is currently speaking aloud or just finished (< cooldown_sec)."""
    try:
        state_path = cfg_dir / "tts_speaking.state"
        if not state_path.is_file():
            return False
        data = json.loads(state_path.read_text(encoding="utf-8"))
        now = time.time()
        ts = float(data.get("ts") or 0.0)
        if data.get("speaking"):
            # Safety cap: ignore stale lock older than 60s if a process crashed mid-speech
            return (now - ts) < 60.0
        return (now - ts) < cooldown_sec
    except Exception:
        return False


def _set_enrolling_state(cfg_dir: Path, enrolling: bool) -> None:
    """Signal all Cyrus voice listeners to stay silent & discard mic audio during voiceprint enrollment."""
    try:
        cfg_dir.mkdir(parents=True, exist_ok=True)
        state_path = cfg_dir / "voice_enrolling.state"
        payload = {"enrolling": enrolling, "ts": time.time(), "pid": os.getpid()}
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, state_path)
    except Exception:
        pass


def is_voice_enrolling(cfg_dir: Path, cooldown_sec: float = 1.5) -> bool:
    """Return True if voiceprint enrollment is currently recording or just finished (< cooldown_sec)."""
    try:
        state_path = cfg_dir / "voice_enrolling.state"
        if not state_path.is_file():
            return False
        data = json.loads(state_path.read_text(encoding="utf-8"))
        now = time.time()
        ts = float(data.get("ts") or 0.0)
        if data.get("enrolling"):
            # Safety cap: ignore stale lock older than 20s if enrollment crashed
            return (now - ts) < 20.0
        return (now - ts) < cooldown_sec
    except Exception:
        return False


_KOKORO_INSTANCE: Any = None
_KOKORO_VOICES = {
    "am_michael", "am_fenrir", "am_adam", "am_echo", "am_eric", "am_liam", "am_onyx", "am_puck",
    "bm_george", "bm_daniel", "bm_fable", "bm_lewis",
    "af_heart", "af_bella", "af_nicole", "af_sarah", "af_sky", "bf_emma", "bf_isabella",
}


def _speak_kokoro_tts(text: str, config_dir: Path, voice_hint: str = "") -> bool:
    """Synthesize studio-quality 24 kHz human speech 100% offline using Kokoro-82M ONNX (GPU when available)."""
    global _KOKORO_INSTANCE
    model_path = config_dir / "voices" / "kokoro-v1.0.onnx"
    voices_path = config_dir / "voices" / "voices-v1.0.bin"
    if not (model_path.is_file() and voices_path.is_file()):
        return False
    try:
        import numpy as np  # type: ignore
        import onnxruntime as ort  # type: ignore
        from kokoro_onnx import Kokoro  # type: ignore

        if _KOKORO_INSTANCE is None:
            providers = ort.get_available_providers()
            if "CUDAExecutionProvider" in providers:
                os.environ.setdefault("ONNX_PROVIDER", "CUDAExecutionProvider")
            _KOKORO_INSTANCE = Kokoro(str(model_path), str(voices_path))
        v = (voice_hint or "").strip()
        if v not in _KOKORO_VOICES:
            v = "am_michael"
        samples, sample_rate = _KOKORO_INSTANCE.create(text, voice=v, speed=1.0, lang="en-us")
        pcm = (np.clip(samples, -1.0, 1.0) * 32767.0).astype(np.int16).tobytes()
        if pcm:
            return _play_raw_pcm(pcm, sample_rate=int(sample_rate))
    except Exception:
        pass
    return False


def _find_piper_model(config_dir: Path, voice_hint: str = "") -> Path | None:
    """Locate a local Piper ONNX voice model if installed (100% offline)."""
    search_dirs = [
        config_dir / "voices",
        Path.home() / ".local" / "share" / "piper",
        Path("/usr/share/piper-voices"),
    ]
    candidates: list[Path] = []
    for d in search_dirs:
        if d.is_dir():
            candidates.extend(sorted(d.glob("*.onnx")))
    if not candidates:
        return None
    hint = (voice_hint or "").lower()
    if hint:
        for c in candidates:
            if hint in c.stem.lower():
                return c
    return candidates[0]


def _speak_piper_tts(text: str, config_dir: Path, voice_hint: str = "") -> bool:
    """Synthesize speech 100% offline using local Piper neural TTS if installed."""
    piper_bin = shutil.which("piper") or shutil.which("piper-tts")
    if not piper_bin:
        for cand in (Path.home() / ".local/bin/piper", Path.home() / ".local/bin/piper-tts"):
            if cand.is_file() and os.access(cand, os.X_OK):
                piper_bin = str(cand)
                break
    if not piper_bin:
        return False
    model_path = _find_piper_model(config_dir, voice_hint)
    if not model_path:
        return False
    try:
        proc = subprocess.run(
            [piper_bin, "--model", str(model_path), "--output-raw"],
            input=text.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=25,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            return _play_raw_pcm(proc.stdout, sample_rate=22050)
    except Exception:
        pass
    return False


def speak_text(
    text: str,
    tts_engine: str = "piper",
    tts_voice: str = "en-IN-Chirp3-HD-Charon",
    gemini_api_key: str | None = None,
    google_cloud_api_key: str | None = None,
    config_dir: Path | None = None,
    gcp_project_id: str = "",
    monthly_budget_usd: float | None = None,
) -> str:
    """Speak text aloud. Offline-first by default (Piper -> spd-say -> espeak-ng).
    Cloud TTS engines (google_cloud_tts, gemini_tts, edge_tts) are strictly opt-in.
    Serialized across all processes via flock + state file so voices never overlap or trigger the mic."""
    clean = _clean_for_speech(text)
    if not clean:
        return "none"

    g_key = gemini_api_key if gemini_api_key is not None else os.environ.get("GEMINI_API_KEY", "")
    eng = (tts_engine or "piper").lower()
    cfg_dir = config_dir or (Path.home() / ".config/pixel-gemini-bridge")
    cfg_dir.mkdir(parents=True, exist_ok=True)

    lock_fp = None
    try:
        import fcntl as _fcntl

        lock_fp = open(cfg_dir / "tts_speaking.lock", "w", encoding="utf-8")
        _fcntl.flock(lock_fp.fileno(), _fcntl.LOCK_EX)
    except Exception:
        lock_fp = None

    _set_tts_state(cfg_dir, True)
    try:
        # 1. Opt-in cloud TTS engines ONLY when explicitly selected
        if eng == "google_cloud_tts":
            gcp = GoogleCloudVoiceClient(cfg_dir)
            if gcp.auth_info()["tts_ready"]:
                pcm, rate, err = gcp.synthesize_chirp3_hd(
                    clean,
                    voice_name=tts_voice,
                    project_override=gcp_project_id,
                    cap_override=monthly_budget_usd,
                )
                if pcm and _play_raw_pcm(pcm, sample_rate=rate):
                    return "google_cloud_chirp3_hd"
                if err and err != "google_cloud_not_configured":
                    print(f"[Cloud TTS fallback -> local: {err}]", flush=True)

        if eng == "gemini_tts" and g_key:
            gem_voice = tts_voice if "-" not in tts_voice else "Aoede"
            if _speak_gemini_tts(clean, g_key, gem_voice):
                return "gemini_tts"

        if eng == "edge_tts":
            if _speak_edge_tts(clean, tts_voice):
                return "edge_tts"

        # 2. Offline-first local neural TTS (Kokoro-82M 24 kHz studio voice -> Piper)
        if eng in ("kokoro", "piper", "local", "auto", "google_cloud_tts", "gemini_tts", "edge_tts"):
            if _speak_kokoro_tts(clean, cfg_dir, tts_voice):
                return "kokoro_local"
            if _speak_piper_tts(clean, cfg_dir, tts_voice):
                return "piper_local"

        # 3. Local system TTS fallbacks (100% offline)
        if shutil.which("spd-say"):
            subprocess.run(
                ["spd-say", "-w", "-r", "-5", clean],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return "spd_say"
        if shutil.which("espeak-ng"):
            subprocess.run(
                ["espeak-ng", clean],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return "espeak_ng"
        return "none"
    finally:
        _set_tts_state(cfg_dir, False)
        if lock_fp is not None:
            try:
                import fcntl as _fcntl

                _fcntl.flock(lock_fp.fileno(), _fcntl.LOCK_UN)
                lock_fp.close()
            except Exception:
                pass


def transcribe_gemini_audio(pcm_bytes: bytes, api_key: str, model: str = "gemini-2.5-flash") -> str:
    """High-accuracy speech-to-text using Gemini multimodal audio understanding."""
    wav_b64 = base64.b64encode(pcm_to_wav_bytes(pcm_bytes)).decode("ascii")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    body = {
        "contents": [
            {
                "parts": [
                    {
                        "text": "Transcribe the spoken English, Hindi, or Hinglish words accurately. Output ONLY the plain transcript text, or empty string if only silence/noise."
                    },
                    {"inlineData": {"mimeType": "audio/wav", "data": wav_b64}},
                ]
            }
        ]
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
        return " ".join(p.get("text", "") for p in parts).strip()
    except Exception:
        return ""


def _build_wake_variants(wake_word: str) -> list[str]:
    norm_wake = re.sub(r"\s+", " ", re.sub(r"[,.:;!?]+", " ", wake_word.lower())).strip()
    tokens = norm_wake.split()
    name = tokens[-1] if tokens else "sirius"
    name_variants = WAKE_ALIASES.get(name, [name])
    variants: list[str] = [norm_wake]
    for nv in name_variants:
        for prefix in ("hey ", "ok ", "hi ", "arey ", "arre ", "sun ", "suno ", "haan ", "bhai ", "oy ", ""):
            cand = f"{prefix}{nv}".strip()
            if cand and cand not in variants:
                variants.append(cand)
    return variants


def extract_wake_command(transcript: str, wake_word: str = "hey cyrus") -> tuple[bool, str]:
    """Check if transcript contains the wake phrase (exact, alias, Hindi/Hinglish prefix, or fuzzy match)."""
    raw = transcript.strip()
    if not raw:
        return False, ""
    norm = re.sub(r"[,.:;!?।]+", " ", raw.lower())
    norm = re.sub(r"\s+", " ", norm).strip()
    for phrase in _build_wake_variants(wake_word):
        # Support both ASCII word boundaries and Devanagari script names
        if phrase.isascii():
            m = re.search(rf"\b{re.escape(phrase)}\b\s*(.*)", norm, flags=re.IGNORECASE)
        else:
            m = re.search(rf"{re.escape(phrase)}\s*(.*)", norm)
        if m:
            return True, m.group(1).strip()

    # Fuzzy match for "hey/hi/ok/arey/suno/here <name>" when STT slightly misspells the wake name
    target_name = wake_word.lower().strip().split()[-1]
    fm = re.search(r"\b(?:hey|hi|ok|okay|here|heres|here's|arey|arre|sun|suno|haan|bhai)\s+([a-z]{3,12})\b\s*(.*)", norm)
    if fm:
        heard_name = fm.group(1)
        aliases = WAKE_ALIASES.get(target_name, [target_name])
        if any(difflib.SequenceMatcher(None, heard_name, a).ratio() >= 0.72 for a in aliases):
            return True, fm.group(2).strip()
    return False, ""


_GREETING_WORDS = {"hey", "hi", "hello", "hiya", "yo", "ok", "okay", "up", "there", "hey up"}
_DIRECT_ADDRESS = re.compile(
    r"^(?:hey|hi|hello|ok|okay)\b[\s,]*(?:there\b[\s,]*)?"
    r"(how are you|how's it going|hows it going|what's up|whats up|are you there|can you hear me|you there)\b(.*)$"
)


def detect_greeting_wake(transcript: str) -> tuple[bool, str]:
    """
    Whisper often drops or mangles the name in "Hey Cyrus", leaving just "Hi." or
    "Hi, how are you doing?". Treat a bare greeting, or a greeting followed by a direct
    question to the assistant, as a wake.
    Returns (triggered, command); command is "" for a bare greeting.
    """
    norm = re.sub(r"[,.:;!?]+", " ", transcript.lower())
    norm = re.sub(r"\s+", " ", norm).strip()
    if not norm:
        return False, ""
    words = norm.split()
    if len(words) <= 3 and all(w in _GREETING_WORDS for w in words):
        return True, ""
    m = _DIRECT_ADDRESS.match(norm)
    if m:
        return True, (m.group(1) + m.group(2)).strip()
    return False, ""


def is_stop_phrase(transcript: str) -> bool:
    norm = re.sub(r"[,.:;!?]+", " ", transcript.lower())
    norm = re.sub(r"\s+", " ", norm).strip()
    if not norm:
        return False
    if norm in STOP_CONVERSATION_PHRASES:
        return True
    # Catch farewells / closures like "Take care and have a good day."
    if len(norm.split()) <= 10 and any(sub in norm for sub in _STOP_SUBSTRINGS):
        return True
    return False


def is_whisper_hallucination(
    text: str,
    no_speech_prob: float = 0.0,
    avg_logprob: float = 0.0,
    compression_ratio: float = 1.0,
) -> tuple[bool, str]:
    """Reject Whisper noise hallucinations and repetitive loops before wasting AI tokens."""
    t = text.strip()
    if not t:
        return True, "empty"
    if no_speech_prob > 0.58:
        return True, f"no_speech={no_speech_prob:.2f}"
    if avg_logprob < -1.05:
        return True, f"low_logprob={avg_logprob:.2f}"
    if compression_ratio > 2.2:
        return True, f"repetitive_ratio={compression_ratio:.2f}"
    # Detect repeated 3+ word clauses (classic Whisper loop: "I'm not going to do this. I'm not going to do this.")
    words = re.findall(r"[a-z0-9']+", t.lower())
    if len(words) >= 9:
        trigrams = [tuple(words[i : i + 3]) for i in range(len(words) - 2)]
        counts: dict[tuple[str, ...], int] = {}
        for tg in trigrams:
            counts[tg] = counts.get(tg, 0) + 1
            if counts[tg] >= 3:
                return True, "repeated_clause"
    return False, ""


class PersistentWhisper:
    """Keeps Whisper loaded ONCE in RAM for fast offline transcription + speaker voiceprint."""

    def __init__(self, python_bin: str, model: str = "tiny.en"):
        self.python_bin = python_bin
        self.model = model
        self._proc: subprocess.Popen[str] | None = None

    def start(self) -> None:
        self._proc = subprocess.Popen(
            [self.python_bin, "-u", "-c", WHISPER_WORKER_CODE, self.model],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self._proc.stdout is not None
        ready_line = self._proc.stdout.readline().strip()
        if not ready_line:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"Whisper worker failed to start: {err[:400]}")
        data = json.loads(ready_line)
        if not data.get("ready"):
            raise RuntimeError(f"Unexpected Whisper startup: {data}")

    def transcribe_pcm_detailed(
        self, pcm_bytes: bytes, initial_prompt: str = "", want_embedding: bool = True
    ) -> dict[str, Any]:
        if not self._proc or self._proc.poll() is not None:
            self.start()
        assert self._proc and self._proc.stdin and self._proc.stdout
        ram_dir = Path("/dev/shm") if Path("/dev/shm").is_dir() else Path(tempfile.gettempdir())
        wav_path = ram_dir / f"sirius-utt-{os.getpid()}.wav"
        try:
            write_pcm_to_wav(pcm_bytes, wav_path)
            req = json.dumps({"wav": str(wav_path), "prompt": initial_prompt, "want_embedding": want_embedding})
            self._proc.stdin.write(req + "\n")
            self._proc.stdin.flush()
            resp_line = self._proc.stdout.readline().strip()
            if not resp_line:
                return {"ok": False, "text": ""}
            resp = json.loads(resp_line)
            if not resp.get("ok"):
                print(f"[Whisper error] {resp.get('error')}", flush=True)
                return {"ok": False, "text": ""}
            return resp
        finally:
            wav_path.unlink(missing_ok=True)

    def transcribe_pcm(self, pcm_bytes: bytes, initial_prompt: str = "") -> str:
        res = self.transcribe_pcm_detailed(pcm_bytes, initial_prompt=initial_prompt, want_embedding=False)
        return str(res.get("text", "")).strip()

    def stop(self) -> None:
        if self._proc:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None


def detect_best_mic_source(preferred: str = "", wait_seconds: float = 8.0) -> str | None:
    if not shutil.which("pactl"):
        return preferred or None

    def _list_mics() -> tuple[list[str], str]:
        try:
            out = subprocess.check_output(["pactl", "list", "short", "sources"], text=True, timeout=3.0)
            default_src = subprocess.check_output(["pactl", "get-default-source"], text=True, timeout=3.0).strip()
        except Exception:
            return [], ""
        found: list[str] = []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and ".monitor" not in parts[1]:
                found.append(parts[1].strip())
        return found, default_src

    def _probe_ac_rms(src: str) -> float:
        p = subprocess.Popen(
            ["parecord", "-d", src, "--raw", f"--rate={SAMPLE_RATE}", "--channels=1", "--format=s16le"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        try:
            assert p.stdout is not None
            data = _read_exact(p.stdout, SAMPLE_RATE)  # 0.5s
            return pcm_ac_rms(data)
        finally:
            p.terminate()
            try:
                p.wait(timeout=1.0)
            except Exception:
                p.kill()

    # On boot, PipeWire/WirePlumber can take a few seconds to wake up the real mic.
    deadline = time.time() + max(0.0, float(wait_seconds))
    best_src: str | None = preferred or None
    while True:
        mics, default_src = _list_mics()
        if preferred and preferred in mics:
            if _probe_ac_rms(preferred) >= 25.0 or time.time() >= deadline:
                return preferred
        if default_src in mics and _probe_ac_rms(default_src) >= 25.0:
            return default_src
        best_rms = -1.0
        for src in mics:
            r = _probe_ac_rms(src)
            if r > best_rms:
                best_rms = r
                best_src = src
        if best_rms >= 25.0 or time.time() >= deadline:
            return best_src or default_src or preferred or None
        time.sleep(1.0)


_CLOSING_REPLY_HINTS = (
    "take care",
    "good luck",
    "see you",
    "have a good",
    "have a great",
    "catch you later",
    "good night",
    "let me know if you need",
    "always here whenever you need",
)


def compute_adaptive_followup_seconds(
    reply: str,
    base_seconds: int = 16,
    consecutive_followups: int = 0,
) -> int:
    """
    Smart adaptive follow-up window:
    - Farewell / closing reply (without a question) -> 0s (stop immediately!)
    - After 5 consecutive unprompted follow-ups -> 0s (require fresh wake word to prevent loops)
    - Ends with a question -> generous 20-24s (decayed after repeated follow-ups)
    - Short completed action ("Done.") -> snappy 8-10s
    """
    if base_seconds <= 0:
        return 0
    # Stay-awake conversation mode (base_seconds >= 30): keep waiting patiently until the user
    # explicitly says "bye", "go now", "sleep", etc. (no premature 5-turn or 10s cutoff!)
    if base_seconds >= 30:
        return int(base_seconds)
    if consecutive_followups >= 5:
        return 0
    clean = reply.strip()
    low = clean.lower()
    is_question = clean.endswith("?") or any(
        k in low for k in ("would you like", "want me to", "should i", "which one", "anything else")
    )
    if not is_question and any(h in low for h in _CLOSING_REPLY_HINTS):
        return 0
    if is_question:
        sec = max(base_seconds, 22)
    elif len(clean) < 70:
        sec = min(max(8, base_seconds), 11)
    else:
        sec = max(10, min(base_seconds, 18))
    if consecutive_followups >= 3:
        sec = max(6, int(sec * 0.6))
    return sec


def record_and_enroll_voiceprint(
    config_dir: Path,
    mic_device: str = "",
    seconds: float = 4.0,
    owner: str = "Sirus",
) -> dict[str, Any]:
    """Record a short speech sample from the laptop mic and enroll it into the owner voiceprint."""
    if not find_recorder():
        return {"ok": False, "error": "No Linux audio recorder found (parecord/arecord)"}
    py_bin = find_whisper_python()
    if not py_bin:
        return {"ok": False, "error": "ML Python environment (librosa/numpy) not found"}
    src = detect_best_mic_source(mic_device)
    _set_enrolling_state(config_dir, True)
    rec = _open_pcm_stream(src)
    try:
        assert rec.stdout is not None
        pcm = _read_exact(rec.stdout, int(SAMPLE_RATE * 2 * max(2.0, min(8.0, float(seconds)))))
    finally:
        rec.terminate()
        try:
            rec.wait(timeout=2.0)
        except Exception:
            rec.kill()
        _set_enrolling_state(config_dir, False)
    if pcm_ac_rms(pcm) < 100.0:
        return {"ok": False, "error": "Too quiet — speak clearly for 4 seconds while enrolling."}
    live_ok, live_metrics = check_live_voice_acoustics(pcm, SAMPLE_RATE)
    if not live_ok:
        return {
            "ok": False,
            "error": f"Sample rejected (non-live or clipped audio: {live_metrics}). Speak naturally near the mic.",
        }
    emb = extract_voiceprint_from_pcm(pcm, py_bin, sample_rate=SAMPLE_RATE)
    if not emb:
        return {"ok": False, "error": "Could not extract voiceprint — please try speaking a full sentence."}
    vp = VoiceprintStore(config_dir)
    vp_st = vp.status()
    if vp_st.get("enrolled") and vp_st.get("dim") == len(emb):
        # ECAPA-TDNN (192-dim) has sharper separation than GE2E (256-dim)
        enroll_min = 0.32 if len(emb) == 192 else 0.55
        same_owner, sim = vp.verify(emb, threshold=enroll_min)
        if not same_owner:
            return {
                "ok": False,
                "error": f"Sample didn't match your enrolled voice (sim={sim:.2f}). Speak clearly or click Reset to enroll a new owner.",
            }
    return vp.add_sample(emb, owner=owner)


def _open_pcm_stream(device: str | None = None) -> subprocess.Popen[bytes]:
    rec = find_recorder()
    if rec == "parecord":
        cmd = [
            "parecord",
            *(["-d", device] if device else []),
            "--raw",
            f"--rate={SAMPLE_RATE}",
            "--channels=1",
            "--format=s16le",
            "--latency-msec=100",
        ]
    elif rec == "arecord":
        cmd = ["arecord", "-q", "-t", "raw", "-f", "S16_LE", "-r", str(SAMPLE_RATE), "-c", "1"]
    else:
        raise RuntimeError("Need 'parecord' or 'arecord' for continuous audio capture")
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def _read_exact(stream, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        part = stream.read(n - len(chunks))
        if not part:
            break
        chunks.extend(part)
    return bytes(chunks)


def _calibrate_ac_noise_floor(stream) -> float:
    vals: list[float] = []
    for _ in range(5):
        f = _read_exact(stream, FRAME_BYTES)
        if len(f) == FRAME_BYTES:
            vals.append(pcm_ac_rms(f))
    if not vals:
        return 120.0
    vals.sort()
    return vals[len(vals) // 2]


class DaemonAgentProxy:
    """Thin client that routes voice turns to the running BridgeDaemon (single brain, no split-brain).

    Falls back lazily to an in-process GeminiLaptopAgent only when `serve` is not running.
    """

    def __init__(
        self,
        config_dir: Path,
        local_url: str = "http://127.0.0.1:8764",
        fallback_factory: Any = None,
        default_provider: str = "claude",
        model: str = "",
        claude_model: str = "",
    ) -> None:
        self.config_dir = config_dir
        self.local_url = local_url.rstrip("/")
        self._fallback_factory = fallback_factory
        self._fallback_agent: Any = None
        self.api_key = os.environ.get("GEMINI_API_KEY", "")
        self.claude_api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model
        self.claude_model = claude_model
        self.default_provider = default_provider or "claude"

    def _read_token(self) -> str:
        tok_path = self.config_dir / "local_token"
        try:
            if tok_path.is_file():
                return tok_path.read_text(encoding="utf-8").strip()
        except OSError:
            pass
        return ""

    def _get_fallback(self) -> Any:
        if self._fallback_agent is None and self._fallback_factory is not None:
            self._fallback_agent = self._fallback_factory()
        return self._fallback_agent

    def resolve_provider(self, requested: str | None = None) -> str:
        p = (requested or self.default_provider or "claude").strip().lower()
        return "claude" if p == "auto" else p

    def ask(
        self,
        prompt: str,
        session_key: str = "voice-sirius",
        provider: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "prompt": prompt,
            "session_key": session_key,
            "provider": provider or self.default_provider,
        }
        headers = {"Content-Type": "application/json", "X-Cyrus-Local": "1"}
        tok = self._read_token()
        if tok:
            headers["X-Cyrus-Token"] = tok
        req = urllib.request.Request(
            f"{self.local_url}/api/local/ask",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=120) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except Exception as exc:
            fb = self._get_fallback()
            if fb is not None:
                print(f"[Daemon unreachable ({exc}); using in-process fallback agent]", flush=True)
                return fb.ask(prompt, session_key=session_key, provider=provider)
            return {"ok": False, "reply": f"Could not reach Cyrus daemon: {exc}", "tool_actions": []}


def verify_owner_before_cloud(
    pcm: bytes,
    cur_cfg: dict[str, Any],
    vp_store: VoiceprintStore,
    py_bin: str | None = None,
) -> tuple[bool, list[float] | None, float]:
    """Verify the owner's voiceprint locally BEFORE any audio is allowed to touch a cloud STT API.

    Returns `(allowed, embedding, score)`. If no voiceprint is enrolled or voiceprint
    verification is disabled, returns `(True, None, 1.0)`.
    """
    if not cur_cfg.get("voiceprint_enabled", True) or not vp_store.status().get("enrolled"):
        return True, None, 1.0
    emb = extract_voiceprint_from_pcm(pcm, py_bin, SAMPLE_RATE) if py_bin else None
    if emb is None:
        # Cannot verify owner locally -> fail closed before uploading raw voice to cloud!
        return False, None, 0.0
    threshold = float(cur_cfg.get("voiceprint_threshold", 0.78))
    ok, score = vp_store.verify(emb, threshold=threshold)
    return ok, emb, score


def run_voice_loop(
    agent: Any,
    system_ctrl: SystemController,
    config_store: AssistantConfigStore | None = None,
    wake_word: str | None = None,
    once: bool = False,
    seconds: float = 5.0,
    whisper_model: str | None = None,
    speak: bool = True,
    provider: str | None = None,
) -> None:
    """Run Push-to-Talk (--once) or continuous multi-turn voice conversation loop."""
    if not find_recorder():
        print("Error: No Linux audio recorder found (need parecord or arecord).", flush=True)
        return

    store = config_store or AssistantConfigStore(Path.home() / ".config/pixel-gemini-bridge")
    cfg = store.load()
    active_wake = wake_word or cfg["wake_word"]
    active_wmodel = whisper_model or cfg["whisper_model"]
    active_provider = provider or cfg["ai_provider"]
    mic_device = detect_best_mic_source(cfg.get("mic_device", ""))

    py_bin = find_whisper_python()
    stt: PersistentWhisper | None = None
    if py_bin:
        print(f"Loading local Whisper model '{active_wmodel}' via {py_bin}...", flush=True)
        stt = PersistentWhisper(py_bin, model=active_wmodel)
        stt.start()
    elif not os.environ.get("GEMINI_API_KEY"):
        print("Error: Neither local Whisper nor GEMINI_API_KEY is available for STT.", flush=True)
        return

    gcp_voice = GoogleCloudVoiceClient(store.config_dir)
    vp_store = VoiceprintStore(store.config_dir)

    cloud_stt_block = {"until": 0.0}

    def _transcribe(
        pcm: bytes, cur_cfg: dict[str, Any], use_cloud: bool = False
    ) -> tuple[str, str, dict[str, Any]]:
        load_env_file(store.env_path)
        stt_eng = cur_cfg.get("stt_engine", "whisper_local")
        cap = float(cur_cfg.get("monthly_budget_usd", 8.50))

        # Opt-in cloud STT ONLY — strictly verify owner voiceprint locally BEFORE any audio leaves the machine!
        cloud_wanted = stt_eng == "cloud_chirp3_always" or (stt_eng == "cloud_chirp3_hybrid" and use_cloud)
        gemini_wanted = stt_eng == "gemini_audio" and bool(os.environ.get("GEMINI_API_KEY", ""))
        pre_emb: list[float] | None = None
        if cloud_wanted or gemini_wanted:
            owner_ok, pre_emb, vp_score = verify_owner_before_cloud(pcm, cur_cfg, vp_store, py_bin)
            if not owner_ok:
                print(
                    f"[Privacy guard] Blocked cloud STT upload: speaker not verified locally (score={vp_score:.2f})",
                    flush=True,
                )
                return "", "voiceprint_blocked_cloud", {"embedding": pre_emb, "score": vp_score}

        if cloud_wanted and time.time() >= cloud_stt_block["until"] and gcp_voice.auth_info()["stt_v2_ready"]:
            centered = remove_dc_offset(pcm)
            txt, err = gcp_voice.recognize_chirp3(
                centered,
                language_code=cur_cfg.get("stt_language", "en-IN"),
                region=cur_cfg.get("gcp_region", "us"),
                project_override=cur_cfg.get("gcp_project_id", ""),
                cap_override=cap,
                free_tier_only=bool(cur_cfg.get("stt_free_tier_only", True)),
            )
            if txt:
                emb = pre_emb if pre_emb is not None else (extract_voiceprint_from_pcm(pcm, py_bin, SAMPLE_RATE) if py_bin else None)
                return txt, "chirp_3", {"embedding": emb, "cloud_stt": True}
            if err and err != "google_cloud_not_configured":
                if err == "stt_free_tier_exhausted":
                    cloud_stt_block["until"] = time.time() + 3600
                    print(
                        "[Chirp 3 STT free 60 min/mo reached -> automatically using local GPU Whisper]",
                        flush=True,
                    )
                elif "403" in err or "PERMISSION_DENIED" in err or "denied" in err.lower():
                    cloud_stt_block["until"] = time.time() + 86400
                    print(
                        "[Chirp 3 STT paused 24h: service account lacks 'Cloud Speech Client' "
                        "(roles/speech.client). Using fast local GPU Whisper.]",
                        flush=True,
                    )
                else:
                    print(f"[Chirp 3 STT fallback -> local Whisper: {err[:160]}]", flush=True)

        g_key = os.environ.get("GEMINI_API_KEY", "")
        if gemini_wanted and g_key:
            text = transcribe_gemini_audio(pcm, g_key, cur_cfg.get("gemini_model", "gemini-2.5-flash"))
            if text:
                emb = pre_emb if pre_emb is not None else (extract_voiceprint_from_pcm(pcm, py_bin, SAMPLE_RATE) if py_bin else None)
                return text, "gemini_audio", {"embedding": emb, "cloud_stt": True}

        # Keep prompt ultra-short (wake phrase only) so Whisper NEVER echoes a list of commands on silence!
        wake_title = (cur_cfg.get("wake_word") or active_wake).title()
        hint = f"{wake_title}."
        if not stt:
            return "", "whisper_local", {}
        detail = stt.transcribe_pcm_detailed(pcm, initial_prompt=hint, want_embedding=True)
        return str(detail.get("text", "")).strip(), "whisper_local", detail

    def _speak(text: str, cur_cfg: dict[str, Any]) -> str:
        if not speak or not cur_cfg.get("speak_replies", True):
            return "muted"
        load_env_file(store.env_path)
        return speak_text(
            text,
            tts_engine=cur_cfg.get("tts_engine", "auto"),
            tts_voice=cur_cfg.get("tts_voice", "en-IN-Chirp3-HD-Charon"),
            config_dir=store.config_dir,
            gcp_project_id=cur_cfg.get("gcp_project_id", ""),
            monthly_budget_usd=float(cur_cfg.get("monthly_budget_usd", 8.50)),
        )

    def _sync_agent(cur_cfg: dict[str, Any]) -> None:
        load_env_file(store.env_path)
        agent.api_key = os.environ.get("GEMINI_API_KEY", agent.api_key)
        agent.claude_api_key = os.environ.get("ANTHROPIC_API_KEY", agent.claude_api_key)
        agent.model = cur_cfg.get("gemini_model", agent.model)
        agent.claude_model = cur_cfg.get("claude_model", agent.claude_model)

    print(
        f"{cfg['assistant_name']} Voice READY — say '{active_wake.title()}'! "
        f"(Mic: {mic_device or 'default'}, AI: {agent.resolve_provider(active_provider)}, "
        f"TTS: {cfg['tts_engine']}/{cfg['tts_voice']}, Follow-up: {cfg['followup_seconds']}s)",
        flush=True,
    )
    store.append_voice_event("ready", wake_word=active_wake, mic=mic_device or "default")

    if once:
        try:
            _speak("Listening", cfg)
            rec_proc = _open_pcm_stream(mic_device)
            assert rec_proc.stdout is not None
            pcm = _read_exact(rec_proc.stdout, int(SAMPLE_RATE * 2 * seconds))
            rec_proc.terminate()
            rec_proc.wait(timeout=2.0)
            text, _, _ = _transcribe(pcm, cfg, use_cloud=True)
            if not text:
                print("(No speech detected)", flush=True)
                return
            _, cleaned = extract_wake_command(text, active_wake)
            prompt = cleaned or text
            print(f"You > {prompt}", flush=True)
            _sync_agent(cfg)
            res = agent.ask(prompt, session_key="voice-sirius", provider=active_provider)
            reply = res.get("reply", "")
            print(f"{cfg['assistant_name']} > {reply}", flush=True)
            store.append_voice_event("turn", user=prompt, reply=reply, provider=res.get("provider"))
            system_ctrl.notify(cfg["assistant_name"], reply[:250])
            _speak(reply, cfg)
        finally:
            if stt:
                stt.stop()
        return

    # Show warm time-of-day HUD card + spoken greeting with owner's name BEFORE opening mic!
    import datetime as _dt
    _hr = _dt.datetime.now().hour
    _owner = (cfg.get("owner_name") or "").strip()
    _who = f", {_owner}" if _owner else ""
    if 5 <= _hr < 12:
        _boot_greet = f"Good morning{_who}!"
    elif 12 <= _hr < 17:
        _boot_greet = f"Good afternoon{_who}!"
    elif 17 <= _hr < 22:
        _boot_greet = f"Good evening{_who}!"
    else:
        _boot_greet = f"Hey{_who}, up late?"
    publish_hud_state(
        "wake",
        assistant_name=cfg["assistant_name"],
        subtitle=f"{_boot_greet} Say '{active_wake.title()}' anytime",
        reply_text=f"{_boot_greet} I'm here whenever you need me.",
        mood="warm",
        audio_level=0.45,
        ttl_seconds=5.5,
    )
    _speak(f"{_boot_greet} I'm here whenever you need me.", cfg)
    time.sleep(0.35)
    system_ctrl.notify(f"{cfg['assistant_name']}", f"{_boot_greet} Say '{active_wake.title()}' anytime.")

    rec_proc = _open_pcm_stream(mic_device)
    assert rec_proc.stdout is not None
    ac_noise_floor = _calibrate_ac_noise_floor(rec_proc.stdout)
    print(f"[VAD calibrated] ac_ambient_rms={ac_noise_floor:.1f}", flush=True)

    pre_roll: collections.deque[bytes] = collections.deque(maxlen=4)  # 0.8s pre-roll
    speech_buf = bytearray()
    in_speech = False
    speech_start_ts = 0.0
    utterance_peak_rms = 0.0
    utterance_rms_hist: list[float] = []
    silence_frames = 0
    dead_mic_frames = 0
    conversation_until = 0.0
    consecutive_followups = 0

    try:
        while True:
            frame = _read_exact(rec_proc.stdout, FRAME_BYTES)
            if len(frame) < FRAME_BYTES:
                rec_proc.terminate()
                time.sleep(0.5)
                rec_proc = _open_pcm_stream(mic_device)
                assert rec_proc.stdout is not None
                ac_noise_floor = _calibrate_ac_noise_floor(rec_proc.stdout)
                continue

            # Ignore mic audio while ANY Cyrus process is speaking aloud OR recording a voiceprint sample!
            if is_tts_active_or_recent(store.config_dir, cooldown_sec=0.75) or is_voice_enrolling(
                store.config_dir, cooldown_sec=1.5
            ):
                if in_speech or speech_buf:
                    speech_buf.clear()
                    in_speech = False
                    silence_frames = 0
                    utterance_peak_rms = 0.0
                    utterance_rms_hist.clear()
                if is_voice_enrolling(store.config_dir, cooldown_sec=1.5):
                    conversation_until = 0.0
                pre_roll.clear()
                continue

            cur_cfg = store.load()
            sens = float(cur_cfg.get("vad_sensitivity", 1.45))
            ac_rms = pcm_ac_rms(frame)
            # Allow ambient floor up to 4500 so high-gain laptop mics / cooling fans never lock VAD open
            effective_floor = min(ac_noise_floor, 4500.0)
            threshold = max(170.0, effective_floor * sens)

            if not in_speech:
                pre_roll.append(frame)
                if ac_rms > threshold:
                    in_speech = True
                    speech_start_ts = time.time()
                    utterance_peak_rms = ac_rms
                    utterance_rms_hist = [ac_rms]
                    silence_frames = 0
                    dead_mic_frames = 0
                    speech_buf.clear()
                    for prev in pre_roll:
                        speech_buf.extend(prev)
                else:
                    ac_noise_floor = min(4500.0, ac_noise_floor * 0.90 + ac_rms * 0.10)
                    # Self-recover if PipeWire bound us to a dead/unplugged mic on boot (<20 AC-RMS for ~10s)
                    if ac_rms < 20.0:
                        dead_mic_frames += 1
                        if dead_mic_frames >= 50:
                            dead_mic_frames = 0
                            new_mic = detect_best_mic_source(cur_cfg.get("mic_device", ""), wait_seconds=2.0)
                            if new_mic and new_mic != mic_device:
                                print(f"[Mic self-recovery] Switching dead mic {mic_device} -> {new_mic}", flush=True)
                                mic_device = new_mic
                                rec_proc.terminate()
                                try:
                                    rec_proc.wait(timeout=2.0)
                                except Exception:
                                    rec_proc.kill()
                                rec_proc = _open_pcm_stream(mic_device)
                                assert rec_proc.stdout is not None
                                ac_noise_floor = _calibrate_ac_noise_floor(rec_proc.stdout)
                                print(f"[VAD recalibrated] ac_ambient_rms={ac_noise_floor:.1f}", flush=True)
                    else:
                        dead_mic_frames = 0
                continue

            speech_buf.extend(frame)
            utterance_rms_hist.append(ac_rms)
            if ac_rms > utterance_peak_rms:
                utterance_peak_rms = ac_rms

            # End-of-speech triggers when RMS drops back near noise floor OR >10 dB below utterance peak
            end_thr = max(effective_floor * 1.20, threshold * 0.82, utterance_peak_rms * 0.35)
            if ac_rms > end_thr:
                silence_frames = 0
            else:
                silence_frames += 1

            # Snappy 0.6s end-of-speech pause (3 frames @ 200ms), 10s safety cap
            max_bytes = SAMPLE_RATE * 2 * 10
            if silence_frames < 3 and len(speech_buf) < max_bytes:
                continue

            # If we hit the 10s cap (e.g. fan noise jumped), re-anchor ambient floor to the quietest 25% of frames
            if len(speech_buf) >= max_bytes and len(utterance_rms_hist) >= 8:
                sorted_rms = sorted(utterance_rms_hist)
                q25 = sorted_rms[len(sorted_rms) // 4]
                if q25 > ac_noise_floor:
                    ac_noise_floor = min(4500.0, ac_noise_floor * 0.5 + q25 * 0.5)

            pcm_copy = bytes(speech_buf)
            speech_buf.clear()
            in_speech = False
            silence_frames = 0
            utterance_peak_rms = 0.0
            utterance_rms_hist.clear()

            if len(pcm_copy) < int(SAMPLE_RATE * 2 * 0.45):
                continue

            # Evaluate follow-up against when the user STARTED speaking so long sentences never expire mid-turn
            in_followup = speech_start_ts < conversation_until
            if not in_followup:
                consecutive_followups = 0
            transcript, used_stt, meta = _transcribe(pcm_copy, cur_cfg, use_cloud=in_followup)
            if not transcript:
                continue

            # 1. Anti-loop: filter Whisper room-noise hallucinations & repetitive loops BEFORE waking!
            if used_stt == "whisper_local":
                is_hall, reason = is_whisper_hallucination(
                    transcript,
                    no_speech_prob=float(meta.get("no_speech_prob", 0.0)),
                    avg_logprob=float(meta.get("avg_logprob", 0.0)),
                    compression_ratio=float(meta.get("compression_ratio", 1.0)),
                )
                # Never block when the user repeats the wake phrase ("Hey Cyrus, hey Cyrus")
                if is_hall and (reason == "repeated_clause" or reason.startswith("repetitive_ratio")) and extract_wake_command(
                    transcript, cur_cfg.get("wake_word") or active_wake
                )[0]:
                    is_hall = False
                if is_hall:
                    print(f"[Filtered hallucination ({reason})] {transcript[:90]}", flush=True)
                    continue

            cur_wake = cur_cfg.get("wake_word") or active_wake
            has_wake_phrase = extract_wake_command(transcript, cur_wake)[0]
            # 2. Owner Voice Recognition (Stage 1: GPU ECAPA-TDNN 192-dim + acoustic liveness)
            vp_st = vp_store.status()
            vp_enrolled = vp_st["enrolled"]
            if cur_cfg.get("voiceprint_enabled", True) and vp_enrolled:
                live_ok, live_metrics = check_live_voice_acoustics(pcm_copy, SAMPLE_RATE)
                if not live_ok:
                    print(
                        f"[Replay/non-live audio ignored: {live_metrics}] {transcript[:80]}",
                        flush=True,
                    )
                    continue
                is_ecapa = vp_st.get("dim") == 192
                raw_thr = float(cur_cfg.get("voiceprint_threshold", 0.45 if is_ecapa else 0.72))
                # If user upgraded from 256-dim resemblyzer to 192-dim ECAPA-TDNN, keep ECAPA threshold calibrated
                vp_thr = min(raw_thr, 0.55) if (is_ecapa and raw_thr >= 0.65) else raw_thr
                word_count = len(transcript.split())
                if is_ecapa:
                    if has_wake_phrase and not in_followup and word_count <= 3:
                        eff_thr = max(0.32, round(vp_thr - 0.10, 2))
                    elif has_wake_phrase and not in_followup and word_count <= 6:
                        eff_thr = max(0.38, round(vp_thr - 0.05, 2))
                    else:
                        eff_thr = vp_thr
                else:
                    if has_wake_phrase and not in_followup and word_count <= 3:
                        eff_thr = max(0.60, round(vp_thr - 0.12, 2))
                    elif has_wake_phrase and not in_followup and word_count <= 6:
                        eff_thr = max(0.66, round(vp_thr - 0.06, 2))
                    else:
                        eff_thr = vp_thr
                ok_speaker, sim = vp_store.verify(meta.get("embedding"), threshold=eff_thr)
                if not ok_speaker:
                    print(
                        f"[Other voice ignored: sim={sim:.2f} < {eff_thr:.2f}] {transcript[:80]}",
                        flush=True,
                    )
                    continue
                print(f"[STT:{used_stt} | owner sim={sim:.2f} >= {eff_thr:.2f}] {transcript}", flush=True)
            else:
                print(f"[STT:{used_stt}] {transcript}", flush=True)

            cur_name = cur_cfg.get("assistant_name") or "Cyrus"
            cur_prov = provider or cur_cfg.get("ai_provider") or "auto"
            followup_sec = int(cur_cfg.get("followup_seconds", 20))

            triggered, cmd = extract_wake_command(transcript, cur_wake)
            # Require explicit wake phrase ("Hey Cyrus" / "Arey Cyrus") so casual room greetings never wake Cyrus
            if triggered:
                consecutive_followups = 0

            # In hybrid mode, if local Whisper caught the wake word + a command, refine once with Chirp 3
            if (
                triggered
                and cmd
                and used_stt == "whisper_local"
                and cur_cfg.get("stt_engine") == "cloud_chirp3_hybrid"
                and time.time() >= cloud_stt_block["until"]
                and gcp_voice.auth_info()["stt_v2_ready"]
            ):
                cloud_txt, cloud_src, _ = _transcribe(pcm_copy, cur_cfg, use_cloud=True)
                if cloud_src == "chirp_3" and cloud_txt:
                    used_stt = "chirp_3"
                    print(f"[STT:chirp_3 refined] {cloud_txt}", flush=True)
                    _, refined_cmd = extract_wake_command(cloud_txt, cur_wake)
                    cmd = refined_cmd or cloud_txt

            # Catch stop/dismiss phrases even when the user says Cyrus's name ("Stop listening now Cyrus", "Bye Cyrus")
            if (in_followup or triggered) and (
                is_stop_phrase(transcript) or (cmd and is_stop_phrase(cmd))
            ):
                conversation_until = 0.0
                consecutive_followups = 0
                print("[Conversation ended by user]", flush=True)
                publish_hud_state("idle", assistant_name=cur_name)
                rec_proc.terminate()
                rec_proc.wait(timeout=2.0)
                _speak("Got it, I'll be here whenever you need me.", cur_cfg)
                time.sleep(0.25)
                rec_proc = _open_pcm_stream(mic_device)
                assert rec_proc.stdout is not None
                pre_roll.clear()
                continue

            if not triggered and in_followup:
                consecutive_followups += 1
                triggered = True
                cmd = transcript.strip()

            if not triggered:
                continue

            print(f"[Active {'follow-up' if in_followup else 'wake'}] {transcript}", flush=True)
            if not cmd or len(cmd) < 2:
                rec_proc.terminate()
                rec_proc.wait(timeout=2.0)
                followup_end = time.time() + max(10, followup_sec)
                publish_hud_state(
                    "wake",
                    assistant_name=cur_name,
                    subtitle="Yes? I'm listening — speak your command...",
                    audio_level=0.75,
                    followup_until=followup_end,
                    ttl_seconds=max(10, followup_sec) + 2,
                )
                _speak("Yeah? I'm here.", cur_cfg)
                time.sleep(0.25)
                conversation_until = time.time() + max(10, followup_sec)
                publish_hud_state(
                    "followup",
                    assistant_name=cur_name,
                    subtitle="Listening for your command...",
                    audio_level=0.5,
                    followup_until=conversation_until,
                    ttl_seconds=max(10, followup_sec) + 2,
                )
                rec_proc = _open_pcm_stream(mic_device)
                assert rec_proc.stdout is not None
                pre_roll.clear()
                continue

            print(f"You > {cmd}", flush=True)
            stt_badge = " · [Cloud STT]" if used_stt in ("chirp_3", "gemini_audio") else ""
            publish_hud_state(
                "thinking",
                assistant_name=cur_name,
                subtitle=f"Analyzing & running tools...{stt_badge}",
                user_text=cmd,
                provider=agent.resolve_provider(cur_prov),
                audio_level=0.55,
                ttl_seconds=45.0,
            )
            _sync_agent(cur_cfg)
            res = agent.ask(cmd, session_key="voice-sirius", provider=cur_prov)
            tool_names = [a["tool"] for a in res.get("tool_actions", [])]
            for act in res.get("tool_actions", []):
                print(f"  [tool] {act['tool']} -> ok={act['result'].get('ok')}", flush=True)
            reply = res.get("reply", "")
            print(f"{cur_name} > {reply}\n", flush=True)
            store.append_voice_event(
                "turn",
                user=cmd,
                reply=reply,
                provider=res.get("provider"),
                tools=tool_names,
            )

            # Pause mic while speaking reply so assistant never triggers on itself
            rec_proc.terminate()
            rec_proc.wait(timeout=2.0)
            mood = str(res.get("mood") or "warm")
            publish_hud_state(
                "speaking",
                assistant_name=cur_name,
                user_text=cmd,
                reply_text=reply,
                tools=tool_names,
                provider=str(res.get("provider") or ""),
                mood=mood,
                audio_level=0.85,
                ttl_seconds=35.0,
            )
            used_tts = _speak(reply, cur_cfg)
            adaptive_sec = compute_adaptive_followup_seconds(
                reply, followup_sec, consecutive_followups=consecutive_followups
            )
            print(f"[TTS:{used_tts}] Adaptive follow-up window: {adaptive_sec}s (followups={consecutive_followups})", flush=True)
            time.sleep(0.35)

            if adaptive_sec > 0:
                conversation_until = time.time() + adaptive_sec
                publish_hud_state(
                    "followup",
                    assistant_name=cur_name,
                    subtitle="Speak anytime — adaptive listening active",
                    user_text=cmd,
                    reply_text=reply,
                    tools=tool_names,
                    provider=str(res.get("provider") or ""),
                    mood=mood,
                    audio_level=0.35,
                    followup_until=conversation_until,
                    ttl_seconds=adaptive_sec + 3,
                )
            else:
                conversation_until = 0.0
                consecutive_followups = 0
                publish_hud_state("idle", assistant_name=cur_name)
            rec_proc = _open_pcm_stream(mic_device)
            assert rec_proc.stdout is not None
            # Quick 2-frame recalibration (0.4s) so user can speak right away!
            quick_vals = []
            for _ in range(2):
                qf = _read_exact(rec_proc.stdout, FRAME_BYTES)
                if len(qf) == FRAME_BYTES:
                    quick_vals.append(pcm_ac_rms(qf))
            if quick_vals:
                ac_noise_floor = min(ac_noise_floor * 0.5 + min(quick_vals) * 0.5, 900.0)
            pre_roll.clear()
    except KeyboardInterrupt:
        print("\nVoice assistant stopped.", flush=True)
    finally:
        try:
            rec_proc.terminate()
            rec_proc.wait(timeout=2.0)
        except Exception:
            pass
        if stt:
            stt.stop()
