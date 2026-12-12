"""
Offline Speaker Voiceprint Verification (Owner-Only Voice Lock) for Cyrus.

Uses librosa/numpy acoustic embeddings (MFCC C1..19 + delta MFCC + YIN pitch F0
distribution + spectral shape + ZCR, L2-normalized ~91-dim vector) so Cyrus can:
- Enroll the owner's voice from 1-6 short samples (4s each via laptop mic or WAV)
- Verify incoming utterances in ~15ms with 0 extra network calls or model downloads
- Ignore other people's voices, TV audio, and background chatter (zero tokens wasted!)
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import tempfile
import time
import wave
from pathlib import Path
from typing import Any

# Python snippet run inside hindi-dub-env (which has numpy + librosa) for one-shot enrollment
VOICEPRINT_EXTRACTOR_CODE = r"""
import json, os, sys, warnings, wave
from pathlib import Path
warnings.filterwarnings("ignore")
import numpy as np
import librosa
try:
    import torch as _torch
    from speechbrain.inference.speaker import EncoderClassifier as _EcapaClassifier
except Exception:
    _torch = None
    _EcapaClassifier = None
try:
    from resemblyzer import VoiceEncoder as _VoiceEncoder, preprocess_wav as _preprocess_wav
except Exception:
    _VoiceEncoder = None
    _preprocess_wav = None

_ECAPA_ENC = None
_GE2E_ENC = None

def _trim_silence_for_speaker(y: np.ndarray, sr: int = 16000) -> np.ndarray:
    rms = librosa.feature.rms(y=y, frame_length=400, hop_length=160)[0]
    if rms.size < 4:
        return y
    thr = max(0.02, float(np.percentile(rms, 75)) * 0.20)
    idx = np.where(rms >= thr)[0]
    if idx.size < 3:
        return y
    start = max(0, int(idx[0]) * 160 - 800)
    end = min(y.size, int(idx[-1]) * 160 + 1600)
    trimmed = y[start:end]
    return trimmed if trimmed.size >= int(sr * 0.25) else y

def extract_voiceprint(wav_path: str) -> list[float] | None:
    global _ECAPA_ENC, _GE2E_ENC
    with wave.open(wav_path, "rb") as wf:
        raw = wf.readframes(wf.getnframes())
        sr = wf.getframerate()
    y = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
    if y.size < sr * 0.35:
        return None
    y = y - float(np.mean(y))
    peak = float(np.max(np.abs(y)))
    if peak < 1e-4:
        return None
    y = y / peak
    if sr != 16000:
        y = librosa.resample(y, orig_sr=sr, target_sr=16000)
        sr = 16000
    y_speech = _trim_silence_for_speaker(y, sr)

    # 1. Primary (Stage 1): 192-dim GPU ECAPA-TDNN (SpeechBrain VoxCeleb, 100% offline, ~9 ms on RTX 3050)
    ecapa_dir = Path.home() / ".config/pixel-gemini-bridge/models/ecapa-tdnn"
    if _EcapaClassifier is not None and _torch is not None and (ecapa_dir / "hyperparams.yaml").is_file():
        try:
            if _ECAPA_ENC is None:
                dev = "cuda:0" if _torch.cuda.is_available() else "cpu"
                _ECAPA_ENC = _EcapaClassifier.from_hparams(
                    source=str(ecapa_dir),
                    savedir=str(ecapa_dir),
                    run_opts={"device": dev},
                )
            sig = _torch.from_numpy(y_speech.astype(np.float32)).unsqueeze(0)
            with _torch.no_grad():
                emb = _ECAPA_ENC.encode_batch(sig).squeeze().detach().cpu().numpy()
            norm = float(np.linalg.norm(emb))
            if norm > 1e-6:
                emb = emb / norm
                return [round(float(x), 6) for x in emb]
        except Exception:
            pass

    # 2. Secondary: 256-dim neural GE2E d-vector (resemblyzer)
    if _VoiceEncoder is not None and _preprocess_wav is not None:
        try:
            if _GE2E_ENC is None:
                _GE2E_ENC = _VoiceEncoder("cpu", verbose=False)
            wav_proc = _preprocess_wav(y_speech, source_sr=sr)
            if wav_proc.size >= int(16000 * 0.25):
                emb = _GE2E_ENC.embed_utterance(wav_proc)
                norm = float(np.linalg.norm(emb))
                if norm > 1e-6:
                    emb = emb / norm
                    return [round(float(x), 6) for x in emb]
        except Exception:
            pass

    # Fallback: acoustic MFCC + YIN F0 + spectral shape vector (~91-dim)
    rms = librosa.feature.rms(y=y, frame_length=512, hop_length=160)[0]
    thr = max(0.03, float(np.percentile(rms, 65)) * 0.35)
    active = rms >= thr
    if int(np.sum(active)) < 8:
        active = np.ones_like(rms, dtype=bool)

    y_pre = np.append(y[0], y[1:] - 0.97 * y[:-1])
    mfcc = librosa.feature.mfcc(y=y_pre, sr=sr, n_mfcc=20, n_fft=512, hop_length=160, fmin=80, fmax=7600)
    mfcc_use = mfcc[1:, :][:, active[: mfcc.shape[1]]]
    if mfcc_use.shape[1] < 4:
        mfcc_use = mfcc[1:, :]
    width = min(9, mfcc_use.shape[1] if mfcc_use.shape[1] % 2 == 1 else max(3, mfcc_use.shape[1] - 1))
    delta = librosa.feature.delta(mfcc_use, width=width) if mfcc_use.shape[1] >= 3 else np.zeros_like(mfcc_use)

    # Pitch F0 register (strong speaker differentiator)
    f0 = librosa.yin(y, fmin=65, fmax=360, sr=sr, frame_length=1024, hop_length=160)
    voiced = f0[(f0 > 70) & (f0 < 340)]
    if voiced.size >= 4:
        log_f0 = np.log2(voiced / 100.0)
        f0_feats = np.array([
            float(np.mean(log_f0)),
            float(np.median(log_f0)),
            float(np.std(log_f0)),
            float(np.percentile(log_f0, 25)),
            float(np.percentile(log_f0, 75)),
        ], dtype=np.float32) * 3.2
    else:
        f0_feats = np.zeros(5, dtype=np.float32)

    cent = librosa.feature.spectral_centroid(y=y_pre, sr=sr, n_fft=512, hop_length=160)[0]
    bw = librosa.feature.spectral_bandwidth(y=y_pre, sr=sr, n_fft=512, hop_length=160)[0]
    roll = librosa.feature.spectral_rolloff(y=y_pre, sr=sr, n_fft=512, hop_length=160)[0]
    zcr = librosa.feature.zero_crossing_rate(y=y_pre, frame_length=512, hop_length=160)[0]
    m_len = min(len(active), len(cent))
    mask = active[:m_len]
    if int(np.sum(mask)) < 4:
        mask = np.ones(m_len, dtype=bool)
    spec_feats = np.array([
        float(np.mean(np.log1p(cent[:m_len][mask]))),
        float(np.std(np.log1p(cent[:m_len][mask]))),
        float(np.mean(np.log1p(bw[:m_len][mask]))),
        float(np.std(np.log1p(bw[:m_len][mask]))),
        float(np.mean(np.log1p(roll[:m_len][mask]))),
        float(np.std(np.log1p(roll[:m_len][mask]))),
        float(np.mean(zcr[:m_len][mask])) * 10.0,
        float(np.std(zcr[:m_len][mask])) * 10.0,
    ], dtype=np.float32)

    vec = np.concatenate([
        np.mean(mfcc_use, axis=1) / 25.0,
        np.std(mfcc_use, axis=1) / 25.0,
        np.mean(delta, axis=1) / 8.0,
        np.std(delta, axis=1) / 8.0,
        f0_feats,
        spec_feats / 6.0,
    ]).astype(np.float32)
    vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
    norm = float(np.linalg.norm(vec))
    if norm < 1e-6:
        return None
    vec = vec / norm
    return [round(float(x), 6) for x in vec]

if __name__ == "__main__":
    emb = extract_voiceprint(sys.argv[1])
    print(json.dumps({"ok": emb is not None, "embedding": emb}))
"""


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """Compute cosine similarity between two equal-length vectors in pure Python."""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na < 1e-9 or nb < 1e-9:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


def _normalize(vec: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in vec))
    if n < 1e-9:
        return vec
    return [round(x / n, 6) for x in vec]


def extract_voiceprint_from_wav(wav_path: Path, python_bin: str) -> list[float] | None:
    """Run the acoustic voiceprint extractor in the ML Python environment."""
    try:
        proc = subprocess.run(
            [python_bin, "-c", VOICEPRINT_EXTRACTOR_CODE, str(wav_path)],
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        data = json.loads(proc.stdout.strip().splitlines()[-1])
        emb = data.get("embedding")
        return emb if isinstance(emb, list) and len(emb) >= 16 else None
    except Exception:
        return None


def extract_voiceprint_from_pcm(pcm_bytes: bytes, python_bin: str, sample_rate: int = 16000) -> list[float] | None:
    """Write 16kHz mono PCM to a temp WAV and extract its voiceprint embedding."""
    with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
        wav_path = Path(tmp.name)
    try:
        with wave.open(str(wav_path), "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(sample_rate)
            wf.writeframes(pcm_bytes)
        return extract_voiceprint_from_wav(wav_path, python_bin)
    finally:
        try:
            wav_path.unlink(missing_ok=True)
        except OSError:
            pass


class VoiceprintStore:
    """Stores owner voiceprint embeddings and verifies incoming speakers."""

    MAX_SAMPLES = 12

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.path = config_dir / "voiceprint.json"
        self._mtime = 0.0
        self._data: dict[str, Any] = self._load_fresh()

    def _load_fresh(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"owner": "Sirus", "samples": [], "centroid": [], "updated_at": 0}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._mtime = self.path.stat().st_mtime
                return raw
        except Exception:
            pass
        return {"owner": "Sirus", "samples": [], "centroid": [], "updated_at": 0}

    def _reload_if_changed(self) -> None:
        if not self.path.is_file():
            if self._data.get("samples"):
                self._data = {"owner": "Sirus", "samples": [], "centroid": [], "updated_at": 0}
                self._mtime = 0.0
            return
        try:
            mt = self.path.stat().st_mtime
            if mt != self._mtime:
                self._data = self._load_fresh()
        except OSError:
            pass

    def _save(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        samples = self._data.get("samples") or []
        if samples:
            dim = len(samples[0])
            mean_vec = [sum(s[i] for s in samples) / len(samples) for i in range(dim)]
            self._data["centroid"] = _normalize(mean_vec)
        else:
            self._data["centroid"] = []
        self._data["updated_at"] = int(time.time())
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, separators=(",", ":")), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        self._mtime = self.path.stat().st_mtime

    def status(self) -> dict[str, Any]:
        self._reload_if_changed()
        samples = self._data.get("samples") or []
        dim = len(samples[0]) if samples else 0
        engine = (
            "ecapa_tdnn_192"
            if dim == 192
            else "resemblyzer_256"
            if dim == 256
            else ("mfcc" if dim else "none")
        )
        return {
            "enrolled": bool(samples),
            "sample_count": len(samples),
            "max_samples": self.MAX_SAMPLES,
            "dim": dim,
            "engine": engine,
            "owner": self._data.get("owner", "Sirus"),
            "updated_at": self._data.get("updated_at", 0),
        }

    def add_sample(self, embedding: list[float], owner: str = "Sirus") -> dict[str, Any]:
        self._reload_if_changed()
        normed = _normalize(embedding)
        samples: list[list[float]] = [
            s for s in (self._data.get("samples") or []) if len(s) == len(normed)
        ]
        samples.append(normed)
        if len(samples) > self.MAX_SAMPLES:
            samples = samples[-self.MAX_SAMPLES :]
        self._data["owner"] = owner or "Sirus"
        self._data["samples"] = samples
        self._save()
        return {"ok": True, **self.status()}

    def clear(self) -> dict[str, Any]:
        self._data = {"owner": "Sirus", "samples": [], "centroid": [], "updated_at": 0}
        self._save()
        return {"ok": True, **self.status()}

    def verify(self, embedding: list[float] | None, threshold: float = 0.80) -> tuple[bool, float]:
        """
        Verify whether an embedding matches the enrolled owner using multi-criteria scoring:
        - Weighted blend: 60% centroid + 25% median sample + 15% best sample
        - Strict centroid floor (`centroid_sim >= threshold - 0.03`) so one noisy sample
          can never accept a different speaker.
        Returns (accepted, similarity_score).
        If no voiceprint is enrolled yet, returns (True, 1.0) so voice still works until enrolled.
        """
        self._reload_if_changed()
        samples = self._data.get("samples") or []
        centroid = self._data.get("centroid") or []
        if not samples or not centroid:
            return True, 1.0
        if not embedding or len(embedding) != len(centroid):
            return False, 0.0
        c_sim = cosine_similarity(embedding, centroid)
        sims = sorted(cosine_similarity(embedding, s) for s in samples)
        best_sim = sims[-1]
        median_sim = sims[len(sims) // 2]
        score = round(0.60 * c_sim + 0.25 * median_sim + 0.15 * best_sim, 4)
        thr = float(threshold)
        accepted = (score >= thr) and (c_sim >= thr - 0.03)
        return accepted, score


def check_live_voice_acoustics(pcm_bytes: bytes, sample_rate: int = 16000) -> tuple[bool, dict[str, float]]:
    """Lightweight acoustic liveness / anti-replay heuristic on 16-bit mono PCM.

    Rejects:
    - Dead/constant synthetic tones or heavily compressed flat broadcast/TV audio
      (ultra-low frame-to-frame RMS modulation variance)
    - Severely clipped speaker-playback distortion (>18% samples near full scale)
    Returns `(is_live, metrics)`.
    """
    if not pcm_bytes or len(pcm_bytes) < int(sample_rate * 2 * 0.35):
        return True, {"reason": 0.0}
    import array

    arr = array.array("h")
    arr.frombytes(pcm_bytes[: (len(pcm_bytes) // 2) * 2])
    n = len(arr)
    if n < 1600:
        return True, {"reason": 0.0}

    # 1. Clipping ratio (loud speaker replay held near mic often clips heavily)
    clipped = sum(1 for x in arr if abs(x) >= 32000)
    clip_ratio = clipped / float(n)

    # 2. Frame-to-frame RMS modulation (40 ms frames): live human speech has crisp syllable
    # peaks & micro-pauses; constant tones / heavily compressed TV beds have flat RMS.
    frame_len = max(160, int(sample_rate * 0.04))
    frame_rms: list[float] = []
    for i in range(0, n - frame_len + 1, frame_len):
        chunk = arr[i : i + frame_len]
        mean = sum(chunk) / float(frame_len)
        rms = math.sqrt(sum((x - mean) ** 2 for x in chunk) / float(frame_len))
        frame_rms.append(rms)

    if len(frame_rms) < 5:
        return True, {"clip_ratio": round(clip_ratio, 4), "rms_cv": 1.0}

    avg_rms = sum(frame_rms) / float(len(frame_rms))
    if avg_rms < 1e-3:
        return False, {"clip_ratio": round(clip_ratio, 4), "rms_cv": 0.0}
    std_rms = math.sqrt(sum((r - avg_rms) ** 2 for r in frame_rms) / float(len(frame_rms)))
    rms_cv = std_rms / avg_rms  # coefficient of variation

    is_live = (clip_ratio <= 0.18) and (rms_cv >= 0.12)
    return is_live, {
        "clip_ratio": round(clip_ratio, 4),
        "rms_cv": round(rms_cv, 4),
    }
