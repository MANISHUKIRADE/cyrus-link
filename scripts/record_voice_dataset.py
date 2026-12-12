#!/usr/bin/env python3
"""
Interactive 16 kHz mono voice dataset recorder for fine-tuning Cyrus Link's
local Whisper model on Google Colab.

Records short clips from your laptop's PipeWire/ALSA mic, writes `metadata.csv`
(`file_name,transcription`), and packages `~/Downloads/cyrus-voice-dataset.zip`
ready to upload straight into `scripts/colab_finetune_whisper_cyrus.ipynb`.
"""

from __future__ import annotations

import csv
import shutil
import subprocess
import sys
import wave
import zipfile
from pathlib import Path

PROMPTS = [
    # Wake word & conversational triggers
    "Hey Cyrus",
    "Hey Cyrus, what is on my screen right now?",
    "Hey Cyrus, check my Docker containers",
    "Hey Cyrus, open Google Chrome and go to Microsoft Teams",
    "Hey Cyrus, switch to VS Code",
    "Hey Cyrus, stop listening now",
    "Bye Cyrus, go to sleep",
    "Hey Cyrus, check which ports are listening",
    "Hey Cyrus, restart the backend container",
    "Hey Cyrus, check my CPU temperature and battery",
    # Hinglish & Hindi mixed commands
    "Hey Cyrus, mera Chrome open karo",
    "Hey Cyrus, screen pe kya dikh raha hai batao",
    "Hey Cyrus, volume thoda kam karo",
    "Hey Cyrus, volume full kar do",
    "Hey Cyrus, laptop ka battery kitna bacha hai",
    "Hey Cyrus, Wi-Fi connected hai kya check karo",
    "Hey Cyrus, Bluetooth on kar do",
    "Hey Cyrus, aaj ka weather kaisa hai",
    "Hey Cyrus, git status check karo aur batao kya change hua hai",
    "Hey Cyrus, port 3000 pe kya chal raha hai",
    "Hey Cyrus, docker logs dikhao",
    "Hey Cyrus, ek reminder set karo 10 minute baad",
    "Hey Cyrus, ye file save kar do",
    "Hey Cyrus, speaker mute kar do",
    "Hey Cyrus, Teams me message check karo",
    "Thik hai Cyrus, abhi band karo",
    "Haan haan, ye wala open karo",
    "Nahi, cancel kar do",
    "Ek minute ruko, main check karta hoon",
    "Sahi hai, aage badho",
    # Pure English dev & desktop commands
    "Open a new tab in Google Chrome and search for FastAPI docs",
    "Take a screenshot and summarize the error on screen",
    "Show me the last fifty lines of the systemd service logs",
    "Check disk space and find the largest folders in my home directory",
    "Lower screen brightness to forty percent",
    "Play the next track on Spotify",
    "Pause the music right now",
    "Lock my screen please",
    "Search my files for the deployment yaml",
    "Run the unit tests in the current repository",
    "Summarize what I worked on today",
    "Remind me to push the release branch at six PM",
    "What is my local IP address on Wi-Fi?",
    "Check GPU utilization with nvidia smi",
    "Good morning Cyrus, give me my daily briefing",
]


def find_recorder() -> list[str]:
    if shutil.which("parecord"):
        return ["parecord", "--format=s16le", "--rate=16000", "--channels=1", "--raw"]
    if shutil.which("arecord"):
        return ["arecord", "-q", "-f", "S16_LE", "-r", "16000", "-c", "1", "-t", "raw"]
    raise RuntimeError("Neither 'parecord' nor 'arecord' found on PATH.")


def record_clip(cmd: list[str], out_wav: Path) -> float:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.stdout is not None
    chunks: list[bytes] = []
    print("  [REC] Speak now... press ENTER to stop recording.", flush=True)
    import threading

    stop_ev = threading.Event()

    def _reader() -> None:
        while not stop_ev.is_set():
            data = proc.stdout.read(3200)  # 100ms chunks
            if not data:
                break
            chunks.append(data)

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    try:
        input()
    finally:
        stop_ev.set()
        proc.terminate()
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.kill()
        t.join(timeout=1.5)

    pcm = b"".join(chunks)
    with wave.open(str(out_wav), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(pcm)
    return len(pcm) / (16000.0 * 2.0)


def main() -> None:
    out_dir = Path.home() / "Downloads" / "cyrus-voice-dataset"
    audio_dir = out_dir / "audio"
    audio_dir.mkdir(parents=True, exist_ok=True)
    meta_path = out_dir / "metadata.csv"
    zip_path = Path.home() / "Downloads" / "cyrus-voice-dataset.zip"

    rec_cmd = find_recorder()
    rows: list[tuple[str, str]] = []
    existing: dict[str, str] = {}
    if meta_path.is_file():
        with meta_path.open("r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                existing[row["file_name"]] = row["transcription"]

    print(f"Cyrus Voice Dataset Recorder ({len(PROMPTS)} prompts)")
    print(f"Saving clips to: {out_dir}")
    print("Controls: [ENTER]=record, [s]=skip, [q]=finish & export zip\n")

    for idx, text in enumerate(PROMPTS, start=1):
        fname = f"audio/clip_{idx:03d}.wav"
        wav_path = out_dir / fname
        if fname in existing and wav_path.is_file():
            rows.append((fname, existing[fname]))
            continue
        while True:
            print(f"[{idx}/{len(PROMPTS)}] Say:\n  \"{text}\"")
            choice = input("  Press ENTER to start (s=skip, q=quit): ").strip().lower()
            if choice == "q":
                break
            if choice == "s":
                break
            dur = record_clip(rec_cmd, wav_path)
            print(f"  Recorded {dur:.2f}s -> {fname}")
            confirm = input("  Keep? [ENTER=yes, r=re-record, s=skip]: ").strip().lower()
            if confirm == "r":
                continue
            if confirm == "s":
                wav_path.unlink(missing_ok=True)
                break
            rows.append((fname, text))
            break
        if choice == "q":
            break

    with meta_path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["file_name", "transcription"])
        for fname, text in rows:
            w.writerow([fname, text])

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(meta_path, arcname="metadata.csv")
        for fname, _ in rows:
            p = out_dir / fname
            if p.is_file():
                zf.write(p, arcname=fname)

    print(f"\nDone! Saved {len(rows)} clips to: {zip_path}")
    print("Upload this zip into scripts/colab_finetune_whisper_cyrus.ipynb on Google Colab (T4 GPU).")


if __name__ == "__main__":
    main()
