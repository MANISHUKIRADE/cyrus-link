"""
Comprehensive security, cryptography, controller, Gemini tool-calling,
and live WebSocket + Zero-Knowledge Relay E2E tests for Pixel Gemini Bridge.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "laptop-daemon"))
sys.path.insert(0, str(REPO_ROOT / "relay-server"))

from laptop_daemon.controllers import (
    ClipboardFileController,
    InputController,
    SystemController,
    TerminalController,
)
from laptop_daemon.crypto import (
    AuthError,
    ClientHandshake,
    CryptoError,
    DeviceIdentity,
    ReplayError,
    ServerHandshake,
    TrustStore,
    b64u_encode,
    build_pair_request,
    compute_sas,
    verify_pair_ack,
)
from laptop_daemon.config_store import AssistantConfigStore
from laptop_daemon.gemini_agent import GeminiLaptopAgent, select_model_tier, parse_mood_and_clean_reply
from laptop_daemon.google_cloud_voice import CloudBudgetGuard, GoogleCloudVoiceClient
from laptop_daemon.mcp_bridge import McpBridge
from laptop_daemon.memory_harness import CyrusBrainStore
from laptop_daemon.proactive import ProactiveGuardian
from laptop_daemon.server import BridgeDaemon
from laptop_daemon.tls import generate_local_tls_cert, load_env_file, load_or_create_ssl_context
from laptop_daemon.speaker_auth import VoiceprintStore
from laptop_daemon.voice_sirius import (
    compute_adaptive_followup_seconds,
    detect_greeting_wake,
    extract_wake_command,
    is_stop_phrase,
    is_whisper_hallucination,
    pcm_ac_rms,
    remove_dc_offset,
)
from laptop_daemon.ws_lite import ws_connect
from relay_server import ZeroKnowledgeRelay


class TestCryptoProtocol(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self.tmp.name)
        self.laptop = DeviceIdentity.load_or_create(self.cfg / "laptop.json", name="LinuxLaptop")
        self.pixel = DeviceIdentity.generate(name="Pixel 11")
        self.store = TrustStore(self.cfg / "paired.json")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pairing_sas_and_single_use_token(self) -> None:
        pt = self.store.create_pairing_token(ttl_seconds=120)
        req = build_pair_request(self.pixel, self.laptop.device_id, pt.token)
        dev, ack = self.store.process_pair_request(self.laptop, req)

        verified_sas = verify_pair_ack(self.pixel, self.laptop.public_bytes, pt.token, ack)
        self.assertEqual(verified_sas, dev.sas)
        self.assertEqual(verified_sas, compute_sas(self.laptop.public_bytes, self.pixel.public_bytes))

        # Reusing the same pairing token MUST fail
        with self.assertRaises(AuthError):
            self.store.process_pair_request(self.laptop, req)

    def test_handshake_encrypt_decrypt_tamper_and_replay_rejection(self) -> None:
        pt = self.store.create_pairing_token()
        self.store.process_pair_request(
            self.laptop, build_pair_request(self.pixel, self.laptop.device_id, pt.token)
        )

        chs = ClientHandshake(self.pixel, self.laptop.device_id, self.laptop.public_bytes)
        client_hello = chs.build_client_hello()
        server_hello, server_sess = ServerHandshake.handle_client_hello(
            self.laptop, self.store, client_hello
        )
        client_sess = chs.finish(server_hello)
        self.assertEqual(client_sess.session_id, server_sess.session_id)

        # Normal bidirectional encrypted messages
        f1 = client_sess.encrypt_json({"cmd": "ping", "n": 1})
        self.assertEqual(server_sess.decrypt_json(f1), {"cmd": "ping", "n": 1})

        r1 = server_sess.encrypt_json({"ok": True, "reply": "pong"})
        self.assertEqual(client_sess.decrypt_json(r1), {"ok": True, "reply": "pong"})

        # Replay of frame f1 MUST fail
        with self.assertRaises(ReplayError):
            server_sess.decrypt_json(f1)

        # Tampering with ciphertext MUST fail
        f2 = client_sess.encrypt_json({"cmd": "system.lock"})
        tampered = dict(f2)
        tampered["ct"] = tampered["ct"][:-2] + ("AA" if tampered["ct"][-2:] != "AA" else "BB")
        with self.assertRaises(CryptoError):
            server_sess.decrypt_json(tampered)

        # Reflection attack (sending server's own s2c frame back to server) MUST fail
        with self.assertRaises(CryptoError):
            server_sess.decrypt_json(r1)

    def test_unpaired_or_impersonated_device_rejected(self) -> None:
        attacker = DeviceIdentity.generate(name="EvilPhone")
        chs = ClientHandshake(attacker, self.laptop.device_id, self.laptop.public_bytes)
        with self.assertRaises(AuthError):
            ServerHandshake.handle_client_hello(self.laptop, self.store, chs.build_client_hello())


class TestControllersAndGemini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.files = ClipboardFileController(root_dir=self.root)
        self.term = TerminalController(default_cwd=self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_file_sandbox_and_chunked_roundtrip(self) -> None:
        # Path traversal outside root MUST be blocked
        bad = self.files.read_file_chunk("../../etc/passwd")
        self.assertFalse(bad["ok"])
        self.assertIn("outside allowed root", bad["error"])

        payload = b"Encrypted file transfer from Pixel 11!"
        w = self.files.write_file_chunk(
            "notes/hello.txt", base64.b64encode(payload).decode("ascii"), truncate=True
        )
        self.assertTrue(w["ok"])
        r = self.files.read_file_chunk("notes/hello.txt")
        self.assertTrue(r["ok"])
        self.assertEqual(base64.b64decode(r["data_b64"]), payload)

        listing = self.files.list_dir("notes")
        self.assertEqual([e["name"] for e in listing["entries"]], ["hello.txt"])

    def test_terminal_guardrails(self) -> None:
        blocked = self.term.run_command("rm -rf /")
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked.get("blocked"))

        safe = self.term.run_command("echo pixel-gemini-ok")
        self.assertTrue(safe["ok"])
        self.assertEqual(safe["stdout"].strip(), "pixel-gemini-ok")

    def test_gemini_tool_calling_loop(self) -> None:
        calls = {"count": 0}

        def fake_gemini_api(url: str, body: dict) -> dict:
            calls["count"] += 1
            if calls["count"] == 1:
                return {
                    "candidates": [
                        {
                            "content": {
                                "role": "model",
                                "parts": [
                                    {
                                        "functionCall": {
                                            "name": "run_shell_command",
                                            "args": {"command": "echo hello_from_tool"},
                                        }
                                    }
                                ],
                            }
                        }
                    ]
                }
            # Second call receives tool result and gives final smart answer
            return {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [{"text": "Done! The laptop returned hello_from_tool."}],
                        }
                    }
                ]
            }

        agent = GeminiLaptopAgent(
            system_ctrl=SystemController(),
            input_ctrl=InputController(),
            file_ctrl=self.files,
            term_ctrl=self.term,
            api_key="test-key",
            http_post_fn=fake_gemini_api,
        )
        res = agent.ask("Run a quick echo check on my laptop", allowed_scopes=["gemini", "shell"])
        self.assertTrue(res["ok"])
        self.assertIn("hello_from_tool", res["reply"])
        self.assertEqual(len(res["tool_actions"]), 1)
        self.assertEqual(res["tool_actions"][0]["result"]["stdout"].strip(), "hello_from_tool")

        # Missing 'shell' scope must deny tool execution cleanly
        denied = agent.execute_tool("run_shell_command", {"command": "id"}, allowed_scopes=["gemini"])
        self.assertFalse(denied["ok"])
        self.assertIn("Permission denied", denied["error"])

    def test_claude_tool_calling_and_dual_provider_switch(self) -> None:
        calls: list[tuple[str, dict, dict | None]] = []

        def fake_dual_http(url: str, body: dict, headers: dict | None = None) -> dict:
            calls.append((url, body, headers))
            if "api.anthropic.com" in url:
                # Verify Anthropic headers & JSON Schema lowercase conversion
                assert headers and headers.get("x-api-key") == "sk-ant-test"
                assert headers.get("anthropic-version") == "2023-06-01"
                assert body["tools"][0]["input_schema"]["type"] == "object"
                if len([c for c in calls if "anthropic" in c[0]]) == 1:
                    return {
                        "stop_reason": "tool_use",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_123",
                                "name": "run_shell_command",
                                "input": {"command": "echo hello_from_claude"},
                            }
                        ],
                    }
                return {
                    "stop_reason": "end_turn",
                    "content": [
                        {"type": "text", "text": "Claude verified: hello_from_claude."}
                    ],
                }
            # Gemini call
            return {
                "candidates": [
                    {"content": {"role": "model", "parts": [{"text": "Gemini reply ok."}]}}
                ]
            }

        agent = GeminiLaptopAgent(
            system_ctrl=SystemController(),
            input_ctrl=InputController(),
            file_ctrl=self.files,
            term_ctrl=self.term,
            api_key="gem-key",
            claude_api_key="sk-ant-test",
            http_post_fn=fake_dual_http,
        )

        # Explicitly select Claude
        c_res = agent.ask("Run echo test", allowed_scopes=["gemini", "shell"], provider="claude")
        self.assertTrue(c_res["ok"])
        self.assertEqual(c_res["provider"], "claude")
        self.assertIn("hello_from_claude", c_res["reply"])
        self.assertEqual(c_res["tool_actions"][0]["result"]["stdout"].strip(), "hello_from_claude")

        # Switch to Gemini on the same session without history collision
        g_res = agent.ask("Say hi", allowed_scopes=["gemini"], provider="gemini")
        self.assertTrue(g_res["ok"])
        self.assertEqual(g_res["provider"], "gemini")
        self.assertEqual(g_res["reply"], "Gemini reply ok.")

    def test_claude_ant_cli_oauth_backend(self) -> None:
        calls = {"n": 0}

        def fake_ant(req_body: dict) -> dict:
            calls["n"] += 1
            if calls["n"] == 1:
                return {
                    "stop_reason": "tool_use",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_ant_1",
                            "name": "run_shell_command",
                            "input": {"command": "echo ant_cli_ok"},
                        }
                    ],
                }
            return {
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "Ant CLI tool returned ant_cli_ok."}],
            }

        agent = GeminiLaptopAgent(
            system_ctrl=SystemController(),
            input_ctrl=InputController(),
            file_ctrl=self.files,
            term_ctrl=self.term,
            api_key="",
            claude_api_key="",
            use_ant_cli=True,
            ant_exec_fn=fake_ant,
        )
        self.assertEqual(agent.provider_status()["claude_backend"], "ant_cli")
        self.assertEqual(agent.resolve_provider("auto"), "claude")
        res = agent.ask("Test ant CLI", allowed_scopes=["gemini", "shell"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["provider"], "claude")
        self.assertIn("ant_cli_ok", res["reply"])

    def test_voice_wake_word_parser(self) -> None:
        # Whisper mangles "Hey Cyrus" into bare greetings; those must still wake
        self.assertEqual(detect_greeting_wake("Hi."), (True, ""))
        self.assertEqual(detect_greeting_wake("Hey up."), (True, ""))
        self.assertEqual(detect_greeting_wake("Hi, how are you doing?"), (True, "how are you doing"))
        self.assertFalse(detect_greeting_wake("That's my secret part.")[0])
        self.assertFalse(detect_greeting_wake("Okay, so what kind of way")[0])
        self.assertEqual(extract_wake_command("Hey Cyprus, open Firefox", "hey cyrus"), (True, "open firefox"))

        hit, cmd = extract_wake_command("Hey Sirius, open Firefox and lower volume to 40")
        self.assertTrue(hit)
        self.assertEqual(cmd, "open firefox and lower volume to 40")

        hit2, cmd2 = extract_wake_command("Hey, Sirius! Check my battery.")
        self.assertTrue(hit2)
        self.assertEqual(cmd2, "check my battery")

        hit3, _ = extract_wake_command("Let us talk about the weather today")
        self.assertFalse(hit3)

        hit4, cmd4 = extract_wake_command("Hey, Nova! What is my CPU consumption?", wake_word="hey nova")
        self.assertTrue(hit4)
        self.assertEqual(cmd4, "what is my cpu consumption")
        self.assertTrue(is_stop_phrase("Thank you!"))

        # Verify DC-offset removal neutralizes +805 hardware mic bias
        import struct

        dc_only = struct.pack("<100h", *([805] * 100))
        self.assertLess(pcm_ac_rms(dc_only), 1.0)
        centered = struct.unpack("<100h", remove_dc_offset(dc_only))
        self.assertEqual(centered[0], 0)

        mood, cleaned = parse_mood_and_clean_reply("[mood:happy] ## 🖥️ Hello **friend** 😄!")
        self.assertEqual(mood, "happy")
        self.assertEqual(cleaned, "Hello friend !")

    def test_assistant_config_store_and_secret_masking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = AssistantConfigStore(Path(tmp))
            store.save(
                {
                    "assistant_name": "Nova",
                    "wake_word": "hey nova",
                    "tts_engine": "gemini_tts",
                    "tts_voice": "Kore",
                    "followup_seconds": 25,
                    "GEMINI_API_KEY": "secret-test-key",
                }
            )
            pub = store.public_state()
            self.assertEqual(pub["config"]["assistant_name"], "Nova")
            self.assertEqual(pub["config"]["followup_seconds"], 25)
            self.assertTrue(pub["keys"]["gemini_api_key_set"])
            self.assertNotIn("secret-test-key", json.dumps(pub))
            self.assertEqual((Path(tmp) / "env").stat().st_mode & 0o777, 0o600)
            os.environ.pop("GEMINI_API_KEY", None)

    def test_google_cloud_chirp3_and_hard_budget_cap(self) -> None:
        import io
        import wave

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            guard = CloudBudgetGuard(cfg, cap_usd=8.50)

            # 1M Chirp 3 HD TTS chars are free ($0.00)
            self.assertTrue(guard.can_spend_tts(500_000))
            guard.record_tts(500_000)
            self.assertEqual(guard.status()["tts_usd"], 0.0)
            self.assertEqual(guard.status()["tts_free_remaining"], 500_000)

            # Mock Google Cloud REST calls for Chirp 3 STT V2 + Chirp 3 HD TTS
            seen_urls: list[tuple[str, dict]] = []

            def fake_gcp_http(url: str, body: dict, headers: dict) -> dict:
                seen_urls.append((url, body))
                if ":recognize" in url:
                    self.assertEqual(body["config"]["model"], "chirp_3")
                    self.assertEqual(body["config"]["languageCodes"], ["en-IN"])
                    return {"results": [{"alternatives": [{"transcript": "Hey Cyrus check CPU"}]}]}
                buf = io.BytesIO()
                with wave.open(buf, "wb") as wf:
                    wf.setnchannels(1)
                    wf.setsampwidth(2)
                    wf.setframerate(24000)
                    wf.writeframes(b"\x00\x00" * 100)
                return {"audioContent": base64.b64encode(buf.getvalue()).decode("ascii")}

            client = GoogleCloudVoiceClient(cfg, budget_guard=guard, http_fn=fake_gcp_http)
            client._cached_token = "fake-bearer-token"
            client._token_expires = 9999999999.0
            # Write minimal dummy cred file so _find_credentials_file succeeds
            (cfg / "gcp_service_account.json").write_text(
                json.dumps({"type": "service_account", "project_id": "demo-proj"}), encoding="utf-8"
            )

            txt, err = client.recognize_chirp3(b"\x00\x00" * 16000 * 3, language_code="en-IN", region="us")
            self.assertIsNone(err)
            self.assertEqual(txt, "Hey Cyrus check CPU")
            self.assertIn("us-speech.googleapis.com/v2/projects/demo-proj/locations/us/recognizers/_:recognize", seen_urls[0][0])

            pcm, rate, tts_err = client.synthesize_chirp3_hd("CPU is at 5 percent", voice_name="en-IN-Chirp3-HD-Charon")
            self.assertIsNone(tts_err)
            self.assertEqual(rate, 24000)
            self.assertTrue(len(pcm or b"") > 0)

            # Simulate reaching the $8.50 monthly cap -> further paid STT MUST be blocked!
            guard.record_stt(32_000)  # ~$8.53 > $8.50 cap
            self.assertTrue(guard.status()["capped"])
            txt_blocked, cap_err = client.recognize_chirp3(b"\x00\x00" * 16000)
            self.assertIsNone(txt_blocked)
            self.assertEqual(cap_err, "monthly_budget_cap_reached")

    def test_memory_cache_harness_adaptive_timing_and_mcp_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            brain = CyrusBrainStore(cfg)
            brain.remember("preferred_browser", "Chrome", category="preference")
            recalled = brain.recall("browser")
            self.assertEqual(len(recalled), 1)
            self.assertEqual(recalled[0]["value"], "Chrome")
            self.assertIn("preferred_browser: Chrome", brain.prompt_context_block())

            # TTL cache hit
            brain.cache_set("tool:list_browsers:{}", {"ok": True, "browsers": ["Chrome"]}, ttl_seconds=60)
            self.assertEqual(brain.cache_get("tool:list_browsers:{}")["browsers"], ["Chrome"])

            # Harness run tracking
            brain.record_run("voice", "claude", "set default browser", "Done.", ["set_default_browser"], 180, True, 1)
            summary = brain.harness_summary()
            self.assertEqual(summary["total_runs"], 1)
            self.assertEqual(summary["total_cache_hits"], 1)

            # Adaptive follow-up timing: question gives more time than brief completion
            q_sec = compute_adaptive_followup_seconds("Would you like me to clean your npm cache?", 16)
            done_sec = compute_adaptive_followup_seconds("Done, switched to Chrome.", 16)
            self.assertGreater(q_sec, done_sec)

            # MCP bridge template + self-install/remove + unsafe command block
            mcp = McpBridge(cfg)
            info = mcp.list_configured_servers()
            self.assertTrue(info["ok"])
            self.assertTrue((cfg / "mcp_servers.json").is_file())
            inst = mcp.install_server("chrome-devtools")
            self.assertTrue(inst["ok"])
            self.assertIn("chrome-devtools", mcp.list_configured_servers()["servers"])
            blocked = mcp.install_server("evil", command="bash", args=["-c", "rm -rf /"])
            self.assertFalse(blocked["ok"])
            self.assertTrue(mcp.remove_server("chrome-devtools")["ok"])

    def test_knowledge_graph_voiceprint_and_antiloop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            # 1. Knowledge Graph multi-hop traversal + prompt context injection
            brain = CyrusBrainStore(cfg)
            brain.graph_upsert_fact("Alex", "works_on", "CyrusLink", "person", "project")
            brain.graph_upsert_fact("CyrusLink", "uses_framework", "React", "project", "technology")
            brain.graph_upsert_fact("Alex", "owns_phone", "Pixel 11", "person", "device")

            q = brain.graph_query("Alex", depth=2)
            self.assertTrue(q["ok"])
            node_names = {n["name"] for n in q["nodes"]}
            self.assertIn("CyrusLink", node_names)
            self.assertIn("React", node_names)  # 2-hop connection from Alex -> CyrusLink -> React
            ctx = brain.prompt_context_block(query="CyrusLink")
            self.assertIn("works_on", ctx)
            self.assertIn("React", ctx)
            self.assertGreaterEqual(brain.harness_summary()["graph_edges_count"], 3)

            # 2. Owner Voiceprint verification (accept owner, reject other speakers)
            vp = VoiceprintStore(cfg)
            owner_vec = [0.9, 0.3, 0.2, 0.1, 0.5, 0.4, 0.2, 0.1] * 4
            same_owner_vec = [0.88, 0.32, 0.19, 0.12, 0.49, 0.41, 0.21, 0.09] * 4
            other_speaker_vec = [-0.4, 0.8, -0.5, 0.7, -0.2, 0.6, -0.8, 0.3] * 4
            vp.add_sample(owner_vec, owner="Sirus")
            ok_same, sim_same = vp.verify(same_owner_vec, threshold=0.80)
            ok_other, sim_other = vp.verify(other_speaker_vec, threshold=0.80)
            self.assertTrue(ok_same)
            self.assertGreater(sim_same, 0.95)
            self.assertFalse(ok_other)
            self.assertLess(sim_other, 0.50)

            # 3. Anti-loop: farewell stop phrases, Whisper hallucination filter, and follow-up cutoff
            self.assertTrue(is_stop_phrase("Take care and have a good day."))
            self.assertTrue(is_stop_phrase("I'm good, thanks!"))
            self.assertTrue(is_stop_phrase("theek hai"))
            self.assertTrue(is_stop_phrase("shukriya"))
            self.assertFalse(is_stop_phrase("Check my CPU usage"))
            # Hindi & Hinglish wake words
            self.assertEqual(extract_wake_command("Arey Cyrus Chrome kholo", "hey cyrus"), (True, "chrome kholo"))
            self.assertEqual(extract_wake_command("Suno Cyrus battery kitni hai", "hey cyrus"), (True, "battery kitni hai"))
            self.assertEqual(extract_wake_command("सायरस बैटरी बताओ", "hey cyrus"), (True, "बैटरी बताओ"))

            self.assertTrue(is_whisper_hallucination("What are you doing?", no_speech_prob=0.72)[0])
            self.assertTrue(
                is_whisper_hallucination(
                    "I'm not going to do this. I'm not going to do this. I'm not going to do this."
                )[0]
            )
            self.assertFalse(is_whisper_hallucination("Open Chrome please", no_speech_prob=0.1, avg_logprob=-0.2)[0])

            # Closing reply immediately stops follow-up (0s), and 5+ follow-ups force stop (0s)
            self.assertEqual(
                compute_adaptive_followup_seconds("You too, take care and good luck with all that work!", 20), 0
            )
            self.assertEqual(compute_adaptive_followup_seconds("What else do you need?", 20, consecutive_followups=5), 0)

    def test_ai_usage_local_llm_and_permission_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            brain = CyrusBrainStore(cfg)
            # 1. Claude + Gemini + Local LLM usage tracking
            brain.record_ai_usage("claude", "claude-sonnet-4-6", 2000, 500, cache_read_tokens=1000)
            brain.record_ai_usage("gemini", "gemini-2.5-flash", 4000, 1000)
            brain.record_ai_usage("local_llm", "dolphin-mistral:latest", 5000, 1000)
            u = brain.ai_usage_summary()
            self.assertTrue(u["ok"])
            self.assertGreater(u["by_provider"]["claude"]["estimated_usd"], 0.0)
            self.assertEqual(u["by_provider"]["local_llm"]["estimated_usd"], 0.0)
            self.assertGreater(u["local_llm_saved_usd"], 0.0)

            # 2. Local LLM delegation + Action-first permission request & auto-execute
            sys_ctrl = SystemController()
            input_ctrl = InputController()
            file_ctrl = ClipboardFileController(cfg)
            term_ctrl = TerminalController(cfg)
            agent = GeminiLaptopAgent(sys_ctrl, input_ctrl, file_ctrl, term_ctrl, brain_store=brain)

            # Mock local LLM connector
            agent.local_llm.status = lambda **kw: {
                "ok": True,
                "online": True,
                "api_type": "ollama",
                "base_url": "http://127.0.0.1:11434",
                "models": ["dolphin-mistral:latest"],
                "active_model": "dolphin-mistral:latest",
            }
            agent.local_llm._post_json = lambda url, body, timeout=90.0: {
                "message": {"content": "Summary complete locally."},
                "prompt_eval_count": 120,
                "eval_count": 25,
            }
            deleg = agent.execute_tool("delegate_to_local_llm", {"task": "Summarize logs"}, ["gemini"])
            self.assertTrue(deleg["ok"])
            self.assertEqual(deleg["cost_usd"], 0.0)
            self.assertIn("Summary complete", deleg["reply"])

            # Request permission -> pending -> approve with always -> executes queued tool
            req_res = agent.execute_tool(
                "request_permission",
                {
                    "permission": "memory_write",
                    "action_summary": "Save preferred editor to graph",
                    "suggested_tool": "remember_fact",
                    "suggested_args": {"key": "editor", "value": "VS Code"},
                },
                ["gemini"],
            )
            self.assertTrue(req_res["needs_permission"])
            req_id = req_res["permission_request"]["id"]
            self.assertEqual(len(brain.list_permissions()["pending"]), 1)

            approved = agent.resolve_and_execute_permission(req_id, decision="approve", remember_always=True)
            self.assertTrue(approved["ok"])
            self.assertEqual(approved["status"], "approved")
            self.assertTrue(approved["result"]["ok"])
            self.assertTrue(brain.is_permission_granted("memory_write"))
            self.assertEqual(brain.recall("editor")[0]["value"], "VS Code")

    def test_custom_mcp_builder_and_scheduled_tasks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            # 1. Cyrus creates a real custom Python stdio MCP server, discovers & calls its tool live!
            mcp = McpBridge(cfg)
            sample_mcp_code = """
import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "demo", "version": "1.0"}}}), flush=True)
    elif m == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "ping_demo", "description": "Demo tool", "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}}}]}}), flush=True)
    elif m == "tools/call":
        args = (req.get("params") or {}).get("arguments") or {}
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "echo:" + str(args.get("msg", ""))}]}}), flush=True)
"""
            created = mcp.create_custom_mcp_server("demo_srv", "Demo custom MCP", sample_mcp_code)
            self.assertTrue(created["ok"])
            try:
                decls = mcp.discover_tools(force_refresh=True)
                self.assertEqual(len(decls), 1)
                self.assertEqual(decls[0]["name"], "mcp__demo_srv__ping_demo")
                call_res = mcp.call_exposed_tool("mcp__demo_srv__ping_demo", {"msg": "hello"})
                self.assertTrue(call_res["ok"])
                self.assertEqual(call_res["result"]["content"][0]["text"], "echo:hello")
            finally:
                mcp.close_all()

            # Reject syntax errors and unsafe destructive code
            self.assertFalse(mcp.create_custom_mcp_server("bad_syn", "Bad", "def broken(:\n pass")["ok"])
            self.assertFalse(mcp.create_custom_mcp_server("bad_rm", "Bad", "import os; os.system('rm -rf /')")["ok"])

            # 2. Scheduled tasks: create one-shot + recurring, verify due & reschedule
            import time

            brain = CyrusBrainStore(cfg)
            now = int(time.time())
            t1 = brain.create_task("Join standup", run_at=now - 5, speak_notify=True)
            t2 = brain.create_task("Hydration check", run_at=now - 5, repeat_seconds=1800, speak_notify=True)
            self.assertTrue(t1["ok"] and t2["ok"])
            due = brain.get_due_tasks(now=now)
            self.assertEqual(len(due), 2)
            brain.mark_task_executed(t1["id"], "Notified")
            brain.mark_task_executed(t2["id"], "Notified")
            remaining = brain.list_tasks(include_done=False)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["id"], t2["id"])
            self.assertGreater(remaining[0]["run_at"], now + 1700)

            # 3. Cross-channel episodic memory & auto-graph extraction
            brain.record_episode(
                "voice-sirius",
                "I'm working on CyrusLink right now and my favorite editor is Neovim.",
                "Got it, keeping CyrusLink and Neovim in mind.",
                ["graph_remember"],
            )
            eps = brain.recent_episodes(limit=5)
            self.assertEqual(len(eps), 1)
            self.assertIn("CyrusLink", eps[0]["user_text"])
            ctx = brain.prompt_context_block(query="CyrusLink")
            self.assertIn("Recent conversation continuity", ctx)
            self.assertIn("works_on", ctx)
            self.assertIn("Neovim", ctx)

            # 4. 2-tier Sonnet + Opus ONLY router (no Haiku) & exact official API pricing
            from laptop_daemon.memory_harness import estimate_ai_cost_usd

            self.assertEqual(select_model_tier("Summarize this paragraph in 2 sentences", local_llm_online=True)[0], "sonnet")
            self.assertEqual(select_model_tier("Use local model to summarize this", local_llm_online=True)[0], "local_llm")
            self.assertEqual(select_model_tier("Set volume to 40 percent", local_llm_online=True)[0], "sonnet")
            self.assertEqual(select_model_tier("Play Sun Saathiya on Spotify", local_llm_online=True)[0], "sonnet")
            self.assertEqual(select_model_tier("Use Chrome DevTools to click the login button", local_llm_online=True)[0], "sonnet")
            self.assertEqual(select_model_tier("Design a microservices architecture and security audit", local_llm_online=True)[0], "opus")
            self.assertEqual(select_model_tier("Create custom MCP server for Jira sync", local_llm_online=True)[0], "opus")
            self.assertEqual(select_model_tier("Use opus to check my battery", local_llm_online=True)[0], "opus")

            # Official pricing verification (standard <=200k and long-context >200k)
            self.assertAlmostEqual(
                estimate_ai_cost_usd("claude", "claude-opus-4-6", 100_000, 100_000, 100_000, 100_000),
                0.50 + 2.50 + 0.05 + 0.625,
                places=4,
            )
            self.assertAlmostEqual(
                estimate_ai_cost_usd("claude", "claude-opus-4-6", 1_000_000, 1_000_000, 1_000_000, 1_000_000),
                10.0 + 37.5 + 1.0 + 12.5,
                places=4,
            )
            self.assertAlmostEqual(
                estimate_ai_cost_usd("claude", "claude-sonnet-4-6", 100_000, 100_000, 100_000, 100_000),
                0.30 + 1.50 + 0.03 + 0.375,
                places=4,
            )
            self.assertAlmostEqual(
                estimate_ai_cost_usd("gemini", "gemini-2.5-flash", 1_000_000, 1_000_000),
                0.30 + 2.50,
                places=4,
            )

    def test_devops_controller_secret_redaction_and_watchers(self) -> None:
        from laptop_daemon.devops import DevOpsController, classify_command_risk, redact_secrets

        # 1. Secret redaction covers API keys, JWTs, Bearer tokens, AWS/GCP/GH tokens, and env assignments
        sample = (
            "ANTHROPIC_API_KEY=sk-ant-api03-secretvalue1234567890\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234567890\n"
            "AWS=AKIAIOSFODNN7EXAMPLE GCP=AIzaSyDummyKeyValue12345678901234567890\n"
            "GH=ghp_1234567890abcdefghij1234567890abcdef\n"
            "DB_PASSWORD=supersecretpass\n"
        )
        redacted = redact_secrets(sample)
        self.assertNotIn("sk-ant-api03-secretvalue1234567890", redacted)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redacted)
        self.assertNotIn("AIzaSyDummyKeyValue", redacted)
        self.assertNotIn("ghp_1234567890", redacted)
        self.assertNotIn("supersecretpass", redacted)

        # 2. Risk tiers
        self.assertEqual(classify_command_risk("git status")[0], "green")
        self.assertEqual(classify_command_risk("docker restart api")[0], "yellow")
        self.assertEqual(classify_command_risk("rm -rf /tmp/foo")[0], "red")
        self.assertEqual(classify_command_risk("git push --force")[0], "red")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            dc = DevOpsController(workspace_root=tdir)
            # 3. Protected ports cannot be killed
            self.assertFalse(dc.kill_port(8764)["ok"])
            self.assertFalse(dc.kill_port(80)["ok"])
            # 4. SSH config parsing (aliases only, ignores wildcards)
            ssh_cfg = tdir / "ssh_config"
            ssh_cfg.write_text("Host prod-api\n  HostName 10.0.0.5\n  User ubuntu\n  Port 2222\nHost *\n  ServerAliveInterval 60\n")
            hosts = dc.list_ssh_hosts(config_path=ssh_cfg)
            self.assertTrue(hosts["ok"])
            self.assertEqual(len(hosts["hosts"]), 1)
            self.assertEqual(hosts["hosts"][0]["host"], "prod-api")
            self.assertEqual(hosts["hosts"][0]["port"], "2222")

            # 5. TerminalController automatically scrubs secrets from stdout
            term = TerminalController(tdir)
            tr = term.run_command("echo 'TOKEN=my_secret_value_12345'")
            self.assertTrue(tr["ok"])
            self.assertNotIn("my_secret_value_12345", tr["stdout"])
            self.assertIn("[REDACTED]", tr["stdout"])

            # 6. Proactive Guardian: log_error & port_down watchers
            sys_ctrl = SystemController()
            guardian = ProactiveGuardian(tdir, sys_ctrl, notify_desktop=False)
            log_file = tdir / "app.log"
            log_file.write_text("INFO startup ok\n")
            guardian.add_rule("App errors", "log_error", {"path": str(log_file)})
            # Append a new error containing a secret -> should trigger and redact!
            with log_file.open("a") as fp:
                fp.write("ERROR crash DB_PASSWORD=leakedpass999\n")
            emitted = asyncio.run(guardian.check_once(metrics_override={"disk_percent": 10, "memory_percent": 10, "cpu_percent": 5}))
            self.assertTrue(any(a.category == "custom:log_error" for a in emitted))
            log_alert = next(a for a in emitted if a.category == "custom:log_error")
            self.assertNotIn("leakedpass999", log_alert.message)

            # port_down on an unused high port triggers immediately
            guardian.add_rule("Dev API down", "port_down", {"port": 59997, "host": "127.0.0.1"})
            emitted2 = asyncio.run(guardian.check_once(metrics_override={"disk_percent": 10, "memory_percent": 10, "cpu_percent": 5}))
            self.assertTrue(any(a.category == "custom:port_down" for a in emitted2))

    def test_reinforcement_learning_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            brain = CyrusBrainStore(Path(tmp))
            # 1. Record a conversation episode, then reinforce via verbal praise (+1.0)
            brain.record_episode("voice-sirius", "Check my Docker containers", "All 7 are running.", ["docker_ps"])
            praise = brain.learn_from_user_turn("Awesome, spot on!")
            self.assertIsNotNone(praise)
            self.assertEqual(praise["reward"], 1.0)

            # 2. Verbal standing rule / correction automatically creates a high-Q RL policy
            corr = brain.learn_from_user_turn("Always check Docker logs before restarting a container")
            self.assertIsNotNone(corr)
            self.assertIn("Always check Docker logs", corr["lesson"])

            # 3. Repeated reinforcement boosts Q-score and injects into prompt_context_block
            boost = brain.record_rl_feedback(
                reward=1.0,
                lesson=corr["lesson"],
                context_tag="preference",
                source="explicit_ui",
            )
            self.assertGreater(boost["q_score"], corr["q_score"])

            ctx = brain.prompt_context_block(query="docker")
            self.assertIn("Reinforcement-learned user habits", ctx)
            self.assertIn("Always check Docker logs", ctx)

            # 4. Summary + policy deletion
            summary = brain.rl_summary()
            self.assertTrue(summary["ok"])
            self.assertGreaterEqual(summary["total_signals"], 3)
            self.assertGreaterEqual(summary["policies_count"], 1)
            self.assertTrue(brain.delete_rl_policy(corr["policy_id"]))

    def test_linux_tools_controller(self) -> None:
        from laptop_daemon.linux_tools import LinuxToolsController

        lt = LinuxToolsController()
        hw = lt.hardware_and_storage()
        self.assertTrue(hw["ok"])
        self.assertTrue(bool(hw.get("kernel")))
        # Protected system process cannot be closed
        blocked = lt.window_control("close", "systemd")
        self.assertFalse(blocked["ok"])
        self.assertIn("protected", blocked["error"].lower())
        # Open windows check works without screenshot
        sys_ctrl = SystemController()
        wins = sys_ctrl.list_open_windows()
        self.assertTrue(wins["ok"])
        self.assertIn("running_gui_apps", wins)

    def test_app_bridge_chrome_and_cross_app(self) -> None:
        from laptop_daemon.app_bridge import AppBridgeController

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # Mock Chrome Bookmarks & History in temp profile
            prof = tdir / "Default"
            prof.mkdir()
            (prof / "Bookmarks").write_text(
                json.dumps(
                    {
                        "roots": {
                            "bookmark_bar": {
                                "type": "folder",
                                "children": [
                                    {"type": "url", "name": "Cyrus Link Dashboard", "url": "http://127.0.0.1:8764/"},
                                    {"type": "url", "name": "GitHub Actions", "url": "https://github.com/actions"},
                                ],
                            }
                        }
                    }
                )
            )
            ab = AppBridgeController(workspace_root=tdir)
            ab._chrome_profile_dir = lambda: prof  # type: ignore[method-assign]
            bm = ab.chrome_control("bookmarks", query="cyrus")
            self.assertTrue(bm["ok"])
            self.assertEqual(bm["count"], 1)
            self.assertIn("8764", bm["results"][0]["url"])

            # Cross-app open_in_editor creates note file cleanly when given text
            note = ab.cross_app_pipe("open_in_editor", text="Deploy checklist:\n1. Run tests")
            self.assertTrue(note["ok"])
            self.assertTrue(Path(note["path"]).is_file())


class TestLiveDaemonAndRelayE2E(unittest.IsolatedAsyncioTestCase):
    async def test_localhost_ui_cmd_endpoint_and_guards(self) -> None:
        async def raw_http(port: int, method: str, path: str, body: bytes = b"", headers: dict | None = None):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            hdrs = {"Host": f"127.0.0.1:{port}", "Content-Length": str(len(body)), **(headers or {})}
            req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
            writer.write(req.encode("ascii") + body)
            await writer.drain()
            raw = await reader.read()
            writer.close()
            head, _, payload = raw.partition(b"\r\n\r\n")
            return int(head.split()[1]), json.loads(payload or b"{}")

        with tempfile.TemporaryDirectory() as tmp:
            froot = Path(tmp) / "home"
            froot.mkdir()
            (froot / "hello.txt").write_text("hi", encoding="utf-8")
            daemon = BridgeDaemon(
                config_dir=Path(tmp) / "cfg",
                host="127.0.0.1",
                port=0,
                file_root=froot,
                gemini_api_key="",
                claude_api_key="",
                enable_mdns=False,
                enable_proactive=False,
            )
            daemon.gemini._use_ant_cli = False
            port = await daemon.start()
            try:
                ok_hdr = {
                    "Content-Type": "application/json",
                    "X-Cyrus-Local": "1",
                    "X-Cyrus-Token": daemon.local_token,
                }
                body = json.dumps({"cmd": "files.list", "args": {"path": ""}}).encode()
                status, res = await raw_http(port, "POST", "/api/local/cmd", body, ok_hdr)
                self.assertEqual(status, 200)
                self.assertTrue(res["ok"])
                self.assertIn("hello.txt", [e["name"] for e in res["entries"]])

                # Local auth token guard: missing or invalid token is rejected
                status, res = await raw_http(
                    port, "POST", "/api/local/cmd", body, {"Content-Type": "application/json", "X-Cyrus-Local": "1"}
                )
                self.assertEqual(status, 403)
                self.assertFalse(res["ok"])

                # CSRF guard: missing custom header is rejected
                status, res = await raw_http(port, "POST", "/api/local/cmd", body, {"Content-Type": "text/plain"})
                self.assertEqual(status, 403)
                self.assertFalse(res["ok"])

                # DNS-rebinding guard: foreign Host header is rejected
                status, res = await raw_http(port, "POST", "/api/local/cmd", body, {**ok_hdr, "Host": "evil.example"})
                self.assertEqual(status, 403)

                # Commands outside the local allow-list are refused
                bad = json.dumps({"cmd": "session_ready"}).encode()
                status, res = await raw_http(port, "POST", "/api/local/cmd", bad, ok_hdr)
                self.assertEqual(status, 400)
                self.assertFalse(res["ok"])
            finally:
                await daemon.stop()

    async def test_local_ws_full_e2e_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg"
            froot = Path(tmp) / "home"
            froot.mkdir()
            daemon = BridgeDaemon(
                config_dir=cfg,
                host="127.0.0.1",
                port=0,
                file_root=froot,
                gemini_api_key="",
                claude_api_key="",
                enable_mdns=False,
                enable_proactive=False,
            )
            daemon.gemini._use_ant_cli = False
            port = await daemon.start()
            try:
                pair_payload = daemon.create_pairing_payload(ttl_seconds=120)
                pixel = DeviceIdentity.generate("Pixel 11")

                conn = await ws_connect(f"ws://127.0.0.1:{port}/ws")
                # 1. Pair
                await conn.send_json(
                    build_pair_request(pixel, pair_payload["laptop_id"], pair_payload["token"])
                )
                ack = await conn.recv_json()
                sas = verify_pair_ack(pixel, daemon.identity.public_bytes, pair_payload["token"], ack)
                self.assertEqual(len(sas), 7)

                # 2. E2EE Handshake
                chs = ClientHandshake(pixel, daemon.identity.device_id, daemon.identity.public_bytes)
                await conn.send_json(chs.build_client_hello())
                shello = await conn.recv_json()
                sess = chs.finish(shello)

                # 3. Encrypted session_ready + terminal.exec + gemini.ask
                await conn.send_json(sess.encrypt_json({"id": "1", "cmd": "session_ready"}))
                r1 = sess.decrypt_json(await conn.recv_json())
                self.assertTrue(r1["ok"])
                self.assertEqual(r1["laptop_id"], daemon.identity.device_id)

                await conn.send_json(
                    sess.encrypt_json({"id": "2", "cmd": "terminal.exec", "args": {"command": "echo e2e_ok"}})
                )
                r2 = sess.decrypt_json(await conn.recv_json())
                self.assertTrue(r2["ok"])
                self.assertEqual(r2["stdout"].strip(), "e2e_ok")

                await conn.send_json(
                    sess.encrypt_json({"id": "3", "cmd": "gemini.ask", "args": {"prompt": "check battery status"}})
                )
                r3 = sess.decrypt_json(await conn.recv_json())
                self.assertTrue(r3["ok"])
                self.assertEqual(r3["tool_actions"][0]["tool"], "get_system_status")

                # 4. Revoke Pixel 11 on laptop -> next encrypted command MUST be rejected!
                self.assertTrue(daemon.trust_store.revoke_device(pixel.device_id))
                await conn.send_json(sess.encrypt_json({"id": "4", "cmd": "ping"}))
                err = await conn.recv_json()
                self.assertEqual(err["type"], "error")
                self.assertIn("revoked", err["error"].lower())
                await conn.close()
            finally:
                await daemon.stop()

    async def test_proactive_guardian_alerts_custom_rules_and_e2ee_push(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg"
            watch_dir = Path(tmp) / "downloads"
            watch_dir.mkdir(parents=True)

            daemon = BridgeDaemon(
                config_dir=cfg,
                host="127.0.0.1",
                port=0,
                gemini_api_key="",
                claude_api_key="",
                enable_mdns=False,
                enable_proactive=False,
            )
            daemon.gemini._use_ant_cli = False
            port = await daemon.start()
            try:
                pair_payload = daemon.create_pairing_payload()
                pixel = DeviceIdentity.generate("Pixel 11 Proactive")
                conn = await ws_connect(f"ws://127.0.0.1:{port}/ws")
                await conn.send_json(
                    build_pair_request(pixel, pair_payload["laptop_id"], pair_payload["token"])
                )
                await conn.recv_json()
                chs = ClientHandshake(pixel, daemon.identity.device_id, daemon.identity.public_bytes)
                await conn.send_json(chs.build_client_hello())
                sess = chs.finish(await conn.recv_json())

                # Add custom user-demanded dir_watch + reminder rules
                daemon.proactive.add_rule(
                    name="New PDF in Downloads",
                    kind="dir_watch",
                    params={"path": str(watch_dir), "pattern": "*.pdf"},
                )
                daemon.proactive.add_rule(
                    name="Stretch reminder",
                    kind="reminder",
                    params={"trigger_at": 1, "message": "Time to stretch!"},
                )
                (watch_dir / "invoice.pdf").write_bytes(b"%PDF-1.4")

                # Trigger proactive check with critical disk (99%) + low battery (15%) + hot temp (89C)
                emitted = await daemon.proactive.check_once(
                    metrics_override={
                        "disk_percent": 99.2,
                        "memory_percent": 40.0,
                        "cpu_percent": 15.0,
                        "temp_c": 89.0,
                        "battery": {"percent": 15.0, "plugged": False},
                    }
                )
                categories = {a.category for a in emitted}
                self.assertIn("disk", categories)
                self.assertIn("thermal", categories)
                self.assertIn("battery", categories)
                self.assertIn("custom:dir_watch", categories)
                self.assertIn("custom:reminder", categories)

                # Verify the connected Pixel 11 received encrypted proactive_alert frames!
                pushed = []
                for _ in range(len(emitted)):
                    frame = await conn.recv_json()
                    self.assertEqual(frame["type"], "enc")
                    plain = sess.decrypt_json(frame)
                    self.assertEqual(plain["type"], "proactive_alert")
                    pushed.append(plain["alert"]["category"])
                self.assertIn("disk", pushed)
                self.assertIn("custom:dir_watch", pushed)
                await conn.close()
            finally:
                await daemon.stop()

    async def test_zero_knowledge_internet_relay_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            relay = ZeroKnowledgeRelay(host="127.0.0.1", port=0)
            relay_port = await relay.start()
            relay_url = f"ws://127.0.0.1:{relay_port}/ws"

            daemon = BridgeDaemon(
                config_dir=Path(tmp) / "cfg",
                host="127.0.0.1",
                port=0,
                relay_url=relay_url,
                gemini_api_key="",
                enable_mdns=False,
                enable_proactive=False,
            )
            await daemon.start()
            try:
                # Wait briefly for daemon to register with relay
                for _ in range(30):
                    if daemon.identity.device_id in relay._peers:
                        break
                    await asyncio.sleep(0.05)
                self.assertIn(daemon.identity.device_id, relay._peers)

                pair_payload = daemon.create_pairing_payload()
                pixel = DeviceIdentity.generate("Pixel 11 Remote")

                # Pixel connects to the relay (NOT directly to the laptop)
                rconn = await ws_connect(relay_url)
                import time

                ts = int(time.time())
                reg_sig = pixel.sign(
                    b"PGB-RELAY-REG-V1|" + pixel.device_id.encode() + b"|" + str(ts).encode()
                )
                await rconn.send_json(
                    {
                        "relay": "register",
                        "device_id": pixel.device_id,
                        "ed25519_pub": pixel.public_b64,
                        "ts": ts,
                        "sig": b64u_encode(reg_sig),
                    }
                )
                reg_ack = await rconn.recv_json()
                self.assertTrue(reg_ack["ok"])

                async def relay_rpc(payload: dict) -> dict:
                    await rconn.send_json(
                        {
                            "relay": "forward",
                            "to": daemon.identity.device_id,
                            "from": pixel.device_id,
                            "payload": payload,
                        }
                    )
                    env = await rconn.recv_json()
                    self.assertEqual(env["relay"], "forward")
                    self.assertEqual(env["from"], daemon.identity.device_id)
                    return env["payload"]

                # Pair through relay
                ack = await relay_rpc(
                    build_pair_request(pixel, daemon.identity.device_id, pair_payload["token"])
                )
                verify_pair_ack(pixel, daemon.identity.public_bytes, pair_payload["token"], ack)

                # Handshake through relay
                chs = ClientHandshake(pixel, daemon.identity.device_id, daemon.identity.public_bytes)
                shello = await relay_rpc(chs.build_client_hello())
                sess = chs.finish(shello)

                # Send E2EE command through relay
                enc_req = sess.encrypt_json(
                    {"id": "r1", "cmd": "terminal.exec", "args": {"command": "echo via_relay_e2ee"}}
                )
                # Verify ciphertext doesn't leak plaintext command!
                self.assertNotIn("via_relay_e2ee", json.dumps(enc_req))
                enc_resp = await relay_rpc(enc_req)
                self.assertEqual(enc_resp["type"], "enc")
                self.assertNotIn("via_relay_e2ee", json.dumps(enc_resp))

                plain_resp = sess.decrypt_json(enc_resp)
                self.assertTrue(plain_resp["ok"])
                self.assertEqual(plain_resp["stdout"].strip(), "via_relay_e2ee")
                await rconn.close()
            finally:
                await daemon.stop()
                await relay.stop()

    async def test_tls_wss_e2ee_and_screen_snapshot_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg"
            cfg.mkdir()

            # Test env file loader
            env_f = cfg / "env"
            env_f.write_text('PGB_TEST_VAR="hello-tls"\n# comment\n', encoding="utf-8")
            os.environ.pop("PGB_TEST_VAR", None)
            load_env_file(env_f)
            self.assertEqual(os.environ.get("PGB_TEST_VAR"), "hello-tls")
            os.environ.pop("PGB_TEST_VAR", None)

            # Generate local TLS cert + start WSS daemon
            ssl_ctx, cert_path, key_path = load_or_create_ssl_context(
                cfg, extra_ips=["100.64.0.10"]
            )
            self.assertTrue(cert_path.exists() and key_path.exists())
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

            daemon = BridgeDaemon(
                config_dir=cfg,
                host="127.0.0.1",
                port=0,
                gemini_api_key="",
                ssl_context=ssl_ctx,
                enable_mdns=False,
                enable_proactive=False,
            )
            port = await daemon.start()
            try:
                pair_payload = daemon.create_pairing_payload()
                self.assertTrue(pair_payload["local_url"].startswith("wss://"))

                client_ssl = ssl.create_default_context(cafile=str(cert_path))
                conn = await ws_connect(f"wss://127.0.0.1:{port}/ws", ssl_context=client_ssl)

                pixel = DeviceIdentity.generate("Pixel 11 TLS")
                await conn.send_json(
                    build_pair_request(pixel, pair_payload["laptop_id"], pair_payload["token"])
                )
                ack = await conn.recv_json()
                verify_pair_ack(pixel, daemon.identity.public_bytes, pair_payload["token"], ack)

                chs = ClientHandshake(pixel, daemon.identity.device_id, daemon.identity.public_bytes)
                await conn.send_json(chs.build_client_hello())
                sess = chs.finish(await conn.recv_json())

                # Verify screen.snapshot dispatch over WSS + E2EE
                fake_png = b"\x89PNG\r\n\x1a\nfake"
                with patch.object(
                    daemon.system_ctrl,
                    "capture_screenshot",
                    return_value={
                        "ok": True,
                        "mime": "image/png",
                        "size": len(fake_png),
                        "data_b64": base64.b64encode(fake_png).decode("ascii"),
                    },
                ):
                    await conn.send_json(sess.encrypt_json({"id": "s1", "cmd": "screen.snapshot"}))
                    resp = sess.decrypt_json(await conn.recv_json())
                    self.assertTrue(resp["ok"])
                    self.assertEqual(base64.b64decode(resp["data_b64"]), fake_png)

                await conn.close()
            finally:
                await daemon.stop()

    async def test_proactive_guardian_alerts_custom_rules_and_e2ee_push(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg"
            watch_dir = Path(tmp) / "downloads"
            watch_dir.mkdir(parents=True)

            daemon = BridgeDaemon(
                config_dir=cfg,
                host="127.0.0.1",
                port=0,
                gemini_api_key="",
                claude_api_key="",
                enable_mdns=False,
                enable_proactive=False,
            )
            daemon.gemini._use_ant_cli = False
            port = await daemon.start()
            try:
                pair_payload = daemon.create_pairing_payload()
                pixel = DeviceIdentity.generate("Pixel 11 Proactive")
                conn = await ws_connect(f"ws://127.0.0.1:{port}/ws")
                await conn.send_json(
                    build_pair_request(pixel, pair_payload["laptop_id"], pair_payload["token"])
                )
                await conn.recv_json()
                chs = ClientHandshake(pixel, daemon.identity.device_id, daemon.identity.public_bytes)
                await conn.send_json(chs.build_client_hello())
                sess = chs.finish(await conn.recv_json())

                # Add custom user-demanded dir_watch + reminder rules
                daemon.proactive.add_rule(
                    name="New PDF in Downloads",
                    kind="dir_watch",
                    params={"path": str(watch_dir), "pattern": "*.pdf"},
                )
                daemon.proactive.add_rule(
                    name="Stretch reminder",
                    kind="reminder",
                    params={"trigger_at": 1, "message": "Time to stretch!"},
                )
                (watch_dir / "invoice.pdf").write_bytes(b"%PDF-1.4")

                # Trigger proactive check with critical disk (99%) + low battery (15%) + hot temp (89C)
                emitted = await daemon.proactive.check_once(
                    metrics_override={
                        "disk_percent": 99.2,
                        "memory_percent": 40.0,
                        "cpu_percent": 15.0,
                        "temp_c": 89.0,
                        "battery": {"percent": 15.0, "plugged": False},
                    }
                )
                categories = {a.category for a in emitted}
                self.assertIn("disk", categories)
                self.assertIn("thermal", categories)
                self.assertIn("battery", categories)
                self.assertIn("custom:dir_watch", categories)
                self.assertIn("custom:reminder", categories)

                # Verify the connected Pixel 11 received encrypted proactive_alert frames!
                pushed = []
                for _ in range(len(emitted)):
                    frame = await conn.recv_json()
                    self.assertEqual(frame["type"], "enc")
                    plain = sess.decrypt_json(frame)
                    self.assertEqual(plain["type"], "proactive_alert")
                    pushed.append(plain["alert"]["category"])
                self.assertIn("disk", pushed)
                self.assertIn("custom:dir_watch", pushed)
                await conn.close()
            finally:
                await daemon.stop()


if __name__ == "__main__":
    unittest.main()
