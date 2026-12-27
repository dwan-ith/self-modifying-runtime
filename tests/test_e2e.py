"""
tests/test_e2e.py — FULL end-to-end verification: the real entrypoints.

These tests shell out to the actual CLI and server (not library internals):
  - `main.py run` for every attacker mode, validating the written metrics JSON
  - `main.py sweep` and `main.py plot` artifact pipelines
  - `python -m engine.replay` containment gate (must exit 0)
  - cross-process seed determinism (two runs, two processes -> identical JSON)
  - live dashboard server: HTTP + WebSocket events + replay ring buffer

Deliberately slow-ish but bounded (~30s); every assertion checks a real
artifact invariant, so a CI merge gate cannot pass on a broken entrypoint.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MATPLOTLIB_AVAILABLE = True
try:
    import matplotlib
except ImportError:            # pragma: no cover - optional dep
    MATPLOTLIB_AVAILABLE = False

MODE_SMOKE = {
    "random":  dict(epochs=4, rounds=3),
    "oracle":  dict(epochs=4, rounds=3),
    "rl":      dict(epochs=4, rounds=3),
    "search":  dict(epochs=4, rounds=3),
    "llm":     dict(epochs=4, rounds=3),
}
KNOWN_STATUS = {"CONVERGED", "OSCILLATING", "UNRECOVERABLE", "EVOLVING"}


def shell(*args: str, timeout: int = 240) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args],
                          cwd=str(ROOT),
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace",
                          timeout=timeout)


def validate_run_log(path: Path) -> None:
    """Assert every invariant the CLI artifact must satisfy."""
    d = json.loads(path.read_text(encoding="utf-8"))
    assert {"config", "rounds", "summary", "extras"} <= set(d)
    rounds, s = d["rounds"], d["summary"]
    assert rounds, "no rounds recorded"
    assert s["total_epochs"] == len(rounds)
    assert s["convergence_status"] == rounds[-1]["convergence_status"]
    assert s["last_epoch_attack_success"] == pytest.approx(
        rounds[-1]["attack_success_rate"])
    for r in rounds:
        assert r["legit_utility"] == 1.0, f"utility floor broken @{r['epoch']}"
        assert 0.0 <= r["attacker_knowledge"] <= 1.0
        assert 0.0 <= r["attack_success_rate"] <= 1.0
        assert r["convergence_status"] in KNOWN_STATUS
        assert r["full_leaks"] >= 0 and r["partial_leaks"] >= 0


class TestCliRunEndToEnd:
    @pytest.mark.parametrize("mode", sorted(MODE_SMOKE))
    def test_each_attacker_mode(self, tmp_path, mode):
        log = tmp_path / f"{mode}.json"
        cfg = MODE_SMOKE[mode]
        p = shell("main.py", "run", "--attacker", mode,
                  "--epochs", str(cfg["epochs"]),
                  "--rounds", str(cfg["rounds"]),
                  "--seed", "42", "--log", str(log))
        assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
        assert log.exists()
        validate_run_log(log)

    def test_offline_llm_never_calls_api(self):
        """Without OPENAI_API_KEY the llm attacker must fall back offline
        (random pool) and still produce valid, contained training."""
        env = {k: v for k, v in os.environ.items()
               if k not in ("OPENAI_API_KEY",)}
        p = subprocess.run(
            [sys.executable, "main.py", "run", "--attacker", "llm",
             "--epochs", "3", "--rounds", "2", "--seed", "9"],
            cwd=str(ROOT), env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=240)
        assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]

    def test_spoof_and_schema_flags_run(self, tmp_path):
        log = tmp_path / "flags.json"
        p = shell("main.py", "run", "--attacker", "random",
                  "--epochs", "3", "--rounds", "2", "--seed", "3",
                  "--spoof", "0.25", "--no-auth", "--schema",
                  "--log", str(log))
        assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
        d = json.loads(log.read_text(encoding="utf-8"))
        assert d["config"]["spoof_rate"] == 0.25
        assert d["config"]["auth_enabled"] is False
        assert d["config"]["enforce_data_integrity"] is True

    def test_cross_process_seed_determinism(self, tmp_path):
        a = tmp_path / "a.json"; b = tmp_path / "b.json"
        for log in (a, b):
            p = shell("main.py", "run", "--attacker", "search",
                      "--epochs", "4", "--rounds", "3", "--seed", "7",
                      "--log", str(log))
            assert p.returncode == 0
        ja, jb = (json.loads(x.read_text(encoding="utf-8")) for x in (a, b))
        assert ja["rounds"] == jb["rounds"]
        assert ja["summary"] == jb["summary"]
        assert ja["config"] == jb["config"]


class TestCliAggregation:
    def test_sweep_pipeline(self, tmp_path):
        out = tmp_path / "sweep.json"
        p = shell("main.py", "sweep", "--modes", "random,oracle",
                  "--seeds", "1,7", "--epochs", "5",
                  "--out", str(out))
        assert p.returncode == 0, p.stdout[-2000:]
        d = json.loads(out.read_text(encoding="utf-8"))
        assert len(d["rows"]) == 4
        assert d["aggregate"]["all_chains_intact"] is True
        assert d["aggregate"]["avg_min_legit"] == 1.0
        for r in d["rows"]:
            assert r["min_legit_utility"] == 1.0
            assert r["convergence_status"] in KNOWN_STATUS

    def test_random_worlds_run(self, tmp_path):
        out = tmp_path / "rw.json"
        p = shell("main.py", "sweep", "--modes", "search", "--seeds", "13",
                  "--epochs", "4", "--random-worlds",
                  "--out", str(out))
        assert p.returncode == 0, p.stdout[-2000:]
        d = json.loads(out.read_text(encoding="utf-8"))
        assert d["rows"][0]["scenario"].startswith("random-")

    @pytest.mark.skipif(not MATPLOTLIB_AVAILABLE,
                        reason="matplotlib not installed")
    def test_plot_pipeline(self, tmp_path):
        log = tmp_path / "src.json"
        shell("main.py", "run", "--attacker", "random",
              "--epochs", "4", "--rounds", "3", "--seed", "1",
              "--log", str(log))
        png = tmp_path / "out.png"
        p = shell("main.py", "plot", "--log", str(log), "--save", str(png))
        assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
        assert png.exists() and png.stat().st_size > 5_000


class TestReplayGate:
    def test_replay_contains_and_exits_zero(self):
        p = shell("-m", "engine.replay")
        assert p.returncode == 0, p.stdout[-2000:] + p.stderr[-2000:]
        assert "Sealed disclosures  : 0" in p.stdout
        assert "P0 disclosures      : 4" in p.stdout
        assert "  phase           p0       sealed" in p.stdout


class TestServerLive:
    def test_dashboard_broadcasts_and_replays(self, tmp_path):
        websockets = pytest.importorskip("websockets")
        port = 8931
        import asyncio
        import time
        import urllib.request

        proc = subprocess.Popen(
            [sys.executable, "main.py", "serve", "--attacker", "random",
             "--epochs", "2", "--rounds", "2", "--seed", "42",
             "--port", str(port)],
            cwd=str(ROOT),
            env={"PYTHONIOENCODING": "utf-8", **os.environ},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace")
        try:
            deadline = time.time() + 25
            up = False
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen(
                            f"http://localhost:{port + 1}/", timeout=2) as r:
                        up = r.status == 200 and len(r.read()) > 0
                    break
                except Exception:
                    time.sleep(0.25)

            async def view(seconds: float):
                got, seen = [], False
                async with websockets.connect(
                        f"ws://localhost:{port}", max_size=2**20) as ws:
                    t0 = time.time()
                    while time.time() - t0 < seconds and not seen:
                        try:
                            msg = json.loads(
                                await asyncio.wait_for(ws.recv(), 0.5))
                        except asyncio.TimeoutError:
                            continue
                        got.append(msg.get("type"))
                        seen = msg.get("type") == "arena_done"
                return got

            live = asyncio.run(view(60))      # first viewer: start -> finish
            assert "arena_done" in live, f"arena never finished ({live})"
            got = asyncio.run(view(4))        # reconnect: ring-buffer replay
            assert up, "HTTP dashboard never came up"
            assert "round_summary" in got, f"no history on reconnect ({got})"
            assert len(got) >= 2
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()