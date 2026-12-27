"""e2e/server_smoke.py — boots `main.py serve` and drives it end-to-end.

- starts the server subprocess on a scratch port
- waits for the HTTP dashboard to answer
- connects a real WebSocket client, which TRIGGERS the arena to start
- asserts live round-summary events arrive and the arena finishes
- reconnects to confirm the replay ring buffer serves history
- exits non-zero on any failure (gate for CI / run_checks)
"""
from __future__ import annotations
import asyncio, json, subprocess, sys, time, urllib.request

import websockets

PORT = 8877
HTTP_PORT = PORT + 1


def wait_http(timeout=20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://localhost:{HTTP_PORT}/", timeout=2) as r:
                return r.status == 200 and len(r.read()) > 0
        except Exception:
            time.sleep(0.25)
    return False


async def collect(seconds: float):
    """Connect as a viewer; arena starts on first connect. Return event types."""
    got = []
    async with websockets.connect(f"ws://localhost:{PORT}", max_size=2**20) as ws:
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            got.append((msg.get("type"), msg.get("epoch"),
                        msg.get("attack_success_rate")))
            if msg.get("type") == "arena_done":
                break
    return got


def main() -> int:
    proc = subprocess.Popen(
        [sys.executable, "main.py", "serve", "--attacker", "oracle",
         "--epochs", "3", "--rounds", "3", "--seed", "42",
         "--port", str(PORT)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    try:
        if not wait_http():
            print("FAIL: HTTP dashboard never came up"); return 1
        print("  HTTP dashboard  : http://localhost:%d -> 200 OK" % HTTP_PORT)

        live = asyncio.run(collect(90))
        types = [t for t, _, _ in live]
        if "round_summary" not in types:
            print(f"FAIL: no round_summary events (got {types})"); return 1
        if "arena_done" not in types:
            print(f"FAIL: arena never finished (events={len(live)})"); return 1
        n_epochs = max((e for _, e, _ in live if isinstance(e, int)), default=0)
        print(f"  WebSocket events : {len(live)} "
              f"({types.count('round_summary')} round_summary, "
              f"{types.count('arena_done')} arena_done, "
              f"epochs seen: {n_epochs})")

        replay = asyncio.run(collect(4))   # reconnect -> ring-buffer history
        if len(replay) < len(["round_summary"]):
            print(f"FAIL: reconnect got only {len(replay)} events")
            return 1
        print(f"  Reconnect replay : {len(replay)} events replayed from ring")

        print("  SERVER SMOKE PASSED")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())