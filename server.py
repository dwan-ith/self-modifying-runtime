"""
server.py — WebSocket + HTTP server for the live dashboard

Transport properties that matter for a live demo:
  * REPLAY — a bounded ring buffer of every event; each newly connected
    client first receives the buffered history, so opening the browser at any
    moment (even mid-run or after a reconnect) shows the full picture.
  * START-ON-VIEW — the arena does not begin until the first WebSocket
    client connects, so the presenter opens the dashboard, THEN the run
    happens live in front of them. (srv.start_arena() can trigger it early.)
  * CLEAN SHUTDOWN — cross-thread delivery uses loop.call_soon_threadsafe
    onto asyncio.Queues; no executor threads ever block on queue.get.
  * TRUE BROADCAST — every client gets every event (per-client queues).
  * Path-traversal guard on the static file handler.
"""
from __future__ import annotations
import argparse
import asyncio
import collections
import json
import mimetypes
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Set

from core.tuning import ENGINE, EXPERIMENT, SYNTH

_clients: Dict[Any, Dict[str, Any]] = {}      # ws -> {"q": asyncio.Queue, "loop": Loop}
_registry_lock = threading.Lock()
_replay: collections.deque = collections.deque(maxlen=SYNTH.max_log_entries // 4)
_start_signal = threading.Event()
MAX_QUEUE = 4000


def start_arena() -> None:
    """Unblock the arena thread (called automatically on first client)."""
    _start_signal.set()


def _push(q: asyncio.Queue, msg: str) -> None:
    if q.full():
        try:
            q.get_nowait()          # drop oldest
        except asyncio.QueueEmpty:
            pass
    try:
        q.put_nowait(msg)
    except asyncio.QueueFull:
        pass


def _fan_out(data: Dict) -> None:
    """Arena thread → replay buffer + every connected client."""
    msg = json.dumps(data)
    _replay.append(msg)
    with _registry_lock:
        targets = [(c["q"], c["loop"]) for c in _clients.values()]
    for q, loop in targets:
        try:
            loop.call_soon_threadsafe(_push, q, msg)
        except RuntimeError:
            pass                    # loop already closed


# ──────────────────────────────────────────────
# Arena thread
# ──────────────────────────────────────────────

def _run_arena(attacker_mode: str, max_epochs: int, minimax_depth: int,
               rounds_per_epoch: int, seed,
               spoof_rate: float, enable_auth: bool,
               enforce_data_integrity: bool = False,
               llm_model=None) -> None:
    from engine.coevolution import CoevolutionEngine
    _start_signal.wait()            # demo: run begins when the first viewer connects
    engine = CoevolutionEngine(
        attacker_mode=attacker_mode,
        rounds_per_epoch=rounds_per_epoch,
        max_epochs=max_epochs,
        minimax_depth=minimax_depth,
        seed=seed,
        broadcast_fn=_fan_out,
        enable_auth=enable_auth,
        spoof_rate=spoof_rate,
        enforce_data_integrity=enforce_data_integrity,
        llm_model=llm_model,
    )
    _fan_out({"type": "arena_start", "attacker_mode": attacker_mode,
              "max_epochs": max_epochs})
    engine.run()


# ──────────────────────────────────────────────
# WebSocket handler
# ──────────────────────────────────────────────

async def _ws_handler(websocket) -> None:
    q: asyncio.Queue = asyncio.Queue(maxsize=MAX_QUEUE)
    loop = asyncio.get_running_loop()
    # Register + deliver replay snapshot atomically (no gap between the two).
    with _registry_lock:
        _clients[websocket] = {"q": q, "loop": loop}
        snapshot = list(_replay)
        if len(_clients) == 1:
            start_arena()
    for msg in snapshot:
        _push(q, msg)

    sender = asyncio.create_task(_sender(websocket, q))
    try:
        async for _ in websocket:       # keepalive; ignore client messages
            pass
    except Exception:
        pass
    finally:
        sender.cancel()
        with _registry_lock:
            _clients.pop(websocket, None)


async def _sender(websocket, q: asyncio.Queue) -> None:
    try:
        while True:
            msg = await q.get()
            await websocket.send(msg)
    except Exception:
        pass


# ──────────────────────────────────────────────
# HTTP handler (serves dashboard/)
# ──────────────────────────────────────────────

DASHBOARD_DIR = Path(__file__).parent / "dashboard"


class _HTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass   # silence

    def do_GET(self):
        path = self.path.lstrip("/") or "index.html"
        file_path = (DASHBOARD_DIR / path).resolve()
        if not str(file_path).startswith(str(DASHBOARD_DIR.resolve()))            or not file_path.is_file():
            self.send_error(404)
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        self.send_response(200)
        self.send_header("Content-Type", mime or "text/plain")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(file_path.read_bytes())


def _run_http(port: int) -> None:
    server = ThreadingHTTPServer(("localhost", port), _HTTPHandler)
    server.serve_forever()


async def _ws_serve(port: int) -> None:
    import websockets
    async with websockets.serve(_ws_handler, "localhost", port):
        print(f"  WebSocket: ws://localhost:{port}")
        await asyncio.Future()   # run forever


def serve(port: int = EXPERIMENT.server_port, attacker: str = "random",
          epochs: int = ENGINE.max_epochs, depth: int = ENGINE.minimax_depth,
          rounds: int = ENGINE.rounds_per_epoch, seed=None,
          spoof_rate: float = 0.0, enable_auth: bool = True,
          enforce_data_integrity: bool = False, llm_model=None) -> None:
    http_port = port + 1   # e.g. 8766 for HTTP, 8765 for WS

    print("\n  Self-Modifying Runtime Dashboard")
    print("  ----------------------------------")
    print(f"  Dashboard: http://localhost:{http_port}")
    print(f"  WebSocket: ws://localhost:{port}")
    print(f"  Attacker:  {attacker}   Epochs: {epochs}   Seed: {seed}")
    print(f"  Spoof rate: {spoof_rate}   Auth: {'ON' if enable_auth else 'OFF'}"
          f"   Schema: {'ON' if enforce_data_integrity else 'OFF'}")
    print("  The run starts when the first browser connects.\n")

    threading.Thread(target=_run_http, args=(http_port,), daemon=True).start()
    threading.Thread(
        target=_run_arena,
        args=(attacker, epochs, depth, rounds, seed, spoof_rate, enable_auth,
              enforce_data_integrity, llm_model),
        daemon=True,
    ).start();
    asyncio.run(_ws_serve(port))


def main() -> None:
    parser = argparse.ArgumentParser(description="Self-Modifying Runtime - Dashboard Server")
    parser.add_argument("--port",     type=int, default=EXPERIMENT.server_port)
    parser.add_argument("--attacker", type=str, default="random",
                        choices=["random", "search", "rl", "oracle", "llm"])
    parser.add_argument("--llm-model", type=str, default=None)
    parser.add_argument("--epochs",   type=int, default=ENGINE.max_epochs)
    parser.add_argument("--depth",    type=int, default=ENGINE.minimax_depth)
    parser.add_argument("--rounds",   type=int, default=ENGINE.rounds_per_epoch)
    parser.add_argument("--seed",     type=int, default=None)
    parser.add_argument("--spoof",    type=float, default=0.0)
    parser.add_argument("--schema",   action="store_true")
    parser.add_argument("--no-auth",  dest="enable_auth", action="store_false")
    args = parser.parse_args()
    serve(port=args.port, attacker=args.attacker, epochs=args.epochs,
          depth=args.depth, rounds=args.rounds, seed=args.seed,
          spoof_rate=args.spoof, enable_auth=args.enable_auth,
          enforce_data_integrity=args.schema, llm_model=args.llm_model)


if __name__ == "__main__":
    main()
