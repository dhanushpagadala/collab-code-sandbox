"""
Orchestration layer for the Real-Time Collaborative Code Execution Sandbox.

Responsibilities (deliberately kept separate from the C++ engine, which
knows nothing about rooms, users, or websockets):

  1. Websocket fan-out: one room = N connected clients; every edit or
     execution result is broadcast to all participants in that room.
  2. Session/room state via SessionManager.
  3. Bridging "run" requests to the untrusted C++ sandbox_engine binary
     as a subprocess — this process itself never executes user code
     directly, it only ever talks JSON to a child that does the
     actual, isolated execution.
  4. Two independent defense-in-depth layers on top of what the C++
     engine already enforces:
       - a global semaphore capping concurrent sandbox executions,
         so N users can't fork-bomb the host's process budget even
         if every individual job is well-behaved
       - an asyncio-side wall-clock timeout on the subprocess call,
         in case the engine itself ever hangs (belt + suspenders on
         top of its own internal wall_seconds deadline)

Run with:  uvicorn server:app --host 0.0.0.0 --port 8000
"""
import asyncio
import json
import logging
import os
import time
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from session_manager import SessionManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("orchestrator")

ENGINE_PATH = os.environ.get(
    "SANDBOX_ENGINE_PATH",
    str(Path(__file__).resolve().parent.parent / "engine" / "sandbox_engine"),
)

# Defense-in-depth: cap how many jobs run at once regardless of how many
# rooms/users are connected, and how often any single connection may
# trigger a run — the engine's own per-job limits protect the host from
# *one* job; these protect it from *many* well-behaved jobs at once.
MAX_CONCURRENT_EXECUTIONS = 4
MIN_SECONDS_BETWEEN_RUNS_PER_CONN = 1.5
SUBPROCESS_WALL_TIMEOUT_S = 12  # > engine's own wall_seconds, as a backstop

execution_semaphore = asyncio.Semaphore(MAX_CONCURRENT_EXECUTIONS)
sessions = SessionManager()

app = FastAPI(title="Collab Sandbox Orchestrator")


async def run_in_sandbox(language: str, code: str, stdin_data: str = "") -> dict:
    """Bridges one execution request to the C++ engine subprocess and
    returns its parsed JSON result. Runs the untrusted code, never the
    orchestrator process itself."""
    payload = json.dumps({
        "language": language,
        "code": code,
        "stdin": stdin_data,
        "cpu_seconds": 5,
        "wall_seconds": 8,
        "mem_mb": 128,
        "max_procs": 16,
    })

    async with execution_semaphore:
        try:
            proc = await asyncio.create_subprocess_exec(
                ENGINE_PATH,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(payload.encode()),
                timeout=SUBPROCESS_WALL_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            log.error("engine subprocess exceeded orchestrator-side timeout; killing")
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            return {"error": "engine_timeout", "stdout": "", "stderr": "execution engine did not respond in time"}
        except FileNotFoundError:
            log.error("sandbox_engine binary not found at %s — did you `make` the engine?", ENGINE_PATH)
            return {"error": "engine_missing", "stdout": "", "stderr": "sandbox engine binary not built"}

        try:
            return json.loads(stdout.decode())
        except json.JSONDecodeError:
            return {"error": "bad_engine_output", "stdout": "", "stderr": stderr.decode()[-2000:]}


async def broadcast(room, message: dict, exclude=None):
    dead = []
    for ws in list(room.participants.keys()):
        if ws is exclude:
            continue
        try:
            await ws.send_json(message)
        except Exception:
            dead.append(ws)
    for ws in dead:
        sessions.remove_participant(room, ws)


@app.websocket("/ws/{room_id}")
async def room_socket(websocket: WebSocket, room_id: str):
    await websocket.accept()
    room = sessions.get_or_create(room_id)
    name = websocket.query_params.get("name", "anon")
    sessions.add_participant(room, websocket, name)
    last_run_at = 0.0

    await websocket.send_json({
        "type": "init",
        "code": room.code,
        "language": room.language,
        "revision": room.revision,
        "participants": sessions.participant_count(room),
    })
    await broadcast(room, {"type": "presence", "participants": sessions.participant_count(room)}, exclude=websocket)

    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)
            mtype = msg.get("type")

            if mtype == "edit":
                info = sessions.apply_edit(room, msg.get("code", room.code), msg.get("base_revision", room.revision))
                await broadcast(room, {
                    "type": "edit",
                    "code": room.code,
                    "revision": info["revision"],
                    "stale": info["stale"],
                    "from": sessions.participant_count and name,
                }, exclude=websocket)

            elif mtype == "run":
                now = time.monotonic()
                if now - last_run_at < MIN_SECONDS_BETWEEN_RUNS_PER_CONN:
                    await websocket.send_json({"type": "run_rejected", "reason": "rate_limited"})
                    continue
                last_run_at = now

                language = msg.get("language", room.language)
                await broadcast(room, {"type": "run_started", "by": name})
                result = await run_in_sandbox(language, room.code, msg.get("stdin", ""))
                room.last_result = result
                await broadcast(room, {"type": "run_result", "by": name, "result": result})

            elif mtype == "language":
                room.language = msg.get("language", room.language)
                await broadcast(room, {"type": "language", "language": room.language}, exclude=websocket)

    except WebSocketDisconnect:
        pass
    finally:
        sessions.remove_participant(room, websocket)
        await broadcast(room, {"type": "presence", "participants": sessions.participant_count(room)})


@app.get("/health")
async def health():
    return {"status": "ok", "rooms": sessions.room_count(), "engine": os.path.exists(ENGINE_PATH)}


client_dir = Path(__file__).resolve().parent.parent / "client"
if client_dir.exists():
    app.mount("/static", StaticFiles(directory=str(client_dir)), name="static")

    @app.get("/")
    async def index():
        return HTMLResponse((client_dir / "index.html").read_text())
