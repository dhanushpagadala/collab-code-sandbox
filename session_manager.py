"""
In-memory room/session state for the collaborative editor.

Concurrency model: last-write-wins on a per-keystroke-batch basis, with
a monotonically increasing `revision` per room. Each client applies
remote ops locally in the browser (simple text buffer), and the server
is the arbiter of ordering — every op is stamped with the revision it
was based on, and out-of-order/stale ops are still applied (LWW) but
flagged in the broadcast so the client can visually reconcile.

This is deliberately NOT a full CRDT/OT implementation — building one
correctly (Yjs/Automerge-grade) is its own multi-week project. The
scaffold here isolates room state behind a small interface so a real
CRDT engine can be swapped in later without touching the websocket or
execution-engine layers.
"""
import time
import uuid
from dataclasses import dataclass, field


@dataclass
class Room:
    room_id: str
    code: str = "# start typing...\n"
    language: str = "python"
    revision: int = 0
    participants: dict = field(default_factory=dict)  # ws -> user info
    last_result: dict | None = None
    created_at: float = field(default_factory=time.time)


class SessionManager:
    def __init__(self):
        self._rooms: dict[str, Room] = {}

    def get_or_create(self, room_id: str) -> Room:
        if room_id not in self._rooms:
            self._rooms[room_id] = Room(room_id=room_id)
        return self._rooms[room_id]

    def add_participant(self, room: Room, ws, name: str):
        room.participants[ws] = {"name": name, "id": str(uuid.uuid4())[:8], "joined": time.time()}

    def remove_participant(self, room: Room, ws):
        room.participants.pop(ws, None)
        if not room.participants and room.room_id in self._rooms:
            # keep the room around briefly for reconnects rather than
            # deleting immediately; a production version would TTL this.
            pass

    def apply_edit(self, room: Room, new_code: str, base_revision: int) -> dict:
        stale = base_revision != room.revision
        room.code = new_code
        room.revision += 1
        return {"revision": room.revision, "stale": stale}

    def room_count(self) -> int:
        return len(self._rooms)

    def participant_count(self, room: Room) -> int:
        return len(room.participants)
