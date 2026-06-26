"""In-process realtime push to connected mobile clients over WebSocket.

The app runs as a single uvicorn process, so an in-memory registry of live
connections is sufficient. `create_transaction()` runs in a worker thread, so
`notify()` is thread-safe: it schedules the async send on the captured event
loop via `run_coroutine_threadsafe`.
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import WebSocket


class ConnectionManager:
    def __init__(self) -> None:
        self._conns: dict[str, set[WebSocket]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, user_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._conns.setdefault(user_id, set()).add(ws)
        if self._loop is None:
            self._loop = asyncio.get_running_loop()

    def disconnect(self, user_id: str, ws: WebSocket) -> None:
        conns = self._conns.get(user_id)
        if conns:
            conns.discard(ws)
            if not conns:
                self._conns.pop(user_id, None)

    async def _broadcast(self, user_id: str, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self._conns.get(user_id, ())):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(user_id, ws)

    def notify(self, user_id: str, message: dict[str, Any]) -> None:
        """Push a message to a user's live connections. Safe to call from sync
        code running in a worker thread."""
        loop = self._loop
        if loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(self._broadcast(user_id, message), loop)
        except Exception:
            # Never let a notification failure break the calling request.
            pass


manager = ConnectionManager()
