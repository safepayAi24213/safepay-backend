"""WebSocket endpoint for realtime client notifications (e.g. money received)."""

from __future__ import annotations

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.database import SessionLocal
from app.models.user import User
from app.services.realtime import manager
from app.services.security import JWTError, decode_access_token

router = APIRouter()

# Close code for auth failures (4000-4999 = application-defined).
WS_UNAUTHORIZED = 4401


@router.websocket("/ws/notifications")
async def ws_notifications(websocket: WebSocket, token: str = Query(...)) -> None:
    # Authenticate from the query-string token — React Native's WebSocket can't
    # set Authorization headers, so the client passes ?token=<jwt>.
    try:
        payload = decode_access_token(token)
    except JWTError:
        await websocket.close(code=WS_UNAUTHORIZED)
        return

    user_id = payload.get("sub")
    if not user_id:
        await websocket.close(code=WS_UNAUTHORIZED)
        return

    with SessionLocal() as db:
        user = db.get(User, user_id)
        if not user or not user.is_active:
            await websocket.close(code=WS_UNAUTHORIZED)
            return

    await manager.connect(user_id, websocket)
    try:
        await websocket.send_json({"type": "connected"})
        # We don't expect inbound messages; this loop keeps the socket open and
        # surfaces disconnects.
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(user_id, websocket)
    except Exception:
        manager.disconnect(user_id, websocket)
