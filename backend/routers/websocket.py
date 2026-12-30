# backend/routers/websocket.py
import asyncio
import logging
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List, Dict, Optional
from core.auth import verify_ws_token

router = APIRouter()
logger = logging.getLogger(__name__)

# 浏览器 WebSocket API 无法自定义请求头，因此把 JWT 放在 Sec-WebSocket-Protocol 子协议里：
# 客户端 new WebSocket(url, ["bearer.<JWT>"])，服务端原样回显该子协议完成握手。
# 相比查询参数，子协议不会被常见的访问日志 / 代理 URL 日志记录。
WS_PROTOCOL_PREFIX = "bearer."


def _extract_token_from_protocols(header_value: str) -> Optional[str]:
    """从 Sec-WebSocket-Protocol 头中找出 `bearer.<JWT>` 子协议并返回 JWT。"""
    for item in header_value.split(","):
        proto = item.strip()
        if proto.startswith(WS_PROTOCOL_PREFIX) and len(proto) > len(WS_PROTOCOL_PREFIX):
            return proto[len(WS_PROTOCOL_PREFIX):]
    return None


class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}
        self.lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, user_id: str, subprotocol: Optional[str] = None):
        await websocket.accept(subprotocol=subprotocol)
        async with self.lock:
            if user_id not in self.active_connections:
                self.active_connections[user_id] = []
            self.active_connections[user_id].append(websocket)
        logger.info(f"WebSocket connected: user={user_id}")

    async def disconnect(self, websocket: WebSocket, user_id: str):
        async with self.lock:
            if user_id in self.active_connections:
                if websocket in self.active_connections[user_id]:
                    self.active_connections[user_id].remove(websocket)
                if not self.active_connections[user_id]:
                    del self.active_connections[user_id]
        logger.info(f"WebSocket disconnected: user={user_id}")

    async def broadcast_to_user(self, user_id: str, message: dict):
        async with self.lock:
            connections = self.active_connections.get(user_id, [])
            dead_connections = []
            for connection in connections:
                try:
                    await connection.send_json(message)
                except Exception:
                    dead_connections.append(connection)
            for conn in dead_connections:
                connections.remove(conn)


manager = ConnectionManager()


@router.websocket("/ws/monitor")
async def websocket_endpoint(websocket: WebSocket):
    protocol_header = websocket.headers.get("sec-websocket-protocol", "")
    selected_protocol: Optional[str] = None
    token: Optional[str] = None
    for item in protocol_header.split(","):
        proto = item.strip()
        if proto.startswith(WS_PROTOCOL_PREFIX):
            selected_protocol = proto
            token = _extract_token_from_protocols(proto)
            break

    user_id = verify_ws_token(token) if token else None
    if not user_id:
        # 握手阶段直接拒绝（Starlette 会返回 403），不进入已连接状态
        await websocket.close(code=4001, reason="Invalid or missing token")
        return

    await manager.connect(websocket, user_id, subprotocol=selected_protocol)

    try:
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                if data == "ping":
                    await websocket.send_text("pong")
            except asyncio.TimeoutError:
                await websocket.send_text("ping")

    except WebSocketDisconnect:
        await manager.disconnect(websocket, user_id)
    except Exception as e:
        logger.error(f"WebSocket error for user {user_id}: {e}")
        await manager.disconnect(websocket, user_id)
