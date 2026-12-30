# backend/core/limiter.py
from slowapi import Limiter
from slowapi.util import get_remote_address

from core.config import settings

# 统一实例化 Limiter。存储后端由 RATE_LIMIT_STORAGE_URI 决定：
# - memory://            单进程内存（本地开发默认）
# - redis://host:port/db 多 Worker / 多实例共享计数（Docker Compose 默认）
limiter = Limiter(key_func=get_remote_address, storage_uri=settings.RATE_LIMIT_STORAGE_URI)
