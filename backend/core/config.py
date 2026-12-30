# backend/core/config.py
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    # 1. 应用基础配置
    DEBUG: bool = False
    APP_NAME: str = "AI Shield Pro"

    # 2. 数据库配置 (默认使用 SQLite 异步驱动，方便本地零配置测试)
    # 生产环境通过环境变量覆盖: DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/db
    DATABASE_URL: str = "sqlite+aiosqlite:///./shield.db"

    # 3. JWT 鉴权配置
    # ⚠️ 生产环境必须通过环境变量 JWT_SECRET_KEY 覆盖此默认值！
    JWT_SECRET_KEY: str = "dev-secret-key-change-in-production-12345"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # 4. 登录账号配置 (bcrypt 哈希；生产环境务必通过环境变量覆盖)
    # 默认账号 admin / admin123，仅用于本地开发与演示
    ADMIN_USERNAME: str = "admin"
    ADMIN_PASSWORD_HASH: str = "$2b$12$ZmTqMr0i3cbJNDJiu5xnUez9Fn./HqyCx0cPGTnoTZ0YGrZ0Phr.."

    # 5. 限流配置 (用于 slowapi)
    RATE_LIMIT_PER_MINUTE: int = 10
    # 单进程用 memory://；多 Worker / 多实例部署请使用 redis://redis:6379/0 共享计数
    RATE_LIMIT_STORAGE_URI: str = "memory://"

    # 6. 文件存储与上传限制
    MAX_FILE_SIZE: int = 50 * 1024 * 1024  # 50MB，与前端限制保持一致
    UPLOAD_DIR: str = "./uploads"
    QUARANTINE_DIR: str = "./quarantine"

    # 7. ML 模型配置 (默认指向 backend/model.pkl，并校验 SHA256 防止模型被篡改)
    MODEL_PATH: str = str(BASE_DIR / "model.pkl")
    MODEL_EXPECTED_HASH: str = "f078f76fca609be0d966d46335386b9e7837e0de79b6798a4fe3da32633b47ca"

    # 8. CORS 配置 (逗号分隔的字符串，在 property 中转为 List)
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    # Pydantic V2 标准配置
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,  # 允许环境变量大小写不敏感
    )


# 全局单例
settings = Settings()
