# backend/routers/auth.py
import hmac
import logging

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from fastapi import Depends

from core.auth import create_access_token, verify_password
from core.config import settings
from core.limiter import limiter

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post("/auth/login", tags=["auth"])
@limiter.limit("5/minute")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    """
    兼容 Swagger UI 的 OAuth2 授权流程。
    接收表单数据：username 和 password。
    账号与密码哈希通过环境变量 ADMIN_USERNAME / ADMIN_PASSWORD_HASH 配置。
    """
    username_ok = hmac.compare_digest(form_data.username, settings.ADMIN_USERNAME)
    try:
        password_ok = verify_password(form_data.password, settings.ADMIN_PASSWORD_HASH)
    except ValueError:
        # 哈希配置非法时按认证失败处理，避免泄露内部细节
        logger.error("ADMIN_PASSWORD_HASH is not a valid bcrypt hash")
        password_ok = False

    if username_ok and password_ok:
        access_token = create_access_token(
            data={"sub": form_data.username, "username": form_data.username}
        )
        logger.info("Login succeeded user=%s", form_data.username)
        return {"access_token": access_token, "token_type": "bearer"}

    logger.warning(
        "Login failed user=%s ip=%s",
        form_data.username,
        request.client.host if request.client else "unknown",
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect username or password",
        headers={"WWW-Authenticate": "Bearer"},
    )
