import asyncio
import logging
import os
import shutil

from fastapi import APIRouter, HTTPException, Depends, Request, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import settings
from core.auth import get_current_user
from core.database import get_db
from core.limiter import limiter
from models.threat import ThreatModel

logger = logging.getLogger(__name__)

router = APIRouter()

# 乐观锁说明：客户端在 ThreatSummary 里拿到 version，操作时通过查询参数回传；
# 若记录已被其他操作修改（版本号不一致），返回 409 让客户端刷新后重试。
VersionQuery = Query(default=None, ge=1, description="客户端持有的记录版本号（乐观锁校验）")


def _check_version(threat: ThreatModel, expected_version: int | None) -> None:
    if expected_version is not None and (threat.version or 1) != expected_version:
        logger.warning(
            "Version conflict id=%s expected=%s actual=%s",
            threat.id,
            expected_version,
            threat.version,
        )
        raise HTTPException(status_code=409, detail="威胁记录已被其他操作修改，请刷新后重试")


async def _get_threat_or_404(db: AsyncSession, threat_id: str) -> ThreatModel:
    result = await db.execute(select(ThreatModel).where(ThreatModel.id == threat_id))
    threat = result.scalars().first()
    if not threat:
        raise HTTPException(status_code=404, detail="威胁记录不存在")
    return threat


@router.post("/threats/{threat_id}/quarantine")
@limiter.limit(f"{settings.RATE_LIMIT_PER_MINUTE}/minute")
async def quarantine_threat(
    request: Request,
    threat_id: str,
    version: int | None = VersionQuery,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    threat = await _get_threat_or_404(db, threat_id)
    _check_version(threat, version)
    if threat.status == "quarantined":
        return {"status": "quarantined", "message": "威胁已处于隔离状态", "version": threat.version}

    threat.status = "quarantined"
    threat.version = (threat.version or 1) + 1

    if threat.path and os.path.exists(threat.path):
        await asyncio.to_thread(os.makedirs, settings.QUARANTINE_DIR, exist_ok=True)
        base = os.path.basename(threat.path)
        quarantine_path = os.path.join(settings.QUARANTINE_DIR, f"{base}.quarantined")
        await asyncio.to_thread(shutil.move, threat.path, quarantine_path)
        threat.path = quarantine_path
    else:
        logger.warning("Threat quarantined without sample file id=%s path=%s", threat_id, threat.path)
    await db.flush()

    logger.info("Threat quarantined id=%s version=%s user=%s", threat_id, threat.version, current_user)
    return {"status": "quarantined", "version": threat.version}


@router.post("/threats/{threat_id}/restore")
@limiter.limit(f"{settings.RATE_LIMIT_PER_MINUTE}/minute")
async def restore_threat(
    request: Request,
    threat_id: str,
    version: int | None = VersionQuery,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    threat = await _get_threat_or_404(db, threat_id)
    _check_version(threat, version)
    if threat.status != "quarantined":
        raise HTTPException(status_code=400, detail="仅隔离状态的威胁可以恢复")
    if not threat.path or not os.path.exists(threat.path):
        raise HTTPException(status_code=404, detail="隔离文件不存在，无法恢复")

    base = os.path.basename(threat.path)
    if base.endswith(".quarantined"):
        base = base[: -len(".quarantined")]
    restored_path = os.path.join(settings.UPLOAD_DIR, base)
    await asyncio.to_thread(os.makedirs, settings.UPLOAD_DIR, exist_ok=True)
    await asyncio.to_thread(shutil.move, threat.path, restored_path)

    threat.status = "detected"
    threat.path = restored_path
    threat.version = (threat.version or 1) + 1
    await db.flush()

    logger.info("Threat restored id=%s version=%s user=%s", threat_id, threat.version, current_user)
    return {"status": "restored", "version": threat.version}


@router.post("/threats/{threat_id}/permanently_delete")
@limiter.limit(f"{settings.RATE_LIMIT_PER_MINUTE}/minute")
async def permanently_delete_threat(
    request: Request,
    threat_id: str,
    version: int | None = VersionQuery,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    threat = await _get_threat_or_404(db, threat_id)
    _check_version(threat, version)

    if threat.path and os.path.exists(threat.path):
        await asyncio.to_thread(os.remove, threat.path)

    threat.status = "cleaned"
    threat.path = ""
    threat.version = (threat.version or 1) + 1
    await db.flush()

    logger.info("Threat permanently deleted id=%s version=%s user=%s", threat_id, threat.version, current_user)
    return {"status": "deleted", "version": threat.version}


@router.post("/threats/{threat_id}/clean")
@limiter.limit(f"{settings.RATE_LIMIT_PER_MINUTE}/minute")
async def clean_threat(
    request: Request,
    threat_id: str,
    version: int | None = VersionQuery,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    threat = await _get_threat_or_404(db, threat_id)
    _check_version(threat, version)
    if threat.status == "cleaned":
        return {"status": "cleaned", "message": "威胁已处于清除状态", "version": threat.version}

    threat.status = "cleaned"
    threat.version = (threat.version or 1) + 1
    await db.flush()

    logger.info("Threat cleaned id=%s version=%s user=%s", threat_id, threat.version, current_user)
    return {"status": "cleaned", "version": threat.version}
