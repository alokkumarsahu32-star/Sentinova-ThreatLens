
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.permissions import require_permission
from app.models.indicator import Indicator
from app.models.feed import FeedRun, IndicatorSource, ThreatFeed
from app.services.audit import write_audit_log
from app.schemas.feed import IndicatorSourceResponse
from app.schemas.indicator import (
    IndicatorCreate,
    IndicatorResponse,
    IndicatorUpdate,
)


router = APIRouter()


@router.post(
    "",
    response_model=IndicatorResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_indicator(
    data: IndicatorCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_permission("enrich_tag_indicators")),
):
    indicator = Indicator(**data.model_dump())

    db.add(indicator)

    try:
        db.flush()

        write_audit_log(
            db=db,
            action="indicator.create",
            correlation_id=request.state.correlation_id,
            actor_user_id=current_user.id,
            entity_type="indicator",
            entity_id=str(indicator.id),
            details={"type": indicator.type},
            ip_address=request.client.host if request.client else None,
        )

        db.commit()
        db.refresh(indicator)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Indicator with this type and value already exists",
        )

    return indicator


@router.get(
    "",
    response_model=list[IndicatorResponse],
)
def list_indicators(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user=Depends(require_permission("search_intelligence")),
):
    return (
        db.query(Indicator)
        .order_by(Indicator.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get(
    "/{indicator_id}",
    response_model=IndicatorResponse,
)
def get_indicator(
    indicator_id: UUID,
    db: Session = Depends(get_db),
    current_user=Depends(require_permission("search_intelligence")),
):
    indicator = db.query(Indicator).filter(
        Indicator.id == indicator_id
    ).first()

    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Indicator not found",
        )

    return indicator


@router.patch(
    "/{indicator_id}",
    response_model=IndicatorResponse,
)
def update_indicator(
    indicator_id: UUID,
    data: IndicatorUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_permission("enrich_tag_indicators")),
):
    indicator = db.query(Indicator).filter(
        Indicator.id == indicator_id
    ).first()

    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Indicator not found",
        )

    update_data = data.model_dump(exclude_unset=True)

    for field, value in update_data.items():
        if value is None and field not in ("first_seen", "last_seen", "analyst_notes"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{field} cannot be null",
            )
        setattr(indicator, field, value)

    try:
        db.flush()

        write_audit_log(
            db=db,
            action="indicator.update",
            correlation_id=request.state.correlation_id,
            actor_user_id=current_user.id,
            entity_type="indicator",
            entity_id=str(indicator.id),
            details={"updated_fields": list(update_data.keys())},
            ip_address=request.client.host if request.client else None,
        )

        db.commit()
        db.refresh(indicator)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Indicator with this type and value already exists",
        )

    return indicator


@router.delete(
    "/{indicator_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_indicator(
    indicator_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user=Depends(require_permission("enrich_tag_indicators")),
):
    indicator = db.query(Indicator).filter(
        Indicator.id == indicator_id
    ).first()

    if not indicator:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Indicator not found",
        )

    write_audit_log(
        db=db,
        action="indicator.delete",
        correlation_id=request.state.correlation_id,
        actor_user_id=current_user.id,
        entity_type="indicator",
        entity_id=str(indicator.id),
        details={"type": indicator.type},
        ip_address=request.client.host if request.client else None,
    )

    db.delete(indicator)
    db.commit()

    return Response(status_code=status.HTTP_204_NO_CONTENT)





@router.get(
    "/{indicator_id}/sources",
    response_model=list[IndicatorSourceResponse],
)
def get_indicator_sources(
    indicator_id: UUID,
    db: Session = Depends(get_db),
    current_user=Depends(require_permission("search_intelligence")),
):
    indicator = db.query(Indicator).filter(
        Indicator.id == indicator_id
    ).first()

    if indicator is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Indicator not found",
        )

    rows = (
        db.query(IndicatorSource, ThreatFeed, FeedRun)
        .join(
            ThreatFeed,
            IndicatorSource.feed_id == ThreatFeed.id,
        )
        .outerjoin(
            FeedRun,
            IndicatorSource.feed_run_id == FeedRun.id,
        )
        .filter(IndicatorSource.indicator_id == indicator_id)
        .order_by(IndicatorSource.observed_at.desc())
        .all()
    )

    return [
        {
            "id": source.id,
            "indicator_id": source.indicator_id,
            "feed_id": source.feed_id,
            "feed_run_id": source.feed_run_id,
            "feed_name": feed.name,
            "feed_provider": feed.provider,
            "source_ref": source.source_ref,
            "first_seen": source.first_seen,
            "last_seen": source.last_seen,
            "confidence": source.confidence,
            "observed_at": source.observed_at,
            "feed_run_status": run.status if run else None,
            "feed_run_started_at": run.started_at if run else None,
            "feed_run_completed_at": run.completed_at if run else None,
        }
        for source, feed, run in rows
    ]
