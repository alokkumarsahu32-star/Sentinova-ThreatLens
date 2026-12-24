
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.permissions import require_permission
from app.models.feed import FeedRun, ThreatFeed
from app.models.user import User
from app.schemas.feed import FeedRunResponse, ThreatFeedResponse
from app.services.audit import write_audit_log
from app.services.feed_runner import run_feed


router = APIRouter()


@router.get(
    "",
    response_model=list[ThreatFeedResponse],
)
def list_feeds(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_permission("configure_feeds_integrations")
    ),
):
    return (
        db.query(ThreatFeed)
        .order_by(ThreatFeed.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.get(
    "/{feed_id}",
    response_model=ThreatFeedResponse,
)
def get_feed(
    feed_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_permission("configure_feeds_integrations")
    ),
):
    feed = db.query(ThreatFeed).filter(
        ThreatFeed.id == feed_id
    ).first()

    if feed is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat feed not found",
        )

    return feed


@router.get(
    "/{feed_id}/runs",
    response_model=list[FeedRunResponse],
)
def list_feed_runs(
    feed_id: UUID,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_permission("configure_feeds_integrations")
    ),
):
    feed = db.query(ThreatFeed).filter(
        ThreatFeed.id == feed_id
    ).first()

    if feed is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat feed not found",
        )

    return (
        db.query(FeedRun)
        .filter(FeedRun.feed_id == feed_id)
        .order_by(FeedRun.started_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )


@router.post(
    "/{feed_id}/run",
    response_model=FeedRunResponse,
)
def execute_feed(
    feed_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_permission("configure_feeds_integrations")
    ),
):
    feed = db.query(ThreatFeed).filter(
        ThreatFeed.id == feed_id
    ).first()

    if feed is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat feed not found",
        )

    if not feed.enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot run a disabled feed",
        )

    feed_run = run_feed(db, feed)

    write_audit_log(
        db=db,
        action="feed.run",
        correlation_id=request.state.correlation_id,
        actor_user_id=current_user.id,
        entity_type="feed_run",
        entity_id=str(feed_run.id),
        details={
            "feed_id": str(feed.id),
            "status": feed_run.status,
        },
        ip_address=request.client.host if request.client else None,
    )

    db.commit()
    db.refresh(feed_run)

    return feed_run
