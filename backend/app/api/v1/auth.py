from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.permissions import get_current_user, require_permission
from app.core.security import verify_password, create_access_token
from app.models.user import User
from app.schemas.auth import LoginRequest, TokenResponse
from app.services.audit import write_audit_log

router = APIRouter()


@router.post("/login", response_model=TokenResponse)
def login(
    data: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.email == data.email).first()

    correlation_id = request.state.correlation_id
    ip_address = request.client.host if request.client else None

    if not user or not verify_password(data.password, user.password_hash):
        write_audit_log(
            db=db,
            action="auth.login.failure",
            correlation_id=correlation_id,
            actor_user_id=None,
            entity_type="user",
            details={"reason": "invalid_credentials"},
            ip_address=ip_address,
        )
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        write_audit_log(
            db=db,
            action="auth.login.failure",
            correlation_id=correlation_id,
            actor_user_id=user.id,
            entity_type="user",
            entity_id=str(user.id),
            details={"reason": "inactive_account"},
            ip_address=ip_address,
        )
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    token = create_access_token(user.id)

    write_audit_log(
        db=db,
        action="auth.login.success",
        correlation_id=correlation_id,
        actor_user_id=user.id,
        entity_type="user",
        entity_id=str(user.id),
        details={"result": "success"},
        ip_address=ip_address,
    )
    db.commit()

    return TokenResponse(access_token=token)


@router.get("/me")
def get_my_profile(
    current_user: User = Depends(
        require_permission("view_dashboards")
    ),
):
    return {
        "id": current_user.id,
        "email": current_user.email,
        "role": current_user.role.name,
        "is_active": current_user.is_active,
    }
