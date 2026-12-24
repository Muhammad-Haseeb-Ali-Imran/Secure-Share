from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import User, Transfer
from app.schemas import UserOut, AdminUserUpdate, TransferOut
from app.deps import require_admin
from app.audit import log

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/users", response_model=List[UserOut])
def list_users(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    return db.query(User).order_by(User.created_at).all()


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: str, payload: AdminUserUpdate, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id:
        raise HTTPException(400, "Admins cannot change their own role or status")
    if payload.is_active is not None:
        u.is_active = payload.is_active
    if payload.role is not None:
        u.role = payload.role
    db.commit()
    db.refresh(u)
    log(db, admin.id, "admin_update_user", detail=f"user={u.username} active={u.is_active} role={u.role}")
    return u

# retuurn all audit logs
@router.get("/transfers", response_model=List[TransferOut])
def all_transfers(limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db),
                  admin: User = Depends(require_admin)):
    return db.query(Transfer).order_by(Transfer.created_at.desc()).limit(limit).all()
