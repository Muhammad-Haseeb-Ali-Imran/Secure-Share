from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import User, File as FileModel, Share
from app.schemas import ShareIn, ShareOut
from app.deps import get_current_user
from app.audit import log

router = APIRouter(prefix="/shares", tags=["shares"])

#It is only sharing your OWN file with someone else
@router.post("", response_model=ShareOut, status_code=201)
def create_share(payload: ShareIn, file_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    f = db.query(FileModel).filter(FileModel.id == file_id, FileModel.is_deleted == False).first()
    if not f or (f.owner_id != user.id and user.role != "admin"):
        raise HTTPException(404, "File not found")
    target = db.query(User).filter(User.username == payload.shared_with_username.lower(), User.is_active == True).first()  
    if not target:
        raise HTTPException(404, "Recipient user not found")
    if target.id == f.owner_id:
        raise HTTPException(400, "Cannot share a file with its owner") #can't share to our own self.
    if db.query(Share).filter(Share.file_id == file_id, Share.shared_with == target.id).first(): # already shared
        raise HTTPException(409, "Already shared with this user")
    s = Share(file_id=file_id, shared_by=user.id, shared_with=target.id, can_download=payload.can_download)
    db.add(s)
    db.commit()
    db.refresh(s)
    log(db, user.id, "share", file_id, detail=f"with={target.username}")
    return s

#See the list of files you have shared with other people.
@router.get("", response_model=List[ShareOut])
def list_my_shares(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(Share).filter(Share.shared_by == user.id).all()

#Take Away Access
@router.delete("/{share_id}")
def revoke_share(share_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    s = db.query(Share).filter(Share.id == share_id).first()
    if not s or (s.shared_by != user.id and user.role != "admin"):
        raise HTTPException(404, "Share not found")
    file_id = s.file_id
    db.delete(s)
    db.commit()
    log(db, user.id, "revoke_share", file_id)
    return {"detail": "revoked"}
