import os
import uuid
import hashlib

from pathlib import Path
from datetime import datetime, timedelta

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

import database
import models


# Create database tables
models.Base.metadata.create_all(bind=database.engine)


# Create FastAPI application
app = FastAPI(
    title="FileGuard X API",
    description="Endpoint File Integrity and Threat Monitoring",
    version="1.3.0"
)


# React frontend connection
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://file-guard-x.vercel.app"
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Database connection
def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------
# REQUEST MODELS
# ---------------------------------

class SecurityEventRequest(BaseModel):
    event_type: str
    file_path: str
    file_hash: str | None = None
    timestamp: str


class FileChangeRequest(BaseModel):
    file_path: str


class EndpointRegisterRequest(BaseModel):
    device_name: str
    operating_system: str | None = None
    ip_address: str | None = None


class EndpointHeartbeatRequest(BaseModel):
    device_id: str


# ---------------------------------
# FILE HASH FUNCTION
# ---------------------------------

def calculate_file_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for block in iter(lambda: file.read(4096), b""):
            sha256.update(block)

    return sha256.hexdigest()


# ---------------------------------
# PROTECTED FOLDER
# ---------------------------------

def get_protected_folder():
    folder = (
        Path(os.path.dirname(os.path.abspath(__file__)))
        / "protected_files"
    )

    folder.mkdir(parents=True, exist_ok=True)

    return folder.resolve()


def validate_protected_path(file_path):
    path = Path(file_path).resolve()
    protected_folder = get_protected_folder()

    try:
        path.relative_to(protected_folder)
    except ValueError:
        raise HTTPException(
            status_code=403,
            detail="File is outside the protected folder"
        )

    return path


# ---------------------------------
# SECURITY EVENT HELPER
# ---------------------------------

def create_security_event(
    db,
    event_type,
    file_path,
    file_hash=None,
    timestamp=None
):
    event = models.SecurityEvent(
        event_type=event_type,
        file_path=str(file_path),
        file_hash=file_hash,
        timestamp=timestamp or datetime.now().isoformat()
    )

    db.add(event)
    return event


# ---------------------------------
# HOME AND HEALTH
# ---------------------------------

@app.get("/")
def home():
    return {
        "product": "FileGuard X",
        "message": "Security API is running",
        "status": "online"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "FileGuard X Backend",
        "database": "connected"
    }


# ---------------------------------
# DASHBOARD
# ---------------------------------

@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db)):

    total_events = db.query(models.SecurityEvent).count()

    files = db.query(models.ProtectedFile).all()

    registered_count = len(files)

    protected_count = sum(
        1 for file in files if file.status == "PROTECTED"
    )

    alert_count = sum(
        1 for file in files
        if file.status in ("TAMPERED", "MISSING")
    )

    cutoff = datetime.now() - timedelta(seconds=60)

    endpoints = db.query(models.Endpoint).all()

    connected_count = 0

    for endpoint in endpoints:
        if endpoint.last_seen:
            try:
                last_seen = datetime.fromisoformat(endpoint.last_seen)

                if last_seen >= cutoff:
                    connected_count += 1
            except ValueError:
                pass

    return {
        "connected_endpoints": connected_count,
        "protected_files": protected_count,
        "registered_files": registered_count,
        "integrity_alerts": alert_count,
        "security_incidents": total_events,
        "integrity_status": (
            "Monitoring" if registered_count > 0 else "Pending"
        )
    }


# ---------------------------------
# SECURITY EVENTS
# ---------------------------------

@app.post("/api/events")
def receive_event(
    event: SecurityEventRequest,
    db: Session = Depends(get_db)
):

    new_event = models.SecurityEvent(
        event_type=event.event_type,
        file_path=event.file_path,
        file_hash=event.file_hash,
        timestamp=event.timestamp
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    return {
        "message": "Security event saved",
        "event_id": new_event.id,
        "event_type": new_event.event_type
    }


@app.get("/api/events")
def get_events(db: Session = Depends(get_db)):

    events = (
        db.query(models.SecurityEvent)
        .order_by(models.SecurityEvent.id.desc())
        .all()
    )

    return {
        "total_events": len(events),
        "events": [
            {
                "id": event.id,
                "event_type": event.event_type,
                "file_path": event.file_path,
                "file_hash": event.file_hash,
                "timestamp": event.timestamp
            }
            for event in events
        ]
    }


# ---------------------------------
# REGISTER PROTECTED FILE
# ---------------------------------

@app.post("/api/protected-files/register")
def register_protected_file(
    file_path: str,
    db: Session = Depends(get_db)
):

    path = validate_protected_path(file_path)

    if not path.is_file():
        raise HTTPException(
            status_code=404,
            detail="File does not exist"
        )

    existing_file = (
        db.query(models.ProtectedFile)
        .filter(models.ProtectedFile.file_path == str(path))
        .first()
    )

    if existing_file:
        return {
            "message": "File is already registered",
            "file_id": existing_file.id,
            "file_path": existing_file.file_path,
            "original_hash": existing_file.original_hash,
            "status": existing_file.status
        }

    try:
        original_hash = calculate_file_hash(str(path))
    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Unable to read file"
        )

    current_time = datetime.now().isoformat()

    new_file = models.ProtectedFile(
        file_path=str(path),
        original_hash=original_hash,
        registered_at=current_time,
        last_verified=current_time,
        status="PROTECTED"
    )

    db.add(new_file)
    db.commit()
    db.refresh(new_file)

    return {
        "message": "File registered successfully",
        "file_id": new_file.id,
        "file_path": new_file.file_path,
        "original_hash": new_file.original_hash,
        "status": new_file.status
    }


# ---------------------------------
# GET PROTECTED FILES
# ---------------------------------

@app.get("/api/protected-files")
def get_protected_files(db: Session = Depends(get_db)):

    files = (
        db.query(models.ProtectedFile)
        .order_by(models.ProtectedFile.id.desc())
        .all()
    )

    return {
        "total_files": len(files),
        "files": [
            {
                "id": file.id,
                "file_path": file.file_path,
                "original_hash": file.original_hash,
                "registered_at": file.registered_at,
                "last_verified": file.last_verified,
                "status": file.status
            }
            for file in files
        ]
    }


# ---------------------------------
# MANUAL FILE VERIFICATION
# ---------------------------------

@app.post("/api/protected-files/verify")
def verify_protected_file(
    file_id: int,
    db: Session = Depends(get_db)
):

    protected_file = (
        db.query(models.ProtectedFile)
        .filter(models.ProtectedFile.id == file_id)
        .first()
    )

    if not protected_file:
        raise HTTPException(
            status_code=404,
            detail="Protected file not found"
        )

    path = validate_protected_path(protected_file.file_path)

    old_status = protected_file.status
    current_time = datetime.now().isoformat()

    if not path.is_file():
        new_status = "MISSING"
        current_hash = None
    else:
        try:
            current_hash = calculate_file_hash(str(path))
        except OSError:
            raise HTTPException(
                status_code=500,
                detail="Unable to read protected file"
            )

        new_status = (
            "PROTECTED"
            if current_hash == protected_file.original_hash
            else "TAMPERED"
        )

    protected_file.status = new_status
    protected_file.last_verified = current_time

    if old_status != new_status:

        event_types = {
            "TAMPERED": "FILE TAMPERED",
            "MISSING": "FILE MISSING",
            "PROTECTED": "FILE INTEGRITY RESTORED"
        }

        create_security_event(
            db,
            event_types[new_status],
            path,
            current_hash,
            current_time
        )

    db.commit()

    return {
        "file_id": protected_file.id,
        "file_path": protected_file.file_path,
        "original_hash": protected_file.original_hash,
        "current_hash": current_hash,
        "status": new_status,
        "message": (
            "File integrity verified successfully"
            if new_status == "PROTECTED"
            else "File integrity warning detected"
        )
    }


# ---------------------------------
# RESET BASELINE - EXPLICIT ACTION
# ---------------------------------

@app.post("/api/protected-files/reset-baseline")
def reset_file_baseline(
    file_id: int,
    db: Session = Depends(get_db)
):

    protected_file = (
        db.query(models.ProtectedFile)
        .filter(models.ProtectedFile.id == file_id)
        .first()
    )

    if not protected_file:
        raise HTTPException(
            status_code=404,
            detail="Protected file not found"
        )

    path = validate_protected_path(protected_file.file_path)

    if not path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Cannot reset baseline. File does not exist."
        )

    try:
        new_hash = calculate_file_hash(str(path))
    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Unable to read file for baseline reset"
        )

    old_status = protected_file.status
    old_hash = protected_file.original_hash

    current_time = datetime.now().isoformat()

    protected_file.original_hash = new_hash
    protected_file.status = "PROTECTED"
    protected_file.last_verified = current_time

    create_security_event(
        db,
        "FILE BASELINE RESET",
        path,
        new_hash,
        current_time
    )

    if old_status != "PROTECTED" or old_hash != new_hash:
        create_security_event(
            db,
            "FILE INTEGRITY RESTORED",
            path,
            new_hash,
            current_time
        )

    db.commit()
    db.refresh(protected_file)

    return {
        "message": "File baseline updated successfully",
        "file_id": protected_file.id,
        "file_path": protected_file.file_path,
        "old_hash": old_hash,
        "new_hash": protected_file.original_hash,
        "status": protected_file.status
    }


# ---------------------------------
# AUTOMATIC FILE TAMPER DETECTION
# ---------------------------------

@app.post("/api/protected-files/check-change")
def check_file_change(
    request: FileChangeRequest,
    db: Session = Depends(get_db)
):

    path = validate_protected_path(request.file_path)

    protected_file = (
        db.query(models.ProtectedFile)
        .filter(models.ProtectedFile.file_path == str(path))
        .first()
    )

    if not protected_file:
        return {
            "message": "File is not registered",
            "detected": False
        }

    old_status = protected_file.status
    current_time = datetime.now().isoformat()

    if not path.is_file():
        current_hash = None
        new_status = "MISSING"
    else:
        try:
            current_hash = calculate_file_hash(str(path))
        except OSError:
            raise HTTPException(
                status_code=500,
                detail="Unable to calculate file hash"
            )

        new_status = (
            "PROTECTED"
            if current_hash == protected_file.original_hash
            else "TAMPERED"
        )

    protected_file.status = new_status
    protected_file.last_verified = current_time

    detected = new_status in ("TAMPERED", "MISSING")

    if old_status != new_status:

        event_types = {
            "TAMPERED": "FILE TAMPERED",
            "MISSING": "FILE MISSING",
            "PROTECTED": "FILE INTEGRITY RESTORED"
        }

        create_security_event(
            db,
            event_types[new_status],
            path,
            current_hash,
            current_time
        )

    db.commit()

    return {
        "file_path": str(path),
        "status": new_status,
        "detected": detected,
        "message": (
            "File integrity warning detected"
            if detected
            else "File integrity verified"
        )
    }


# ---------------------------------
# ENDPOINT REGISTRATION
# ---------------------------------

@app.post("/api/endpoints/register")
def register_endpoint(
    data: EndpointRegisterRequest,
    db: Session = Depends(get_db)
):

    device_id = str(uuid.uuid4())
    current_time = datetime.now().isoformat()

    endpoint = models.Endpoint(
        device_id=device_id,
        device_name=data.device_name,
        operating_system=data.operating_system,
        ip_address=data.ip_address,
        registered_at=current_time,
        last_seen=current_time,
        status="ONLINE"
    )

    db.add(endpoint)
    db.commit()
    db.refresh(endpoint)

    return {
        "message": "Endpoint registered successfully",
        "device_id": endpoint.device_id,
        "device_name": endpoint.device_name,
        "status": endpoint.status
    }


# ---------------------------------
# ENDPOINT HEARTBEAT
# ---------------------------------

@app.post("/api/endpoints/heartbeat")
def endpoint_heartbeat(
    data: EndpointHeartbeatRequest,
    db: Session = Depends(get_db)
):

    endpoint = (
        db.query(models.Endpoint)
        .filter(models.Endpoint.device_id == data.device_id)
        .first()
    )

    if not endpoint:
        raise HTTPException(
            status_code=404,
            detail="Endpoint not found"
        )

    endpoint.last_seen = datetime.now().isoformat()
    endpoint.status = "ONLINE"

    db.commit()

    return {
        "message": "Heartbeat received",
        "device_id": endpoint.device_id,
        "status": "ONLINE"
    }


# ---------------------------------
# GET ALL ENDPOINTS
# ---------------------------------

@app.get("/api/endpoints")
def get_endpoints(db: Session = Depends(get_db)):

    endpoints = (
        db.query(models.Endpoint)
        .order_by(models.Endpoint.id.desc())
        .all()
    )

    result = []

    for endpoint in endpoints:

        status = "OFFLINE"

        if endpoint.last_seen:
            try:
                last_seen = datetime.fromisoformat(endpoint.last_seen)

                if last_seen >= datetime.now() - timedelta(seconds=60):
                    status = "ONLINE"
            except ValueError:
                pass

        result.append({
            "id": endpoint.id,
            "device_id": endpoint.device_id,
            "device_name": endpoint.device_name,
            "ip_address": endpoint.ip_address,
            "operating_system": endpoint.operating_system,
            "registered_at": endpoint.registered_at,
            "last_seen": endpoint.last_seen,
            "status": status
        })

    return {
        "total_endpoints": len(result),
        "endpoints": result
    }