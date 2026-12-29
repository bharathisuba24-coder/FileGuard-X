
from sqlalchemy import Column, Integer, String, Boolean
from database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String, nullable=False)
    file_path = Column(String, nullable=False)
    file_hash = Column(String, nullable=True)
    timestamp = Column(String, nullable=False)

    # Permanent alert review status
    is_reviewed = Column(Boolean, default=False, nullable=False)
    reviewed_at = Column(String, nullable=True)


class ProtectedFile(Base):
    __tablename__ = "protected_files"

    id = Column(Integer, primary_key=True, index=True)
    file_path = Column(String, unique=True, nullable=False)
    original_hash = Column(String, nullable=False)
    registered_at = Column(String, nullable=False)
    last_verified = Column(String, nullable=True)
    status = Column(String, default="PROTECTED")


class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String, unique=True, nullable=False, index=True)
    device_name = Column(String, nullable=False)
    ip_address = Column(String, nullable=True)
    operating_system = Column(String, nullable=True)
    registered_at = Column(String, nullable=False)
    last_seen = Column(String, nullable=True)
    status = Column(String, default="OFFLINE")
