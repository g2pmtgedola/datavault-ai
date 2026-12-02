from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"

    organization_id = Column(Integer, primary_key=True, index=True)
    organization_name = Column(String(200), nullable=False)
    business_email = Column(String(200), unique=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    users = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    documents = relationship("Document", back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    user_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    full_name = Column(String(150), nullable=False)
    email = Column(String(200), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(30), default="business_user", nullable=False)  # 'admin' | 'business_user'
    is_active = Column(Boolean, default=True, nullable=False)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    organization = relationship("Organization", back_populates="users")
    documents = relationship("Document", back_populates="user")
    audit_logs = relationship("AuditLog", back_populates="user")


class Document(Base):
    __tablename__ = "documents"

    document_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True, index=True)
    file_name = Column(String(255), nullable=False)
    file_type = Column(String(20), nullable=False)
    file_size = Column(Integer, nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    file_path = Column(String(500), nullable=False)  # Encrypted AES-256-GCM path
    folder_id = Column(Integer, ForeignKey("document_folders.folder_id", ondelete="SET NULL"), nullable=True, index=True)
    category = Column(String(80), default="General Documents", nullable=False)
    uploaded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    status = Column(String(30), default="Uploaded", nullable=False)  # Uploaded | Scanning | Scanned | Masked | Processing Failed

    organization = relationship("Organization", back_populates="documents")
    user = relationship("User", back_populates="documents")
    folder = relationship("DocumentFolder", back_populates="documents")
    tag_assignments = relationship("DocumentTagAssignment", back_populates="document", cascade="all, delete-orphan")
    versions = relationship("DocumentVersion", back_populates="document", cascade="all, delete-orphan")
    scan_results = relationship("ScanResult", back_populates="document", cascade="all, delete-orphan")
    masked_documents = relationship("MaskedDocument", back_populates="document", cascade="all, delete-orphan")


class ScanResult(Base):
    __tablename__ = "scan_results"

    scan_id = Column(Integer, primary_key=True, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="CASCADE"), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False)
    risk_level = Column(String(20), nullable=False)  # Low | Medium | High | Critical
    total_detected = Column(Integer, default=0, nullable=False)
    category_breakdown = Column(Text, default="{}", nullable=False)  # JSON string
    ocr_engine_used = Column(String(100), default="PyMuPDF", nullable=False)
    ai_summary = Column(Text, default="", nullable=False)
    scanned_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    document = relationship("Document", back_populates="scan_results")
    detected_items = relationship("DetectedData", back_populates="scan_result", cascade="all, delete-orphan")
    masked_documents = relationship("MaskedDocument", back_populates="scan_result", cascade="all, delete-orphan")


class DetectedData(Base):
    """
    Stores ONLY masked values, location metadata, and non-reversible HMAC hashes.
    Never stores plain-text sensitive information in the database (Blueprint Section 6.1).
    """
    __tablename__ = "detected_data"

    detection_id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_results.scan_id", ondelete="CASCADE"), nullable=False, index=True)
    data_category = Column(String(80), nullable=False)
    entity_type = Column(String(80), nullable=False)
    masked_value = Column(String(255), nullable=False)
    entity_hash = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False)
    sensitivity_level = Column(String(30), nullable=False)  # Low | Medium | High | Critical
    page_number = Column(Integer, default=1, nullable=False)
    bbox_json = Column(Text, default="[]", nullable=False)  # JSON [x0, y0, x1, y1] if available
    detection_method = Column(String(60), default="AI-NER+Pattern", nullable=False)
    is_selected_for_mask = Column(Boolean, default=True, nullable=False)

    scan_result = relationship("ScanResult", back_populates="detected_items")


class MaskedDocument(Base):
    __tablename__ = "masked_documents"

    masked_id = Column(Integer, primary_key=True, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("scan_results.scan_id", ondelete="CASCADE"), nullable=False, index=True)
    output_path = Column(String(500), nullable=False)  # Encrypted AES-256-GCM path
    masked_count = Column(Integer, default=0, nullable=False)
    verification_passed = Column(Boolean, default=False, nullable=False)
    verification_details = Column(Text, default="{}", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    document = relationship("Document", back_populates="masked_documents")
    scan_result = relationship("ScanResult", back_populates="masked_documents")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    log_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True, index=True)
    document_id = Column(Integer, nullable=True, index=True)
    action = Column(String(120), nullable=False)
    severity = Column(String(20), default="INFO", nullable=False)  # INFO | WARNING | CRITICAL
    ip_address = Column(String(64), default="127.0.0.1", nullable=False)
    details = Column(Text, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="audit_logs")


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    jti = Column(String(64), primary_key=True, index=True)
    revoked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    alert_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, nullable=True, index=True)
    user_id = Column(Integer, nullable=True)
    alert_type = Column(String(80), nullable=False)
    description = Column(Text, nullable=False)
    ip_address = Column(String(64), default="127.0.0.1", nullable=False)
    resolved = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanAttribute(Base):
    """Admin-configurable custom sensitive attributes/patterns for detection & masking."""
    __tablename__ = "scan_attributes"

    attribute_id = Column(Integer, primary_key=True, index=True)
    attribute_name = Column(String(120), nullable=False)
    data_category = Column(String(80), nullable=False)
    pattern_type = Column(String(20), default="regex", nullable=False)  # 'regex' | 'keyword'
    pattern_value = Column(String(300), nullable=False)
    sensitivity_level = Column(String(30), default="High", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# -------------------- MODULE 1: Smart Document Management --------------------

class DocumentFolder(Base):
    __tablename__ = "document_folders"

    folder_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    created_by = Column(Integer, ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    documents = relationship("Document", back_populates="folder")


class DocumentTag(Base):
    __tablename__ = "document_tags"

    tag_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(60), nullable=False)
    color = Column(String(20), default="sky", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    assignments = relationship("DocumentTagAssignment", back_populates="tag", cascade="all, delete-orphan")


class DocumentTagAssignment(Base):
    __tablename__ = "document_tag_assignments"

    id = Column(Integer, primary_key=True, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="CASCADE"), nullable=False, index=True)
    tag_id = Column(Integer, ForeignKey("document_tags.tag_id", ondelete="CASCADE"), nullable=False, index=True)

    document = relationship("Document", back_populates="tag_assignments")
    tag = relationship("DocumentTag", back_populates="assignments")


# -------------------- MODULE 5: Document Version Comparison --------------------

class DocumentVersion(Base):
    __tablename__ = "document_versions"

    version_id = Column(Integer, primary_key=True, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="CASCADE"), nullable=False, index=True)
    version_number = Column(Integer, nullable=False)
    version_type = Column(String(30), nullable=False)  # Original | Masked | Updated
    file_name = Column(String(255), nullable=False)
    file_path = Column(String(500), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    risk_level = Column(String(20), default="Low", nullable=False)
    total_detected = Column(Integer, default=0, nullable=False)
    scan_id = Column(Integer, ForeignKey("scan_results.scan_id", ondelete="SET NULL"), nullable=True)
    masked_id = Column(Integer, ForeignKey("masked_documents.masked_id", ondelete="SET NULL"), nullable=True)
    uploaded_by = Column(Integer, ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    document = relationship("Document", back_populates="versions")


# -------------------- MODULE 4: Bulk Document Scanner --------------------

class DocumentBatch(Base):
    __tablename__ = "document_batches"

    batch_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    total_files = Column(Integer, default=0, nullable=False)
    completed_files = Column(Integer, default=0, nullable=False)
    failed_files = Column(Integer, default=0, nullable=False)
    high_risk_files = Column(Integer, default=0, nullable=False)
    status = Column(String(30), default="Processing", nullable=False)  # Processing | Completed | Partial
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    items = relationship("DocumentBatchItem", back_populates="batch", cascade="all, delete-orphan")


class DocumentBatchItem(Base):
    __tablename__ = "document_batch_items"

    item_id = Column(Integer, primary_key=True, index=True)
    batch_id = Column(Integer, ForeignKey("document_batches.batch_id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="SET NULL"), nullable=True)
    scan_id = Column(Integer, ForeignKey("scan_results.scan_id", ondelete="SET NULL"), nullable=True)
    file_name = Column(String(255), nullable=False)
    status = Column(String(30), default="Waiting", nullable=False)  # Waiting | Uploading | Processing | Scanning | Completed | Failed
    risk_level = Column(String(20), nullable=True)
    risk_score = Column(Integer, nullable=True)
    total_detected = Column(Integer, default=0, nullable=False)
    error_message = Column(Text, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    batch = relationship("DocumentBatch", back_populates="items")


# -------------------- MODULE 3: Secure Document Sharing --------------------

class SecureSharingLink(Base):
    __tablename__ = "secure_sharing_links"

    share_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="CASCADE"), nullable=False, index=True)
    masked_id = Column(Integer, ForeignKey("masked_documents.masked_id", ondelete="SET NULL"), nullable=True)
    created_by = Column(Integer, ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    max_accesses = Column(Integer, default=10, nullable=False)
    access_count = Column(Integer, default=0, nullable=False)
    allow_download = Column(Boolean, default=True, nullable=False)
    allow_preview = Column(Boolean, default=True, nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)
    failed_attempts = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    access_logs = relationship("SharingAccessLog", back_populates="share_link", cascade="all, delete-orphan")


class SharingAccessLog(Base):
    __tablename__ = "sharing_access_logs"

    log_id = Column(Integer, primary_key=True, index=True)
    share_id = Column(Integer, ForeignKey("secure_sharing_links.share_id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(40), nullable=False)
    ip_address = Column(String(64), default="127.0.0.1", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    share_link = relationship("SecureSharingLink", back_populates="access_logs")


# -------------------- MODULE 2: AI Document Risk Advisor --------------------

class AiRiskRecommendation(Base):
    __tablename__ = "ai_risk_recommendations"

    rec_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("scan_results.scan_id", ondelete="CASCADE"), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False)
    risk_level = Column(String(20), nullable=False)
    intended_for_sharing = Column(Boolean, default=False, nullable=False)
    summary = Column(Text, nullable=False)
    category_explanations_json = Column(Text, default="[]", nullable=False)
    recommended_actions_json = Column(Text, default="[]", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# -------------------- MODULE 6: AI Privacy Assistant --------------------

class AiAssistantConversation(Base):
    __tablename__ = "ai_assistant_conversations"

    conversation_id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    document_id = Column(Integer, ForeignKey("documents.document_id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(200), default="Privacy Consultation", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    messages = relationship("AiAssistantMessage", back_populates="conversation", cascade="all, delete-orphan")


class AiAssistantMessage(Base):
    __tablename__ = "ai_assistant_messages"

    message_id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("ai_assistant_conversations.conversation_id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(20), nullable=False)  # 'user' | 'assistant'
    content = Column(Text, nullable=False)
    suggested_actions_json = Column(Text, default="[]", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    conversation = relationship("AiAssistantConversation", back_populates="messages")
