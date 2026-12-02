from sqlalchemy.orm import Session

from app.models import Organization, User
from app.security import hash_password


def seed_initial_data(db: Session) -> None:
    """Create initial demo organizations and users if database is empty."""
    if db.query(Organization).count() > 0:
        return

    org1 = Organization(
        organization_name="Amanah SME Solutions Sdn Bhd",
        business_email="compliance@amanahsme.my",
    )
    org2 = Organization(
        organization_name="Bintang Niaga Enterprise",
        business_email="admin@bintangniaga.my",
    )
    db.add_all([org1, org2])
    db.flush()

    users = [
        User(
            organization_id=org1.organization_id,
            full_name="Dr. Azrul Nizam (Admin)",
            email="admin@amanahsme.my",
            password_hash=hash_password("Admin@1234!"),
            role="admin",
            is_active=True,
        ),
        User(
            organization_id=org1.organization_id,
            full_name="Nurul Aina (Business User)",
            email="user@amanahsme.my",
            password_hash=hash_password("User@1234!"),
            role="business_user",
            is_active=True,
        ),
        User(
            organization_id=org2.organization_id,
            full_name="Ali bin Razak (Tenant 2)",
            email="ali@bintangniaga.my",
            password_hash=hash_password("User@1234!"),
            role="business_user",
            is_active=True,
        ),
    ]
    db.add_all(users)
    db.commit()
