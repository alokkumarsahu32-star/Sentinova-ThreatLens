
import sys
from pathlib import Path
from getpass import getpass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.database import SessionLocal
from app.core.security import get_password_hash
from app.models import Role, User


def create_admin():
    db = SessionLocal()

    try:
        email = input("Administrator email: ").strip().lower()

        if not email:
            print("Email is required.")
            return

        existing_user = db.query(User).filter(User.email == email).first()

        if existing_user:
            print("A user with this email already exists.")
            return

        password = getpass("Administrator password: ")
        confirm_password = getpass("Confirm password: ")

        if len(password) < 12:
            print("Password must contain at least 12 characters.")
            return

        if password != confirm_password:
            print("Passwords do not match.")
            return

        admin_role = db.query(Role).filter(Role.id == 1).first()

        if not admin_role:
            print("Administrator role not found.")
            return

        admin = User(
            email=email,
            password_hash=get_password_hash(password),
            is_active=True,
            role_id=admin_role.id,
        )

        db.add(admin)
        db.commit()

        print("Administrator account created successfully.")

    except Exception:
        db.rollback()
        print("Administrator creation failed. Check database configuration.")

    finally:
        db.close()


if __name__ == "__main__":
    create_admin()
