
"""
ThreatGuard AI - Secure Admin Account Creator

Run from the backend directory:
    python create_admin.py

Creates a separate administrator account without
changing existing registered user accounts.
"""

from getpass import getpass
from sqlalchemy import func

from app.database import SessionLocal
from app.models.user import User
from app.core.security import hash_password


ADMIN_USERNAME = "pcd2026"
ADMIN_EMAIL = "lina360@gmail.com"


def main():
    print("\n" + "=" * 55)
    print("       THREATGUARD AI - ADMIN ACCOUNT SETUP")
    print("=" * 55)

    print("\nAdmin account configuration:")
    print(f"Username : {ADMIN_USERNAME}")
    print(f"Email    : {ADMIN_EMAIL}")
    print("Role     : ADMIN")
    print("Plan     : PREMIUM")
    print("Status   : Active")

    db = SessionLocal()

    try:
        # Check whether this email is already registered.
        existing_user = (
            db.query(User)
            .filter(
                func.lower(User.email) == ADMIN_EMAIL.lower()
            )
            .first()
        )

        if existing_user:
            print("\n" + "-" * 55)
            print("ERROR: This email is already registered.")
            print("Existing account was NOT modified.")
            print("-" * 55)
            return

        # Read password securely without displaying it.
        print("\nCreate a strong administrator password.")
        print("Minimum length: 12 characters.")

        password = getpass(
            "\nEnter NEW admin password: "
        )

        confirm_password = getpass(
            "Confirm admin password: "
        )

        if password != confirm_password:
            print("\nERROR: Passwords do not match.")
            return

        if len(password) < 12:
            print(
                "\nERROR: Password must contain "
                "at least 12 characters."
            )
            return

        if password.strip() != password:
            print(
                "\nERROR: Password must not begin "
                "or end with spaces."
            )
            return

        # Require explicit confirmation.
        print("\n" + "-" * 55)
        print("ACCOUNT TO BE CREATED")
        print("-" * 55)

        print(f"Username : {ADMIN_USERNAME}")
        print(f"Email    : {ADMIN_EMAIL}")
        print("Role     : ADMIN")
        print("Plan     : PREMIUM")
        print("Status   : Active")

        confirmation = input(
            "\nType CREATE-ADMIN to confirm: "
        ).strip()

        if confirmation != "CREATE-ADMIN":
            print("\nAdmin creation cancelled.")
            return

        # Create a separate administrator account.
        admin_user = User(
            name=ADMIN_USERNAME,
            email=ADMIN_EMAIL,
            password_hash=hash_password(password),
            role="ADMIN",
            plan="PREMIUM",
            is_active=True,
        )

        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)

        print("\n" + "=" * 55)
        print("SUCCESS: ADMIN ACCOUNT CREATED!")
        print("=" * 55)

        print(f"Admin ID : {admin_user.id}")
        print(f"Username : {admin_user.name}")
        print(f"Email    : {admin_user.email}")
        print(f"Role     : {admin_user.role}")
        print(f"Plan     : {admin_user.plan}")
        print(f"Active   : {admin_user.is_active}")

        print("\nYour existing user accounts remain unchanged.")
        print("You can now log in using the admin email.")
        print("=" * 55)

    except Exception as error:
        db.rollback()

        print("\nERROR: Admin account creation failed.")
        print(
            f"Error type: {type(error).__name__}"
        )
        print("Check your database and User model.")

    finally:
        db.close()


if __name__ == "__main__":
    main()
