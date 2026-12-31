from typing import Any

from fastapi import HTTPException

from backend.auth.dependencies import (
    ROLE_ADMIN,
    ROLE_INVESTIGATOR,
    ROLE_USER,
    STAFF_ROLES,
    verify_registration_code,
)
from backend.auth.security import (
    hash_password,
    password_needs_rehash,
    verify_password,
)
from backend.core.db_utils import oracle_cursor, serialize_row


def _check_cross_table_uniqueness(
    cursor,
    username: str,
    email: str,
    exclude_table: str | None = None,
    exclude_id: int | None = None,
) -> None:
    """Prevent duplicate usernames or emails across USER_ACCOUNT and STAFF."""
    uname = username.strip().lower()
    mail = email.strip().lower()

    if exclude_table == "USER_ACCOUNT" and exclude_id is not None:
        cursor.execute(
            """
            SELECT 'username' FROM USER_ACCOUNT
            WHERE LOWER(USERNAME) = :uname AND USER_ID <> :eid
            UNION ALL
            SELECT 'email' FROM USER_ACCOUNT
            WHERE LOWER(EMAIL) = :mail AND USER_ID <> :eid
            """,
            {"uname": uname, "mail": mail, "eid": exclude_id},
        )
    else:
        cursor.execute(
            """
            SELECT 'username' FROM USER_ACCOUNT WHERE LOWER(USERNAME) = :uname
            UNION ALL
            SELECT 'email' FROM USER_ACCOUNT WHERE LOWER(EMAIL) = :mail
            """,
            {"uname": uname, "mail": mail},
        )

    hit = cursor.fetchone()
    if hit:
        field = "Username" if hit[0] == "username" else "Email address"
        raise HTTPException(
            status_code=409,
            detail=f"{field} is already registered. Please use a different value."
        )

    if exclude_table == "STAFF" and exclude_id is not None:
        cursor.execute(
            """
            SELECT 'username' FROM STAFF
            WHERE LOWER(USERNAME) = :uname AND STAFF_ID <> :eid
            UNION ALL
            SELECT 'email' FROM STAFF
            WHERE LOWER(EMAIL) = :mail AND STAFF_ID <> :eid
            """,
            {"uname": uname, "mail": mail, "eid": exclude_id},
        )
    else:
        cursor.execute(
            """
            SELECT 'username' FROM STAFF WHERE LOWER(USERNAME) = :uname
            UNION ALL
            SELECT 'email' FROM STAFF WHERE LOWER(EMAIL) = :mail
            """,
            {"uname": uname, "mail": mail},
        )

    hit = cursor.fetchone()
    if hit:
        field = "Username" if hit[0] == "username" else "Email address"
        raise HTTPException(
            status_code=409,
            detail=f"{field} is already registered. Please use a different value."
        )


def authenticate_account(
    login_identifier: str,
    password: str,
    expected_role: str | None = None,
) -> tuple[dict[str, Any] | None, str | None, int]:
    """
    Authenticate a user or staff account using Argon2id.
    Returns (account_dict, error_message, http_status).
    Never exposes password hashes.
    """
    cleaned = (login_identifier or "").strip().lower()
    if not cleaned or not password:
        return None, "Please enter both your username/email and password.", 400

    with oracle_cursor(commit=True) as (_, cursor):
        user_row = None
        staff_row = None

        if expected_role in (None, ROLE_USER):
            cursor.execute(
                """
                SELECT USER_ID, FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, ACCOUNT_STATUS
                FROM USER_ACCOUNT
                WHERE LOWER(USERNAME) = :login_val OR LOWER(EMAIL) = :login_val
                """,
                {"login_val": cleaned},
            )
            user_row = cursor.fetchone()

        if expected_role in (None, ROLE_INVESTIGATOR, ROLE_ADMIN):
            cursor.execute(
                """
                SELECT STAFF_ID, FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, STAFF_ROLE
                FROM STAFF
                WHERE LOWER(USERNAME) = :login_val OR LOWER(EMAIL) = :login_val
                """,
                {"login_val": cleaned},
            )
            staff_row = cursor.fetchone()

        if user_row and staff_row:
            return None, "Account identification conflict. Please contact the administrator.", 409

        if user_row:
            uid, full_name, uname, email, stored_hash, status = user_row
            if not stored_hash or not verify_password(password, stored_hash):
                return None, "Invalid username/email or password.", 401
            if status != "ACTIVE":
                return (
                    None,
                    f"Your account is currently {status.lower()}. Please contact the administrator.",
                    403,
                )
            if password_needs_rehash(stored_hash):
                cursor.execute(
                    "UPDATE USER_ACCOUNT SET PASSWORD_HASH = :h WHERE USER_ID = :id",
                    {"h": hash_password(password), "id": uid},
                )
            return {
                "id": int(uid),
                "username": uname or email,
                "full_name": full_name,
                "email": email,
                "role": ROLE_USER,
            }, None, 200

        if staff_row:
            sid, full_name, uname, email, stored_hash, staff_role = staff_row
            if expected_role and staff_role != expected_role:
                return (
                    None,
                    f"This login portal is restricted to {expected_role.title()} accounts.",
                    403,
                )
            if not stored_hash or not verify_password(password, stored_hash):
                return None, "Invalid username/email or password.", 401
            if password_needs_rehash(stored_hash):
                cursor.execute(
                    "UPDATE STAFF SET PASSWORD_HASH = :h WHERE STAFF_ID = :id",
                    {"h": hash_password(password), "id": sid},
                )
            return {
                "id": int(sid),
                "username": uname,
                "full_name": full_name,
                "email": email,
                "role": staff_role,
            }, None, 200

        return None, "Invalid username/email or password.", 401


def register_public_user(
    full_name: str,
    username: str,
    email: str,
    password: str,
    phone_number: str | None = None,
) -> dict[str, Any]:
    """Register a normal public USER account. Role is always forced to USER."""
    pw_hash = hash_password(password)
    with oracle_cursor(commit=True) as (_, cursor):
        _check_cross_table_uniqueness(cursor, username, email)
        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO USER_ACCOUNT
                (FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, PHONE_NUMBER, ACCOUNT_STATUS)
            VALUES
                (:full_name, :username, :email, :password_hash, :phone_number, 'ACTIVE')
            RETURNING USER_ID INTO :new_id
            """,
            {
                "full_name": full_name.strip(),
                "username": username.strip(),
                "email": str(email).strip().lower(),
                "password_hash": pw_hash,
                "phone_number": phone_number,
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])
        return {
            "user_id": new_id,
            "full_name": full_name.strip(),
            "username": username.strip(),
            "email": str(email).strip().lower(),
            "phone_number": phone_number,
            "account_status": "ACTIVE",
            "role": ROLE_USER,
        }


def register_staff_account(
    full_name: str,
    username: str,
    email: str,
    password: str,
    staff_role: str,
    registration_code: str,
    department: str | None = None,
    position: str | None = None,
) -> dict[str, Any]:
    """Register a restricted INVESTIGATOR or ADMIN account using its env invite code."""
    if staff_role not in (ROLE_INVESTIGATOR, ROLE_ADMIN):
        raise HTTPException(status_code=400, detail="Invalid staff role.")

    env_var = (
        "ADMIN_REGISTRATION_CODE"
        if staff_role == ROLE_ADMIN
        else "INVESTIGATOR_REGISTRATION_CODE"
    )
    if not verify_registration_code(registration_code, env_var):
        raise HTTPException(
            status_code=403,
            detail=f"Invalid or unconfigured {staff_role.title()} registration code."
        )

    pw_hash = hash_password(password)
    with oracle_cursor(commit=True) as (_, cursor):
        _check_cross_table_uniqueness(cursor, username, email)
        new_id_var = cursor.var(int)
        cursor.execute(
            """
            INSERT INTO STAFF
                (FULL_NAME, USERNAME, EMAIL, PASSWORD_HASH, STAFF_ROLE, DEPARTMENT, POSITION)
            VALUES
                (:full_name, :username, :email, :password_hash, :staff_role, :department, :position)
            RETURNING STAFF_ID INTO :new_id
            """,
            {
                "full_name": full_name.strip(),
                "username": username.strip(),
                "email": str(email).strip().lower(),
                "password_hash": pw_hash,
                "staff_role": staff_role,
                "department": department,
                "position": position,
                "new_id": new_id_var,
            },
        )
        new_id = int(new_id_var.getvalue()[0])
        return {
            "staff_id": new_id,
            "full_name": full_name.strip(),
            "username": username.strip(),
            "email": str(email).strip().lower(),
            "staff_role": staff_role,
            "department": department,
            "position": position,
            "role": staff_role,
        }


def get_own_profile(session_user: dict[str, Any]) -> dict[str, Any]:
    """Fetch the logged-in account's profile without PASSWORD_HASH."""
    with oracle_cursor() as (_, cursor):
        if session_user["role"] in STAFF_ROLES:
            cols = ["STAFF_ID", "FULL_NAME", "USERNAME", "EMAIL", "STAFF_ROLE", "DEPARTMENT", "POSITION"]
            cursor.execute(
                f"SELECT {', '.join(cols)} FROM STAFF WHERE STAFF_ID = :id",
                {"id": session_user["user_id"]},
            )
            row = cursor.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Staff profile not found.")
            data = serialize_row(cols, row)
            data["role"] = data["staff_role"]
            data["account_type"] = "STAFF"
            return data

        cols = [
            "USER_ID",
            "FULL_NAME",
            "USERNAME",
            "EMAIL",
            "PHONE_NUMBER",
            "ACCOUNT_STATUS",
            "CREATED_AT",
        ]
        cursor.execute(
            f"SELECT {', '.join(cols)} FROM USER_ACCOUNT WHERE USER_ID = :id",
            {"id": session_user["user_id"]},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User profile not found.")
        data = serialize_row(cols, row)
        data["role"] = ROLE_USER
        data["account_type"] = "USER"
        return data


def update_own_profile(
    session_user: dict[str, Any],
    full_name: str,
    username: str,
    email: str,
    phone_number: str | None = None,
    department: str | None = None,
    position: str | None = None,
) -> dict[str, Any]:
    """Update the currently logged-in user or staff member's own profile."""
    mail = str(email).strip().lower()
    uname = username.strip()
    fname = full_name.strip()

    with oracle_cursor(commit=True) as (_, cursor):
        if session_user["role"] in STAFF_ROLES:
            _check_cross_table_uniqueness(
                cursor, uname, mail, exclude_table="STAFF", exclude_id=session_user["user_id"]
            )
            cursor.execute(
                """
                UPDATE STAFF
                SET FULL_NAME = :fname,
                    USERNAME = :uname,
                    EMAIL = :mail,
                    DEPARTMENT = :dept,
                    POSITION = :pos
                WHERE STAFF_ID = :id
                """,
                {
                    "fname": fname,
                    "uname": uname,
                    "mail": mail,
                    "dept": department,
                    "pos": position,
                    "id": session_user["user_id"],
                },
            )
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Staff profile not found.")
        else:
            _check_cross_table_uniqueness(
                cursor, uname, mail, exclude_table="USER_ACCOUNT", exclude_id=session_user["user_id"]
            )
            cursor.execute(
                """
                UPDATE USER_ACCOUNT
                SET FULL_NAME = :fname,
                    USERNAME = :uname,
                    EMAIL = :mail,
                    PHONE_NUMBER = :phone
                WHERE USER_ID = :id
                """,
                {
                    "fname": fname,
                    "uname": uname,
                    "mail": mail,
                    "phone": phone_number,
                    "id": session_user["user_id"],
                },
            )
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="User profile not found.")

    return get_own_profile(session_user)


def change_own_password(
    session_user: dict[str, Any],
    current_password: str,
    new_password: str,
) -> dict[str, str]:
    """Verify current password and securely update to a new Argon2id hash."""
    if current_password == new_password:
        raise HTTPException(
            status_code=400,
            detail="New password must be different from your current password."
        )

    table = "STAFF" if session_user["role"] in STAFF_ROLES else "USER_ACCOUNT"
    pk = "STAFF_ID" if table == "STAFF" else "USER_ID"

    with oracle_cursor(commit=True) as (_, cursor):
        cursor.execute(
            f"SELECT PASSWORD_HASH FROM {table} WHERE {pk} = :id",
            {"id": session_user["user_id"]},
        )
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Account not found.")

        if not row[0] or not verify_password(current_password, row[0]):
            raise HTTPException(status_code=400, detail="Current password is incorrect.")

        cursor.execute(
            f"UPDATE {table} SET PASSWORD_HASH = :h WHERE {pk} = :id",
            {"h": hash_password(new_password), "id": session_user["user_id"]},
        )

    return {"message": "Password updated successfully."}
