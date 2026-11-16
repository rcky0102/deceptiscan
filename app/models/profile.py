"""Model for the ``public.profiles`` table.

Supabase is the data store, so this is a thin domain object plus query
helpers rather than an ORM entity. Row level security and the profile trigger
in ``supabase/migrations/20261107070002_create_profiles.sql`` remain the
source of truth for authorization; validation here only gives early feedback.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from supabase import Client

from app.config.supabase import supabase
from app.services.text import FIELD_LIMITS, sanitize_text

__all__ = [
    "ROLES",
    "Profile",
    "ProfileError",
    "ProfileNotFoundError",
    "admin_contact",
    "admin_user_emails",
]

TABLE = "profiles"
ROLES = ("analyst", "admin")


def _db(client: Client | None) -> Client:
    """Return the caller's client or the shared server-side client."""
    return client or supabase


def admin_contact(*, client: Client | None = None) -> str | None:
    """Return the active administrator's contact number.

    Reads through the ``public.admin_contact()`` RPC
    (``supabase/migrations/20261114000005_admin_contact.sql``) so disabled
    accounts can be shown an appeal contact before they are signed in.
    """
    try:
        response = _db(client).rpc("admin_contact").execute()
    except Exception as exc:
        raise ProfileError("Administrator contact could not be loaded.") from exc

    rows = response.data or []
    if not rows:
        return None

    return rows[0].get("contact") or None


def admin_user_emails(*, client: Client | None = None) -> dict[str, str]:
    """Return an ``id -> email`` map for every auth user.

    Reads login emails from ``auth.users`` through the admin-only
    ``public.admin_user_emails()`` RPC
    (``supabase/migrations/20261114000001_admin_user_emails.sql``). The RPC
    returns no rows unless the caller is an active administrator.
    """
    try:
        response = _db(client).rpc("admin_user_emails").execute()
    except Exception as exc:
        raise ProfileError("User emails could not be loaded.") from exc

    return {
        str(row["user_id"]): row.get("email") or ""
        for row in (response.data or [])
        if row.get("user_id")
    }

# Columns a caller may change on an existing profile. ``id`` and ``created_at``
# are intentionally excluded.
WRITABLE_FIELDS = frozenset(
    {
        "role",
        "first_name",
        "middle_name",
        "last_name",
        "contact",
        "region",
        "province",
        "city",
        "barangay",
        "street_address",
        "avatar_url",
        "is_archived",
    }
)


class ProfileError(ValueError):
    """Raised when a profile fails validation or cannot be persisted."""

    def __init__(self, message: str, errors: dict[str, str] | None = None):
        super().__init__(message)
        self.errors = errors or {}


class ProfileNotFoundError(ProfileError):
    """Raised when an operation targets a profile that does not exist."""


class Profile:
    """A row in ``public.profiles``."""

    def __init__(
        self,
        *,
        first_name: str,
        last_name: str,
        contact: str,
        region: str,
        province: str,
        city: str,
        barangay: str,
        street_address: str,
        middle_name: str | None = None,
        avatar_url: str | None = None,
        role: str = "analyst",
        is_archived: bool = False,
        id: str | None = None,
        created_at: datetime | str | None = None,
    ):
        self.id = str(id) if id else None
        self.role = role
        self.first_name = first_name
        self.middle_name = middle_name
        self.avatar_url = avatar_url
        self.last_name = last_name
        self.contact = contact
        self.region = region
        self.province = province
        self.city = city
        self.barangay = barangay
        self.street_address = street_address
        self.is_archived = bool(is_archived)
        self.created_at = created_at

        self._normalize()

    # ------------------------------------------------------------------
    # Representation helpers
    # ------------------------------------------------------------------
    def _normalize(self) -> None:
        for field_name in (
            "first_name",
            "middle_name",
            "last_name",
            "contact",
            "region",
            "province",
            "city",
            "barangay",
            "street_address",
        ):
            value = getattr(self, field_name)
            if isinstance(value, str):
                value = sanitize_text(value, FIELD_LIMITS[field_name])
                setattr(self, field_name, value or None)

        if self.role:
            self.role = self.role.strip().lower()

        if isinstance(self.created_at, str):
            try:
                self.created_at = datetime.fromisoformat(
                    self.created_at.replace("Z", "+00:00")
                )
            except ValueError:
                pass

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "Profile":
        """Build a profile from a Supabase row."""
        return cls(
            id=str(row["id"]) if row.get("id") else None,
            role=row.get("role") or "analyst",
            first_name=row.get("first_name") or "",
            middle_name=row.get("middle_name"),
            avatar_url=row.get("avatar_url"),
            last_name=row.get("last_name") or "",
            contact=row.get("contact") or "",
            region=row.get("region") or "",
            province=row.get("province") or "",
            city=row.get("city") or "",
            barangay=row.get("barangay") or "",
            street_address=row.get("street_address") or "",
            is_archived=bool(row.get("is_archived", False)),
            created_at=row.get("created_at"),
        )

    def to_dict(
        self, *, include_id: bool = True, include_none: bool = False
    ) -> dict[str, Any]:
        """Serialize the profile for insert/update payloads."""
        payload: dict[str, Any] = {
            "role": self.role,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "contact": self.contact,
            "region": self.region,
            "province": self.province,
            "city": self.city,
            "barangay": self.barangay,
            "street_address": self.street_address,
            "is_archived": self.is_archived,
        }

        if include_none or self.middle_name is not None:
            payload["middle_name"] = self.middle_name

        if include_none or self.avatar_url is not None:
            payload["avatar_url"] = self.avatar_url

        if include_id and self.id:
            payload["id"] = self.id

        return payload

    @property
    def full_name(self) -> str:
        parts = (self.first_name, self.middle_name, self.last_name)
        return " ".join(part for part in parts if part)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin" and not self.is_archived

    @property
    def is_active(self) -> bool:
        return not self.is_archived

    def __repr__(self) -> str:
        return f"Profile(id={self.id!r}, role={self.role!r}, name={self.full_name!r})"

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    def validate(self) -> None:
        """Validate required fields and the role value."""
        errors: dict[str, str] = {}

        required = {
            "first_name": self.first_name,
            "last_name": self.last_name,
            "contact": self.contact,
            "region": self.region,
            "province": self.province,
            "city": self.city,
            "barangay": self.barangay,
            "street_address": self.street_address,
        }
        for field_name, value in required.items():
            if not value or not str(value).strip():
                errors[field_name] = "This field is required."
            elif len(str(value)) > FIELD_LIMITS[field_name]:
                errors[field_name] = (
                    f"Use at most {FIELD_LIMITS[field_name]} characters."
                )

        if self.role not in ROLES:
            errors["role"] = f"Role must be one of: {', '.join(ROLES)}."

        if errors:
            raise ProfileError("Profile validation failed.", errors)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    @classmethod
    def create(
        cls,
        *,
        first_name: str,
        last_name: str,
        contact: str,
        region: str,
        province: str,
        city: str,
        barangay: str,
        street_address: str,
        middle_name: str | None = None,
        role: str = "analyst",
        id: str | None = None,
        client: Client | None = None,
    ) -> "Profile":
        """Insert a new profile and return it.

        When ``id`` is omitted the database default (``auth.uid()``) is used.
        Pass a ``client`` that carries the end-user session to satisfy RLS, or
        leave it out to use the shared server-side client.
        """
        profile = cls(
            id=id,
            role=role,
            first_name=first_name,
            middle_name=middle_name,
            last_name=last_name,
            contact=contact,
            region=region,
            province=province,
            city=city,
            barangay=barangay,
            street_address=street_address,
        )
        profile.validate()

        response = (
            _db(client)
            .table(TABLE)
            .insert(profile.to_dict(include_none=False))
            .execute()
        )
        rows = response.data or []
        if not rows:
            raise ProfileError("Profile could not be created.")

        return cls.from_row(rows[0])

    @classmethod
    def get(
        cls, profile_id: str, *, client: Client | None = None
    ) -> "Profile | None":
        """Return a profile by id, or ``None`` when it does not exist."""
        response = (
            _db(client)
            .table(TABLE)
            .select("*")
            .eq("id", str(profile_id))
            .limit(1)
            .execute()
        )
        rows = response.data or []
        return cls.from_row(rows[0]) if rows else None

    @classmethod
    def list_all(
        cls,
        *,
        include_archived: bool = False,
        role: str | None = None,
        client: Client | None = None,
    ) -> list["Profile"]:
        """Return profiles, newest first."""
        query = _db(client).table(TABLE).select("*")

        if not include_archived:
            query = query.eq("is_archived", False)

        if role is not None:
            if role not in ROLES:
                raise ProfileError(
                    f"Role must be one of: {', '.join(ROLES)}."
                )
            query = query.eq("role", role)

        response = query.order("created_at", desc=True).execute()
        return [cls.from_row(row) for row in (response.data or [])]

    @classmethod
    def update(
        cls,
        profile_id: str,
        *,
        client: Client | None = None,
        **fields: Any,
    ) -> "Profile":
        """Update specific fields and return the refreshed profile."""
        unknown = set(fields) - WRITABLE_FIELDS
        if unknown:
            raise ProfileError(
                f"Unknown profile field(s): {', '.join(sorted(unknown))}."
            )
        if not fields:
            raise ProfileError("No fields were provided to update.")

        if "role" in fields:
            role = fields["role"]
            if isinstance(role, str):
                role = role.strip().lower()
            if role not in ROLES:
                raise ProfileError(
                    f"Role must be one of: {', '.join(ROLES)}."
                )
            fields["role"] = role

        payload: dict[str, Any] = {}
        for field_name, value in fields.items():
            if isinstance(value, str):
                value = value.strip() or None
                if value and field_name in FIELD_LIMITS:
                    value = sanitize_text(value, FIELD_LIMITS[field_name])
            payload[field_name] = value

        response = (
            _db(client)
            .table(TABLE)
            .update(payload)
            .eq("id", str(profile_id))
            .execute()
        )
        rows = response.data or []
        if not rows:
            raise ProfileNotFoundError(f"Profile {profile_id} was not found.")

        return cls.from_row(rows[0])

    def save(self, *, client: Client | None = None) -> "Profile":
        """Persist changes to an existing profile."""
        if not self.id:
            raise ProfileError(
                "Cannot save a profile without an id. Use Profile.create() to insert a new profile."
            )

        self._normalize()
        self.validate()

        response = (
            _db(client)
            .table(TABLE)
            .update(self.to_dict(include_id=False, include_none=True))
            .eq("id", self.id)
            .execute()
        )
        rows = response.data or []
        if not rows:
            raise ProfileNotFoundError(f"Profile {self.id} was not found.")

        saved = type(self).from_row(rows[0])
        self.__dict__.update(saved.__dict__)
        return self

    @classmethod
    def delete(cls, profile_id: str, *, client: Client | None = None) -> bool:
        """Hard-delete a profile. Prefer :meth:`archive` for normal removals."""
        response = (
            _db(client)
            .table(TABLE)
            .delete()
            .eq("id", str(profile_id))
            .execute()
        )
        return bool(response.data)

    # ------------------------------------------------------------------
    # Archive helpers
    # ------------------------------------------------------------------
    def archive(self, *, client: Client | None = None) -> "Profile":
        """Soft-delete this profile."""
        self.is_archived = True
        return self.save(client=client)

    def restore(self, *, client: Client | None = None) -> "Profile":
        """Restore a previously archived profile."""
        self.is_archived = False
        return self.save(client=client)
