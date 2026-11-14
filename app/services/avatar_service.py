"""Profile picture storage backed by Supabase Storage."""

from __future__ import annotations

from uuid import uuid4

from supabase import Client

from app.config.supabase import supabase
from app.models import Profile

__all__ = [
    "AVATAR_BUCKET",
    "MAX_AVATAR_BYTES",
    "AvatarError",
    "remove_avatar",
    "upload_avatar",
]

AVATAR_BUCKET = "avatars"
MAX_AVATAR_BYTES = 10 * 1024 * 1024
_PUBLIC_MARKER = f"/object/public/{AVATAR_BUCKET}/"

# (file signature, extension, MIME type) checked against the uploaded bytes.
_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"\xff\xd8\xff", "jpg", "image/jpeg"),
    (b"GIF87a", "gif", "image/gif"),
    (b"GIF89a", "gif", "image/gif"),
)


class AvatarError(ValueError):
    """Raised when a profile picture cannot be accepted or stored."""


def _storage(client: Client | None):
    return (client or supabase).storage.from_(AVATAR_BUCKET)


def _detect_type(data: bytes) -> tuple[str, str] | None:
    """Return ``(extension, mime)`` based on the file signature."""
    for signature, extension, mime in _SIGNATURES:
        if data.startswith(signature):
            return extension, mime

    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "image/webp"

    return None


def _path_from_url(url: str | None) -> str | None:
    """Extract the storage object path from a public avatar URL."""
    if not url:
        return None

    _, marker, path = str(url).partition(_PUBLIC_MARKER)
    if not marker or not path:
        return None

    return path.split("?", 1)[0].split("#", 1)[0]


def _delete_path(client: Client | None, path: str | None) -> None:
    """Best-effort removal of a stored avatar object."""
    if not path:
        return

    try:
        _storage(client).remove([path])
    except Exception:
        pass


def upload_avatar(client: Client | None, profile: Profile, upload) -> Profile:
    """Validate an uploaded image, store it, and point the profile at it."""
    if upload is None or not (upload.filename or "").strip():
        raise AvatarError("Choose an image to upload.")

    data = upload.read(MAX_AVATAR_BYTES + 1)
    if not data:
        raise AvatarError("The selected file is empty.")

    if len(data) > MAX_AVATAR_BYTES:
        raise AvatarError("Profile pictures must be 10 MB or smaller.")

    detected = _detect_type(data)
    if detected is None:
        raise AvatarError("Upload a PNG, JPG, WEBP, or GIF image.")

    extension, content_type = detected
    path = f"{profile.id}/{uuid4().hex}.{extension}"
    storage = _storage(client)

    try:
        storage.upload(
            path,
            data,
            {"content-type": content_type, "cache-control": "3600"},
        )
        url = storage.get_public_url(path)
    except Exception as exc:
        raise AvatarError(
            "Your profile picture could not be uploaded. Please try again."
        ) from exc

    try:
        updated = Profile.update(profile.id, client=client, avatar_url=url)
    except Exception as exc:
        _delete_path(client, path)
        raise AvatarError(
            "Your profile picture could not be saved. Please try again."
        ) from exc

    _delete_path(client, _path_from_url(profile.avatar_url))
    return updated


def remove_avatar(client: Client | None, profile: Profile) -> Profile:
    """Remove the stored profile picture and clear the profile field."""
    previous = _path_from_url(profile.avatar_url)

    try:
        updated = Profile.update(profile.id, client=client, avatar_url=None)
    except Exception as exc:
        raise AvatarError(
            "Your profile picture could not be removed. Please try again."
        ) from exc

    _delete_path(client, previous)
    return updated
