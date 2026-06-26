"""Local file storage paths for user uploads (avatars, etc.)."""

from __future__ import annotations

from pathlib import Path

# backend/uploads — served read-only at /uploads via StaticFiles.
UPLOAD_DIR = Path(__file__).resolve().parent.parent / "uploads"
AVATAR_DIR = UPLOAD_DIR / "avatars"
