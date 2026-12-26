"""Private, atomic JSON report output."""

import json
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit


def report_url(url):
    """Keep the endpoint without storing userinfo, query data or fragments."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return parts._replace(
        netloc=parts.netloc.rsplit("@", 1)[-1], query="", fragment=""
    ).geturl()


def write_report(destination, report):
    """Publish only a complete report, with owner-only access."""
    # Path normalizes away trailing slashes and final "." components.
    if os.path.basename(destination) in ("", ".", ".."):
        raise ValueError("Report destination must include a filename")
    path = Path(destination)
    if path.is_symlink():
        raise OSError("Report destination must not be a symbolic link")
    if path.exists() and not path.is_file():
        raise OSError("Report destination must be a regular file")

    stream = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    )
    try:
        with stream:
            json.dump(report, stream, indent=2, default=str, allow_nan=False)
        os.replace(stream.name, path)
    except BaseException:
        Path(stream.name).unlink(missing_ok=True)
        raise
