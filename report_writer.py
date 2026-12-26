"""Private, atomic JSON report output."""

import json
import os
import tempfile
from pathlib import Path


def write_report(destination, report):
    """Publish only a complete report, with owner-only access."""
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
            json.dump(report, stream, indent=2, default=str)
        os.replace(stream.name, path)
    except BaseException:
        Path(stream.name).unlink(missing_ok=True)
        raise
