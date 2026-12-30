"""Preset sample: path traversal via unvalidated file path join."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class DocumentContent:
    """Metadata and contents for a retrieved document."""

    requested_name: str
    content: str
    size_bytes: int


def read_document(base_dir: str, requested_name: str) -> DocumentContent:
    """Read a text document from ``base_dir`` by user-supplied filename.

    WARNING: Vulnerable to path traversal because ``requested_name`` is
    joined without canonicalization or checking that it remains inside
    ``base_dir``.
    """

    target_path = os.path.join(base_dir, requested_name)
    with open(target_path, encoding="utf-8") as handle:
        data = handle.read()
    return DocumentContent(
        requested_name=requested_name,
        content=data,
        size_bytes=len(data.encode("utf-8")),
    )


def build_download_headers(doc: DocumentContent) -> dict[str, str]:
    """Build basic HTTP-style headers describing the downloaded file."""

    filename = os.path.basename(doc.requested_name) or "document.txt"
    return {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Content-Length": str(doc.size_bytes),
    }
