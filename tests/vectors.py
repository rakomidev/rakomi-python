# SPDX-License-Identifier: MIT
"""Reads the shared conformance vectors (conformance/v1, synced from their source; never edited here)."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Optional

from rakomi import Response

DIR = Path(__file__).resolve().parent.parent / "conformance" / "v1"


def read(name: str) -> Any:
    return json.loads((DIR / name).read_text(encoding="utf-8"))


def form_of(body: Optional[str]) -> list[tuple[str, str]]:
    return urllib.parse.parse_qsl(body or "", keep_blank_values=True, strict_parsing=bool(body))


def as_response(scripted: Mapping[str, Any]) -> Response:
    body = scripted.get("body", "")
    return Response(
        scripted["status"], scripted.get("headers", {}), json.dumps(body) if isinstance(body, (dict, list)) else body
    )


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now
