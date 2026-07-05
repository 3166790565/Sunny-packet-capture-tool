from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")


def host_from_url(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname or ""


def body_view(data: bytes | bytearray | None) -> dict[str, Any]:
    raw = bytes(data or b"")
    digest = hashlib.sha256(raw).hexdigest() if raw else ""
    view: dict[str, Any] = {
        "length": len(raw),
        "sha256": digest,
        "mode": "empty" if not raw else "text",
        "content": "",
    }
    if not raw:
        return view

    for encoding in ("utf-8", "gbk"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if "\x00" not in text:
            view.update({"mode": "text", "encoding": encoding, "content": text})
            return view

    view.update({"mode": "base64", "content": base64.b64encode(raw).decode("ascii")})
    return view


@dataclass(frozen=True)
class Packet:
    seq: int
    message_id: int
    pid: int = 0
    method: str = ""
    url: str = ""
    host: str = ""
    client_ip: str = ""
    request_time: str = ""
    response_time: str = ""
    error_time: str = ""
    error: str = ""
    request_proto: str = ""
    request_headers: str = ""
    request_cookies: str = ""
    request_body: bytes = b""
    request_body_is_raw: bool = False
    response_status_code: int = 0
    response_status: str = ""
    response_server_address: str = ""
    response_headers: str = ""
    response_body: bytes = b""

    def with_request(
        self,
        *,
        pid: int,
        method: str,
        url: str,
        client_ip: str,
        proto: str,
        headers: str,
        cookies: str,
        body: bytes,
        body_is_raw: bool,
        at: str,
    ) -> "Packet":
        return replace(
            self,
            pid=pid,
            method=method,
            url=url,
            host=host_from_url(url),
            client_ip=client_ip,
            request_time=self.request_time or at,
            request_proto=proto,
            request_headers=headers,
            request_cookies=cookies,
            request_body=bytes(body or b""),
            request_body_is_raw=body_is_raw,
        )

    def with_response(
        self,
        *,
        status_code: int,
        status: str,
        server_address: str,
        headers: str,
        body: bytes,
        at: str,
    ) -> "Packet":
        return replace(
            self,
            response_time=at,
            response_status_code=status_code,
            response_status=status,
            response_server_address=server_address,
            response_headers=headers,
            response_body=bytes(body or b""),
        )

    def with_error(self, *, error: str, at: str) -> "Packet":
        return replace(self, error=error, error_time=at)

    def duration_ms(self) -> int | None:
        if not self.request_time or not self.response_time:
            return None
        try:
            started = datetime.fromisoformat(self.request_time)
            finished = datetime.fromisoformat(self.response_time)
        except ValueError:
            return None
        return int((finished - started).total_seconds() * 1000)

    def request_body_view(self) -> dict[str, Any]:
        return body_view(self.request_body)

    def response_body_view(self) -> dict[str, Any]:
        return body_view(self.response_body)

    def matches_host_keyword(self, keyword: str) -> bool:
        value = keyword.strip().lower()
        if not value:
            return True
        return value in (self.host or "").lower() or value in (self.url or "").lower()


@dataclass(frozen=True)
class PacketSummary:
    seq: int
    method: str
    url: str
    status: str
    pid: int
    request_time: str


@dataclass(frozen=True)
class PacketUpdate:
    packet: Packet
    event: str
    received_at: str = field(default_factory=now_iso)