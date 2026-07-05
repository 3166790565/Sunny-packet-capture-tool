from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from packet_model import Packet, body_view

ExportFormat = Literal["markdown", "text", "multi"]


_BODY_SEPARATOR = "```"

_MARKDOWN_FORMAT_GUIDE = [
    "## 导出格式说明",
    "",
    "- `seq`：抓包顺序，越小越早。",
    "- `request_time` / `response_time` / `duration_ms`。",
    "- 请求：method、url、host、pid、headers、cookies、body。",
    "- 响应：status、server_address、headers、body。",
    "- body：文本可读时直接导出；二进制或无法安全解码时导出 base64、长度和 sha256。",
    "",
]

_TEXT_FORMAT_GUIDE = [
    "[format]",
    "seq: 抓包顺序，越小越早。",
    "request_time / response_time / duration_ms: 请求时间、响应时间、耗时。",
    "request: method、url、host、pid、headers、cookies、body。",
    "response: status、server_address、headers、body。",
    "body: 文本可读时直接导出；二进制或无法安全解码时导出 base64、长度和 sha256。",
    "",
]


def export_packets(packets: list[Packet], output_path: str | Path, export_format: ExportFormat) -> list[Path]:
    path = Path(output_path)
    if export_format == "multi":
        path.mkdir(parents=True, exist_ok=True)
        return _export_multi(packets, path)

    path.parent.mkdir(parents=True, exist_ok=True)
    content = _render_markdown(packets) if export_format == "markdown" else _render_text(packets)
    path.write_text(content, encoding="utf-8")
    return [path]


def _export_multi(packets: list[Packet], directory: Path) -> list[Path]:
    files: list[Path] = []
    used: set[str] = set()
    for packet in packets:
        name = _safe_file_name(packet)
        while name.lower() in used:
            name = f"{packet.seq:04d}_{len(used) + 1}_{_safe_url_part(packet.url)}.txt"
        used.add(name.lower())
        file_path = directory / name
        file_path.write_text(_render_text([packet], include_format_guide=False), encoding="utf-8")
        files.append(file_path)
    return files


def _safe_file_name(packet: Packet) -> str:
    return f"{packet.seq:04d}_{_safe_url_part(packet.url)}.txt"


def _safe_url_part(url: str) -> str:
    value = re.sub(r"^https?://", "", url.strip(), flags=re.I) or "unknown_url"
    value = re.sub(r"[<>:\"/\\|?*\x00-\x1f]+", "_", value)
    value = re.sub(r"_+", "_", value).strip(" ._")
    return (value or "unknown_url")[:160]


def _render_markdown(packets: list[Packet]) -> str:
    lines = [
        "# SunnyNet HTTP/HTTPS Capture Export",
        "",
        f"Total packets: {len(packets)}",
        "",
        "每个 Packet 保持抓包顺序；`seq` 越小越早。body 为 `text` 时直接阅读，为 `base64` 时表示二进制或无法安全解码。",
        "",
        *_MARKDOWN_FORMAT_GUIDE,
    ]
    for packet in packets:
        lines.extend(_render_packet_markdown(packet))
    return "\n".join(lines).rstrip() + "\n"


def _render_packet_markdown(packet: Packet) -> list[str]:
    duration = packet.duration_ms()
    lines = [
        f"## Packet {packet.seq}",
        "",
        "### Timeline",
        "",
        f"- seq: {packet.seq}",
        f"- message_id: {packet.message_id}",
        f"- request_time: {packet.request_time}",
        f"- response_time: {packet.response_time}",
        f"- duration_ms: {duration if duration is not None else ''}",
        f"- pid: {packet.pid}",
        f"- client_ip: {packet.client_ip}",
        f"- error_time: {packet.error_time}",
        f"- error: {packet.error}",
        "",
        "### Request",
        "",
        f"- method: {packet.method}",
        f"- url: {packet.url}",
        f"- host: {packet.host}",
        f"- proto: {packet.request_proto}",
        f"- raw_body: {packet.request_body_is_raw}",
        "",
        "#### Request Headers",
        "",
        _fenced(packet.request_headers),
        "",
        "#### Request Cookies",
        "",
        _fenced(packet.request_cookies),
        "",
        "#### Request Body",
        "",
        _body_block(packet.request_body),
        "",
        "### Response",
        "",
        f"- status_code: {packet.response_status_code}",
        f"- status: {packet.response_status}",
        f"- server_address: {packet.response_server_address}",
        "",
        "#### Response Headers",
        "",
        _fenced(packet.response_headers),
        "",
        "#### Response Body",
        "",
        _body_block(packet.response_body),
        "",
    ]
    return lines


def _render_text(packets: list[Packet], *, include_format_guide: bool = True) -> str:
    chunks = ["SunnyNet HTTP/HTTPS Capture Export", f"Total packets: {len(packets)}", ""]
    if include_format_guide:
        chunks.extend(_TEXT_FORMAT_GUIDE)
    for packet in packets:
        chunks.append(_render_packet_text(packet))
    return "\n".join(chunks).rstrip() + "\n"


def _render_packet_text(packet: Packet) -> str:
    duration = packet.duration_ms()
    return "\n".join(
        [
            "=" * 96,
            f"PACKET seq={packet.seq} message_id={packet.message_id}",
            "[timeline]",
            f"request_time: {packet.request_time}",
            f"response_time: {packet.response_time}",
            f"duration_ms: {duration if duration is not None else ''}",
            f"pid: {packet.pid}",
            f"client_ip: {packet.client_ip}",
            f"error_time: {packet.error_time}",
            f"error: {packet.error}",
            "",
            "[request]",
            f"method: {packet.method}",
            f"url: {packet.url}",
            f"host: {packet.host}",
            f"proto: {packet.request_proto}",
            f"raw_body: {packet.request_body_is_raw}",
            "headers:",
            packet.request_headers or "",
            "cookies:",
            packet.request_cookies or "",
            "body:",
            _plain_body_block(packet.request_body),
            "",
            "[response]",
            f"status_code: {packet.response_status_code}",
            f"status: {packet.response_status}",
            f"server_address: {packet.response_server_address}",
            "headers:",
            packet.response_headers or "",
            "body:",
            _plain_body_block(packet.response_body),
            "",
        ]
    )


def _body_block(data: bytes) -> str:
    view = body_view(data)
    header = f"mode={view['mode']} length={view['length']} sha256={view['sha256']}"
    return "\n".join([header, _fenced(str(view["content"]))])


def _plain_body_block(data: bytes) -> str:
    view = body_view(data)
    return "\n".join(
        [
            f"mode: {view['mode']}",
            f"length: {view['length']}",
            f"sha256: {view['sha256']}",
            "content:",
            str(view["content"]),
        ]
    )


def _fenced(content: str) -> str:
    safe = content.replace(_BODY_SEPARATOR, "` ` `")
    return f"```text\n{safe}\n```"