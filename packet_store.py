from __future__ import annotations

from threading import Lock
from typing import Iterable

from packet_model import Packet, PacketSummary, PacketUpdate, now_iso


class PacketStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self._packets: dict[int, Packet] = {}
        self._order: list[int] = []
        self._next_seq = 1

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()
            self._order.clear()
            self._next_seq = 1

    def _get_or_create(self, message_id: int) -> Packet:
        packet = self._packets.get(message_id)
        if packet is not None:
            return packet
        packet = Packet(seq=self._next_seq, message_id=message_id)
        self._next_seq += 1
        self._packets[message_id] = packet
        self._order.append(message_id)
        return packet

    def record_request(
        self,
        *,
        message_id: int,
        pid: int,
        method: str,
        url: str,
        client_ip: str,
        proto: str,
        headers: str,
        cookies: str,
        body: bytes,
        body_is_raw: bool,
    ) -> PacketUpdate:
        with self._lock:
            packet = self._get_or_create(message_id).with_request(
                pid=pid,
                method=method,
                url=url,
                client_ip=client_ip,
                proto=proto,
                headers=headers,
                cookies=cookies,
                body=body,
                body_is_raw=body_is_raw,
                at=now_iso(),
            )
            self._packets[message_id] = packet
            return PacketUpdate(packet=packet, event="request")

    def record_response(
        self,
        *,
        message_id: int,
        status_code: int,
        status: str,
        server_address: str,
        headers: str,
        body: bytes,
    ) -> PacketUpdate | None:
        with self._lock:
            packet = self._packets.get(message_id)
            if packet is None or not packet.url:
                return None
            packet = packet.with_response(
                status_code=status_code,
                status=status,
                server_address=server_address,
                headers=headers,
                body=body,
                at=now_iso(),
            )
            self._packets[message_id] = packet
            return PacketUpdate(packet=packet, event="response")

    def record_error(self, *, message_id: int, error: str) -> PacketUpdate | None:
        with self._lock:
            packet = self._packets.get(message_id)
            if packet is None or not packet.url:
                return None
            packet = packet.with_error(error=error, at=now_iso())
            self._packets[message_id] = packet
            return PacketUpdate(packet=packet, event="error")

    def all(self) -> list[Packet]:
        with self._lock:
            return [self._packets[message_id] for message_id in self._order]

    def summaries(self) -> list[PacketSummary]:
        return [
            PacketSummary(
                seq=packet.seq,
                method=packet.method,
                url=packet.url,
                status=self._status_text(packet),
                pid=packet.pid,
                request_time=packet.request_time,
            )
            for packet in self.all()
        ]

    def filter_by_host_keyword(self, keyword: str) -> list[Packet]:
        return [packet for packet in self.all() if packet.matches_host_keyword(keyword)]

    def extend_from(self, packets: Iterable[Packet]) -> None:
        with self._lock:
            self._packets.clear()
            self._order.clear()
            self._next_seq = 1
            for packet in packets:
                self._packets[packet.message_id] = packet
                self._order.append(packet.message_id)
                self._next_seq = max(self._next_seq, packet.seq + 1)

    @staticmethod
    def _status_text(packet: Packet) -> str:
        if packet.error:
            return "ERROR"
        if packet.response_status_code:
            return str(packet.response_status_code)
        return "PENDING"