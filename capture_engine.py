from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import base64
import hashlib
import re
import subprocess
import tempfile

from SunnyNet.Event import HTTPEvent, TCPEvent, UDPEvent, WebSocketEvent
from SunnyNet.SunnyNet import SunnyNet

from packet_model import PacketUpdate
from packet_store import PacketStore

PacketListener = Callable[[PacketUpdate], None]
StatusListener = Callable[[str], None]


@dataclass(frozen=True)
class CertificateResult:
    ok: bool
    message: str


class CaptureEngine:
    def __init__(self, store: PacketStore, on_packet: PacketListener | None = None, on_status: StatusListener | None = None) -> None:
        self.store = store
        self.on_packet = on_packet or (lambda update: None)
        self.on_status = on_status or (lambda message: None)
        self._app: SunnyNet | None = None
        self._running = False
        self._process_name = ""
        self._raw_body_dir = Path(tempfile.gettempdir()) / "sunny_capture_raw"

    @property
    def running(self) -> bool:
        return self._running

    def check_certificate(self) -> CertificateResult:
        try:
            fingerprint = self._sunny_cert_sha1()
        except Exception as exc:
            return CertificateResult(False, f"证书检查失败：无法读取 SunnyNet 根证书（{exc}）")

        try:
            trusted = any(
                self._cert_store_contains(fingerprint, user_store=user_store)
                for user_store in (False, True)
            )
        except Exception as exc:
            return CertificateResult(False, f"证书检查失败：无法读取系统证书存储（{exc}）")

        if trusted:
            return CertificateResult(True, "SunnyNet 根证书已安装，可以抓取 HTTPS 明文。")
        return CertificateResult(False, "未检测到 SunnyNet 根证书。HTTPS 明文需要先安装/修复证书。")

    def install_certificate(self) -> CertificateResult:
        app = SunnyNet()
        try:
            ok = app.install_cert_to_system()
        except Exception as exc:
            return CertificateResult(False, f"证书安装失败：{exc}")
        finally:
            try:
                self._dispose_app(app)
            except Exception:
                pass
        if not ok:
            return CertificateResult(False, "证书安装未确认成功，请用管理员权限运行程序后重试。")

        checked = self.check_certificate()
        if checked.ok:
            return CertificateResult(True, "证书已安装并通过系统信任检查，可以抓取 HTTPS 明文。")
        return CertificateResult(False, f"证书安装后仍未通过检查：{checked.message}")

    def start(self, *, process_name: str, port: int, drive_mode: int) -> None:
        if self._running:
            raise RuntimeError("抓包已经在运行")
        normalized_process = process_name.strip()
        if not normalized_process:
            raise ValueError("请输入进程名，例如 chrome.exe")
        if port <= 0 or port > 65535:
            raise ValueError("端口必须在 1-65535 之间")

        app = SunnyNet()
        try:
            app.set_port(port)
            app.set_http_request_max_update_length(50 * 1024 * 1024)
            self._bind_callbacks(app)
            if not app.start():
                raise RuntimeError(app.error() or "SunnyNet 启动失败")
            if not app.open_drive(drive_mode):
                raise RuntimeError("加载驱动失败，请确认已用管理员权限运行")
            app.disable_tcp(True)
            app.disable_udp(True)
            app.process_cancel_all()
            app.process_add_name(normalized_process)
        except Exception:
            try:
                self._dispose_app(app)
            except Exception:
                pass
            raise

        self._app = app
        self._running = True
        self._process_name = normalized_process
        self.on_status(f"正在抓取进程：{normalized_process}")

    def _sunny_cert_sha1(self) -> str:
        app = SunnyNet()
        try:
            pem = app.export_cert()
        finally:
            try:
                self._dispose_app(app)
            except Exception:
                pass
        match = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S)
        if not match:
            raise ValueError("证书内容为空")
        der = base64.b64decode("".join(match.group(1).split()))
        return hashlib.sha1(der).hexdigest().upper()

    @staticmethod
    def _cert_store_contains(fingerprint: str, *, user_store: bool) -> bool:
        command = ["certutil"]
        if user_store:
            command.append("-user")
        command.extend(["-store", "root", "SunnyNet"])
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        output = f"{completed.stdout}\n{completed.stderr}"
        normalized = re.sub(r"[^0-9A-F]", "", output.upper())
        return fingerprint in normalized

    def _bind_callbacks(self, app: SunnyNet) -> None:
        def http_callback(conn):
            self._handle_http(conn)

        def tcp_callback(conn):
            return None

        def ws_callback(conn):
            return None

        def udp_callback(conn):
            return None

        def script_log_callback(message):
            self._script_log(message)

        def script_code_callback(code):
            return None

        app.set_callback(
            http_callback,
            tcp_callback,
            ws_callback,
            udp_callback,
            script_log_callback,
            script_code_callback,
        )

    @staticmethod
    def _dispose_app(app: SunnyNet) -> None:
        try:
            app.stop()
        finally:
            app.release()

    def stop(self) -> None:
        app = self._app
        self._app = None
        self._running = False
        self._process_name = ""
        if app is None:
            return
        try:
            app.process_cancel_all()
        finally:
            self._dispose_app(app)
        self.on_status("抓包已停止")

    def _handle_http(self, conn: HTTPEvent) -> None:
        try:
            event_type = conn.get_event_type()
            if event_type == conn.EVENT_TYPE_REQUEST:
                self._record_request(conn)
                return
            if event_type == conn.EVENT_TYPE_RESPONSE:
                self._record_response(conn)
                return
            if event_type == conn.EVENT_TYPE_ERROR:
                update = self.store.record_error(message_id=self._packet_id(conn), error=conn.get_error())
                if update is not None:
                    self.on_packet(update)
        except Exception as exc:
            self.on_status(f"抓包回调处理失败：{exc}")

    @staticmethod
    def _packet_id(conn: HTTPEvent) -> int:
        # ponytail: SunnyNet 的 MessageId 可能按回调变化；TheologyID 才是请求/响应共用的链路 ID。
        return conn.get_theology_id() or conn.get_message_id()

    def _record_request(self, conn: HTTPEvent) -> None:
        request = conn.get_request()
        body_is_raw = False
        body = b""
        try:
            body_is_raw = request.is_request_raw_body()
            if body_is_raw:
                body = self._read_raw_request_body(request, conn.get_message_id())
            else:
                body = request.body()
        except Exception as exc:
            body = self._failure_body("Request Body", exc)

        method = conn.get_method()
        url = conn.get_url().strip()
        if not url:
            return

        update = self.store.record_request(
            message_id=self._packet_id(conn),
            pid=conn.get_pid(),
            method=method,
            url=url,
            client_ip=conn.get_client_ip(),
            proto=self._safe_text(request.get_proto),
            headers=self._safe_text(request.get_headers),
            cookies=self._safe_text(request.get_cookies),
            body=body,
            body_is_raw=body_is_raw,
        )
        self.on_packet(update)

    def _record_response(self, conn: HTTPEvent) -> None:
        response = conn.get_response()
        update = self.store.record_response(
            message_id=self._packet_id(conn),
            status_code=self._safe_int(response.get_status_code),
            status=self._safe_text(response.status),
            server_address=self._safe_text(response.server_address),
            headers=self._safe_text(response.get_all_header),
            body=self._safe_bytes(response.body_auto, "Response Body"),
        )
        if update is not None:
            self.on_packet(update)

    def _read_raw_request_body(self, request: object, message_id: int) -> bytes:
        self._raw_body_dir.mkdir(parents=True, exist_ok=True)
        file_path = self._raw_body_dir / f"request_{message_id}.bin"
        try:
            save = getattr(request, "raw_request_data_to_file")
            if not save(str(file_path)) or not file_path.exists():
                return b""
            return file_path.read_bytes()
        finally:
            try:
                file_path.unlink(missing_ok=True)
            except Exception:
                pass

    @staticmethod
    def _safe_text(read: Callable[[], str]) -> str:
        try:
            return read() or ""
        except Exception as exc:
            return f"<读取失败: {exc}>"

    @staticmethod
    def _safe_int(read: Callable[[], int]) -> int:
        try:
            return int(read())
        except Exception:
            return 0

    @staticmethod
    def _safe_bytes(read: Callable[[], bytes], label: str = "Body") -> bytes:
        try:
            return bytes(read() or b"")
        except Exception as exc:
            return CaptureEngine._failure_body(label, exc)

    @staticmethod
    def _failure_body(label: str, exc: Exception) -> bytes:
        return f"<读取 {label} 失败: {exc}>".encode("utf-8", errors="replace")

    def _ignore_tcp(self, conn: TCPEvent) -> None:
        return None

    def _ignore_udp(self, conn: UDPEvent) -> None:
        return None

    def _ignore_ws(self, conn: WebSocketEvent) -> None:
        return None

    def _script_log(self, message: str) -> None:
        if message:
            self.on_status(message)

    def _script_code(self, code: str) -> None:
        return None