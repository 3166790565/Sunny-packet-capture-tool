from __future__ import annotations

import ctypes
import queue
import threading
import time
import tkinter as tk
from ctypes import wintypes
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from capture_engine import CaptureEngine
from exporter import export_packets
from packet_model import PacketUpdate
from packet_store import PacketStore

APP_TITLE = "SunnyCapture · HTTP/HTTPS 驱动抓包"
SINGLE_INSTANCE_MUTEX_NAME = r"Local\SunnyCapture_HTTP_HTTPS_Driver_Capture"
ERROR_ALREADY_EXISTS = 183
SW_RESTORE = 9
_SINGLE_INSTANCE_MUTEX: int | None = None


def _activate_existing_window() -> bool:
    try:
        user32 = ctypes.windll.user32
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.ShowWindow.restype = wintypes.BOOL
        user32.BringWindowToTop.argtypes = [wintypes.HWND]
        user32.BringWindowToTop.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL

        for _ in range(15):
            hwnd = user32.FindWindowW(None, APP_TITLE)
            if hwnd:
                user32.ShowWindow(hwnd, SW_RESTORE)
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
                return True
            time.sleep(0.08)
    except Exception:
        return False
    return False


def _acquire_single_instance() -> bool:
    global _SINGLE_INSTANCE_MUTEX
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        kernel32.GetLastError.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        mutex = kernel32.CreateMutexW(None, False, SINGLE_INSTANCE_MUTEX_NAME)
        if not mutex:
            return True
        if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
            _activate_existing_window()
            kernel32.CloseHandle(mutex)
            return False
        _SINGLE_INSTANCE_MUTEX = mutex
        return True
    except Exception:
        return True


DRIVE_MODES = {
    "NFAPI（推荐，兼容代理）": 1,
    "Tun（虚拟网卡，可能与代理冲突）": 2,
    "Proxifier（仅配合 Proxifier 链路）": 0,
}

DRIVE_HELP = {
    "NFAPI（推荐，兼容代理）": "NFAPI：按进程接管，通常不改系统路由；与系统代理、浏览器代理、VPN/TUN 软件冲突更少，默认推荐。",
    "Tun（虚拟网卡，可能与代理冲突）": "Tun：通过虚拟网卡/路由接管流量，覆盖面更大；容易和代理、VPN、其它 TUN/TAP 软件冲突，且不能抓 127.0.0.1。",
    "Proxifier（仅配合 Proxifier 链路）": "Proxifier：不是通用驱动模式，只在你明确使用 Proxifier 转发链路时选择。",
}

EXPORT_FORMATS = {
    "单文件 Markdown（.md）": "markdown",
    "单文件 TXT（.txt）": "text",
    "多文件 TXT（每个 URL 一个文件）": "multi",
}

COLORS = {
    "bg": "#f6f8fb",
    "card": "#ffffff",
    "border": "#d7dde6",
    "field": "#ffffff",
    "field_hover": "#f8fafc",
    "field_disabled": "#eef2f7",
    "text": "#1f2937",
    "muted": "#64748b",
    "primary": "#3b6ea8",
    "primary_hover": "#315f92",
    "primary_disabled": "#a9b8ca",
    "button": "#f8fafc",
    "button_hover": "#eef4fb",
    "button_pressed": "#e4edf7",
    "button_disabled": "#f1f5f9",
    "success_bg": "#e8f5ee",
    "success_fg": "#2f6f4e",
    "warning_bg": "#fff4db",
    "warning_fg": "#8a5a12",
    "danger_bg": "#fdecec",
    "danger_fg": "#9f2d2d",
    "info_bg": "#eaf2fb",
    "info_fg": "#315f92",
}

CERT_BADGE_STYLES = {
    "checking": "InfoBadge.TLabel",
    "trusted": "SuccessBadge.TLabel",
    "missing": "WarningBadge.TLabel",
    "skipped": "WarningBadge.TLabel",
    "error": "DangerBadge.TLabel",
    "installing": "InfoBadge.TLabel",
}

CERT_BADGE_TEXT = {
    "checking": "检查中",
    "trusted": "已信任",
    "missing": "未安装",
    "skipped": "仅 HTTP",
    "error": "检查失败",
    "installing": "安装中",
}


class SunnyCaptureApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1180x780")
        self.root.minsize(1040, 680)

        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.store = PacketStore()
        self.engine = CaptureEngine(self.store, self._emit_packet, self._emit_status)
        self.certificate_ready = tk.BooleanVar(value=False)
        self.http_only_skip = tk.BooleanVar(value=False)
        self.cert_busy = False

        self.process_var = tk.StringVar(value="chrome.exe")
        self.port_var = tk.StringVar(value="2025")
        self.drive_mode_var = tk.StringVar(value="NFAPI（推荐，兼容代理）")
        self.driver_help_var = tk.StringVar(value=DRIVE_HELP[self.drive_mode_var.get()])
        self.keyword_var = tk.StringVar(value="")
        self.export_format_var = tk.StringVar(value=next(iter(EXPORT_FORMATS)))
        self.output_path_var = tk.StringVar(value=str(Path.cwd() / "exports" / "sunny_capture.md"))
        self.status_var = tk.StringVar(value="正在检查 SunnyNet 根证书。")
        self.cert_title_var = tk.StringVar(value="正在检查证书")
        self.cert_detail_var = tk.StringVar(value="启动后会自动验证系统是否已信任 SunnyNet 根证书。")
        self.capture_summary_var = tk.StringVar(value="目标进程：chrome.exe · 等待开始")

        self._configure_theme()
        self._use_windows_default_icon()
        self._build_ui()
        self.root.after(0, self._use_windows_default_icon)
        self._set_certificate_state(
            "checking",
            "正在检查证书",
            "正在读取系统 Root 证书存储；这是只读检查，不会自动安装证书。",
        )
        self._update_controls()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(120, self._drain_events)
        self.root.after(180, self._check_certificate)

    def _configure_theme(self) -> None:
        self.root.configure(bg=COLORS["bg"])
        self.style = ttk.Style(self.root)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass
        self.root.option_add("*TCombobox*Listbox.background", COLORS["field"])
        self.root.option_add("*TCombobox*Listbox.foreground", COLORS["text"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", COLORS["info_bg"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", COLORS["text"])

        self.style.configure("App.TFrame", background=COLORS["bg"])
        self.style.configure("Card.TFrame", background=COLORS["card"], relief="solid", borderwidth=1)
        self.style.configure("Surface.TFrame", background=COLORS["card"])
        self.style.configure("Hero.TLabel", background=COLORS["bg"], foreground=COLORS["text"], font=("Microsoft YaHei UI", 22, "bold"))
        self.style.configure("Subtitle.TLabel", background=COLORS["bg"], foreground=COLORS["muted"], font=("Microsoft YaHei UI", 10))
        self.style.configure("CardTitle.TLabel", background=COLORS["card"], foreground=COLORS["text"], font=("Microsoft YaHei UI", 13, "bold"))
        self.style.configure("Label.TLabel", background=COLORS["card"], foreground=COLORS["text"], font=("Microsoft YaHei UI", 9))
        self.style.configure("Muted.TLabel", background=COLORS["card"], foreground=COLORS["muted"], font=("Microsoft YaHei UI", 9))
        self.style.configure("Status.TLabel", background=COLORS["bg"], foreground=COLORS["muted"], font=("Microsoft YaHei UI", 9))
        self.style.configure(
            "Primary.TButton",
            font=("Microsoft YaHei UI", 10, "bold"),
            padding=(18, 8),
            foreground="#ffffff",
            background=COLORS["primary"],
            bordercolor=COLORS["primary"],
            lightcolor=COLORS["primary"],
            darkcolor=COLORS["primary"],
            focusthickness=0,
        )
        self.style.map(
            "Primary.TButton",
            background=[("disabled", COLORS["primary_disabled"]), ("pressed", COLORS["primary_hover"]), ("active", COLORS["primary_hover"])],
            bordercolor=[("disabled", COLORS["primary_disabled"]), ("active", COLORS["primary_hover"])],
            foreground=[("disabled", "#eef2f7"), ("!disabled", "#ffffff")],
        )
        self.style.configure(
            "Quiet.TButton",
            font=("Microsoft YaHei UI", 9),
            padding=(12, 7),
            foreground=COLORS["text"],
            background=COLORS["button"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["button"],
            darkcolor=COLORS["border"],
            focusthickness=0,
        )
        self.style.map(
            "Quiet.TButton",
            background=[("disabled", COLORS["button_disabled"]), ("pressed", COLORS["button_pressed"]), ("active", COLORS["button_hover"])],
            bordercolor=[("disabled", "#e2e8f0"), ("active", "#c7d2df")],
            foreground=[("disabled", "#94a3b8"), ("!disabled", COLORS["text"])],
        )
        self.style.configure(
            "TEntry",
            padding=7,
            fieldbackground=COLORS["field"],
            background=COLORS["field"],
            foreground=COLORS["text"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["field"],
            darkcolor=COLORS["border"],
            insertcolor=COLORS["text"],
        )
        self.style.map(
            "TEntry",
            fieldbackground=[("disabled", COLORS["field_disabled"]), ("readonly", COLORS["field_disabled"]), ("!disabled", COLORS["field"])],
            bordercolor=[("focus", COLORS["primary"]), ("!focus", COLORS["border"])],
            foreground=[("disabled", "#94a3b8"), ("!disabled", COLORS["text"])],
        )
        self.style.configure(
            "TCombobox",
            padding=7,
            foreground=COLORS["text"],
            background=COLORS["field"],
            fieldbackground=COLORS["field"],
            selectbackground=COLORS["field"],
            selectforeground=COLORS["text"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["field"],
            darkcolor=COLORS["border"],
            arrowcolor=COLORS["muted"],
        )
        self.style.map(
            "TCombobox",
            fieldbackground=[("readonly", COLORS["field"]), ("disabled", COLORS["field_disabled"])],
            background=[("active", COLORS["field_hover"]), ("readonly", COLORS["field"]), ("disabled", COLORS["field_disabled"])],
            selectbackground=[("readonly", COLORS["field"]), ("!disabled", COLORS["field"])],
            selectforeground=[("readonly", COLORS["text"]), ("!disabled", COLORS["text"])],
            foreground=[("disabled", "#94a3b8"), ("!disabled", COLORS["text"])],
            bordercolor=[("focus", COLORS["primary"]), ("active", "#c7d2df"), ("!focus", COLORS["border"])],
            arrowcolor=[("disabled", "#94a3b8"), ("active", COLORS["primary"]), ("!disabled", COLORS["muted"])],
        )
        self.style.configure("Treeview", rowheight=30, font=("Microsoft YaHei UI", 9), background="#ffffff", fieldbackground="#ffffff", foreground=COLORS["text"], borderwidth=0)
        self.style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"), foreground=COLORS["muted"], background="#eef2f7", padding=(8, 7), bordercolor=COLORS["border"])
        self.style.map("Treeview", background=[("selected", "#eaf2fb")], foreground=[("selected", COLORS["text"])])
        self.style.configure(
            "Clean.Vertical.TScrollbar",
            gripcount=0,
            width=12,
            arrowsize=11,
            background="#eef2f7",
            troughcolor="#f8fafc",
            bordercolor="#f8fafc",
            lightcolor="#eef2f7",
            darkcolor="#eef2f7",
            arrowcolor="#94a3b8",
            relief="flat",
        )
        self.style.map(
            "Clean.Vertical.TScrollbar",
            background=[("active", "#dbe5f0"), ("pressed", "#cbd8e6")],
            arrowcolor=[("active", COLORS["muted"]), ("!disabled", "#94a3b8")],
        )

        self._configure_badge_style("SuccessBadge.TLabel", COLORS["success_bg"], COLORS["success_fg"])
        self._configure_badge_style("WarningBadge.TLabel", COLORS["warning_bg"], COLORS["warning_fg"])
        self._configure_badge_style("DangerBadge.TLabel", COLORS["danger_bg"], COLORS["danger_fg"])
        self._configure_badge_style("InfoBadge.TLabel", COLORS["info_bg"], COLORS["info_fg"])

    def _configure_badge_style(self, name: str, background: str, foreground: str) -> None:
        self.style.configure(name, background=background, foreground=foreground, font=("Microsoft YaHei UI", 9, "bold"), padding=(10, 4))

    def _use_windows_default_icon(self) -> None:
        try:
            self.root.iconbitmap(default="")
        except Exception:
            pass
        try:
            import ctypes

            self.root.update_idletasks()
            hwnd = self.root.winfo_id()
            hicon = ctypes.windll.user32.LoadIconW(None, 32512)
            if not hwnd or not hicon:
                return
            ctypes.windll.user32.SendMessageW(hwnd, 0x0080, 0, hicon)
            ctypes.windll.user32.SendMessageW(hwnd, 0x0080, 1, hicon)
            ctypes.windll.user32.SetClassLongPtrW(hwnd, -14, hicon)
            ctypes.windll.user32.SetClassLongPtrW(hwnd, -34, hicon)
        except Exception:
            pass

    def _build_ui(self) -> None:
        shell = ttk.Frame(self.root, padding=(18, 16), style="App.TFrame")
        shell.pack(fill=tk.BOTH, expand=True)
        shell.columnconfigure(0, weight=1)
        shell.columnconfigure(1, weight=1)
        shell.rowconfigure(3, weight=1)

        self._build_header(shell)
        self._build_certificate_card(shell)
        self._build_capture_card(shell)
        self._build_export_card(shell)
        self._build_packet_table(shell)
        self._build_status_bar(shell)

    def _build_header(self, parent: ttk.Frame) -> None:
        frame = ttk.Frame(parent, style="App.TFrame")
        frame.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 14))
        frame.columnconfigure(0, weight=1)

        ttk.Label(frame, text="SunnyCapture", style="Hero.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            frame,
            text="按进程捕获 HTTP/HTTPS · 自动检查 HTTPS 根证书 · 一键导出 AI 友好文本",
            style="Subtitle.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(4, 0))

    def _build_certificate_card(self, parent: ttk.Frame) -> None:
        card = self._card(parent)
        card.grid(row=1, column=0, sticky="nsew", padx=(0, 8), pady=(0, 12))
        card.columnconfigure(0, weight=1)

        header = ttk.Frame(card, style="Surface.TFrame")
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="HTTPS 证书", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        self.cert_badge = ttk.Label(header, text="检查中", style="InfoBadge.TLabel", anchor=tk.CENTER)
        self.cert_badge.grid(row=0, column=1, sticky="e")

        ttk.Label(card, textvariable=self.cert_title_var, style="Label.TLabel").grid(row=1, column=0, sticky="w", pady=(16, 0))
        ttk.Label(card, textvariable=self.cert_detail_var, style="Muted.TLabel", wraplength=500, justify=tk.LEFT).grid(row=2, column=0, sticky="ew", pady=(6, 0))
        ttk.Label(
            card,
            text="证书只影响 HTTPS 明文；HTTP 抓包不依赖证书。目标程序如果证书锁定，仍可能无法解密。",
            style="Muted.TLabel",
            wraplength=500,
            justify=tk.LEFT,
        ).grid(row=3, column=0, sticky="ew", pady=(10, 0))

        actions = ttk.Frame(card, style="Surface.TFrame")
        actions.grid(row=4, column=0, sticky="w", pady=(18, 0))
        self.install_cert_button = ttk.Button(actions, text="安装/修复证书", command=self._install_certificate, style="Primary.TButton")
        self.install_cert_button.grid(row=0, column=0, sticky="w")
        self.skip_cert_button = ttk.Button(actions, text="只抓 HTTP", command=self._skip_certificate, style="Quiet.TButton")
        self.skip_cert_button.grid(row=0, column=1, sticky="w", padx=(10, 0))
        self.recheck_cert_button = ttk.Button(actions, text="重新检查", command=self._check_certificate, style="Quiet.TButton")
        self.recheck_cert_button.grid(row=0, column=2, sticky="w", padx=(10, 0))

    def _build_capture_card(self, parent: ttk.Frame) -> None:
        card = self._card(parent)
        card.grid(row=1, column=1, sticky="nsew", padx=(8, 0), pady=(0, 12))
        card.columnconfigure(1, weight=1)
        card.columnconfigure(3, weight=1)

        ttk.Label(card, text="抓包控制", style="CardTitle.TLabel").grid(row=0, column=0, columnspan=4, sticky="w")
        ttk.Label(card, textvariable=self.capture_summary_var, style="Muted.TLabel").grid(row=1, column=0, columnspan=4, sticky="w", pady=(8, 16))

        ttk.Label(card, text="进程名", style="Label.TLabel").grid(row=2, column=0, sticky="w")
        process_entry = ttk.Entry(card, textvariable=self.process_var)
        process_entry.grid(row=2, column=1, columnspan=3, sticky="ew", padx=(10, 0))

        ttk.Label(card, text="端口", style="Label.TLabel").grid(row=3, column=0, sticky="w", pady=(12, 0))
        ttk.Entry(card, textvariable=self.port_var, width=10).grid(row=3, column=1, sticky="w", padx=(10, 18), pady=(12, 0))

        ttk.Label(card, text="驱动模式", style="Label.TLabel").grid(row=3, column=2, sticky="w", pady=(12, 0))
        drive_combo = ttk.Combobox(card, textvariable=self.drive_mode_var, values=list(DRIVE_MODES), state="readonly", width=34)
        drive_combo.grid(
            row=3,
            column=3,
            sticky="ew",
            padx=(10, 0),
            pady=(12, 0),
        )
        drive_combo.bind("<<ComboboxSelected>>", lambda _event: self._update_driver_help())
        ttk.Label(card, textvariable=self.driver_help_var, style="Muted.TLabel", wraplength=500, justify=tk.LEFT).grid(
            row=4,
            column=0,
            columnspan=4,
            sticky="ew",
            pady=(10, 0),
        )

        actions = ttk.Frame(card, style="Surface.TFrame")
        actions.grid(row=5, column=0, columnspan=4, sticky="w", pady=(18, 0))
        self.start_button = ttk.Button(actions, text="开始抓包", command=self._start_capture, style="Primary.TButton")
        self.start_button.grid(row=0, column=0)
        self.stop_button = ttk.Button(actions, text="停止", command=self._stop_capture, style="Quiet.TButton")
        self.stop_button.grid(row=0, column=1, padx=(10, 0))
        self.clear_button = ttk.Button(actions, text="清空列表", command=self._clear_packets, style="Quiet.TButton")
        self.clear_button.grid(row=0, column=2, padx=(10, 0))

        self.process_var.trace_add("write", lambda *_args: self._refresh_capture_summary())
        self._refresh_capture_summary()

    def _build_export_card(self, parent: ttk.Frame) -> None:
        card = self._card(parent)
        card.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        card.columnconfigure(6, weight=1)

        ttk.Label(card, text="导出", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w", padx=(0, 18))

        ttk.Label(card, text="域名关键词", style="Label.TLabel").grid(row=0, column=1, sticky="w")
        ttk.Entry(card, textvariable=self.keyword_var, width=24).grid(row=0, column=2, sticky="w", padx=(8, 18))

        ttk.Label(card, text="格式", style="Label.TLabel").grid(row=0, column=3, sticky="w")
        self.export_format_combo = ttk.Combobox(
            card,
            textvariable=self.export_format_var,
            values=list(EXPORT_FORMATS),
            state="readonly",
            width=30,
        )
        self.export_format_combo.grid(row=0, column=4, sticky="w", padx=(8, 18))
        self.export_format_combo.bind("<<ComboboxSelected>>", lambda _event: self._suggest_output_path())

        ttk.Label(card, text="输出", style="Label.TLabel").grid(row=0, column=5, sticky="e")
        ttk.Entry(card, textvariable=self.output_path_var).grid(row=0, column=6, sticky="ew", padx=(8, 8))
        ttk.Button(card, text="选择", command=self._choose_output, style="Quiet.TButton").grid(row=0, column=7, padx=(0, 8))
        ttk.Button(card, text="导出", command=self._export_packets, style="Primary.TButton").grid(row=0, column=8)

    def _build_packet_table(self, parent: ttk.Frame) -> None:
        card = self._card(parent)
        card.grid(row=3, column=0, columnspan=2, sticky="nsew")
        card.rowconfigure(1, weight=1)
        card.columnconfigure(0, weight=1)

        header = ttk.Frame(card, style="Surface.TFrame")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="抓包列表", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(header, text="请求和响应会按 message_id 合并，seq 越小越早。", style="Muted.TLabel").grid(row=0, column=1, sticky="e")

        table_frame = ttk.Frame(card, style="Surface.TFrame")
        table_frame.grid(row=1, column=0, sticky="nsew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        columns = ("seq", "time", "pid", "method", "status", "url")
        self.packet_tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=18)
        headings = {
            "seq": ("顺序", 76),
            "time": ("时间", 190),
            "pid": ("PID", 80),
            "method": ("方法", 82),
            "status": ("状态", 92),
            "url": ("URL", 650),
        }
        for key, (title, width) in headings.items():
            self.packet_tree.heading(key, text=title)
            self.packet_tree.column(key, width=width, anchor=tk.W)

        self.packet_scrollbar = ttk.Scrollbar(
            table_frame,
            orient=tk.VERTICAL,
            command=self.packet_tree.yview,
            style="Clean.Vertical.TScrollbar",
        )
        self.packet_tree.configure(yscrollcommand=self._sync_packet_scrollbar)
        self.packet_tree.grid(row=0, column=0, sticky="nsew")
        self.packet_scrollbar.grid(row=0, column=1, sticky="ns")
        self.packet_scrollbar.grid_remove()

    def _sync_packet_scrollbar(self, first: str, last: str) -> None:
        self.packet_scrollbar.set(first, last)
        if float(first) <= 0.0 and float(last) >= 1.0:
            self.packet_scrollbar.grid_remove()
        else:
            self.packet_scrollbar.grid(row=0, column=1, sticky="ns")

    def _build_status_bar(self, parent: ttk.Frame) -> None:
        frame = ttk.Frame(parent, style="App.TFrame")
        frame.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        frame.columnconfigure(0, weight=1)
        ttk.Label(frame, textvariable=self.status_var, style="Status.TLabel", anchor=tk.W).grid(row=0, column=0, sticky="ew")

    def _card(self, parent: ttk.Frame) -> ttk.Frame:
        return ttk.Frame(parent, padding=18, style="Card.TFrame")

    def _check_certificate(self) -> None:
        if self.engine.running or self.cert_busy:
            return
        self.cert_busy = True
        self._set_certificate_state(
            "checking",
            "正在检查证书",
            "正在只读验证 SunnyNet 根证书是否存在于系统 Root 证书存储。",
        )
        self.status_var.set("正在检查 SunnyNet 根证书。")
        self._update_controls()
        self._run_background("cert_check", self.engine.check_certificate)

    def _install_certificate(self) -> None:
        if self.cert_busy:
            return
        self.cert_busy = True
        self._set_certificate_state("installing", "正在安装/修复证书", "请确认系统权限弹窗；完成后会自动再次验证证书信任状态。")
        self.status_var.set("正在安装/修复证书。")
        self._update_controls()
        self._run_background("cert", self.engine.install_certificate)

    def _skip_certificate(self) -> None:
        self.http_only_skip.set(True)
        self.certificate_ready.set(False)
        self.cert_busy = False
        self._set_certificate_state("skipped", "已选择只抓 HTTP", "开始抓包已启用；HTTPS 内容可能只能看到连接信息，无法保证明文。")
        self.status_var.set("已跳过证书。需要 HTTPS 明文时请先安装/修复证书。")
        self._update_controls()

    def _start_capture(self) -> None:
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showerror("端口错误", "端口必须是数字。")
            return

        process_name = self.process_var.get().strip()
        drive_mode = DRIVE_MODES[self.drive_mode_var.get()]
        self._run_background("start", lambda: self.engine.start(process_name=process_name, port=port, drive_mode=drive_mode))
        self.status_var.set("正在启动抓包。")
        self.start_button.configure(state=tk.DISABLED)

    def _stop_capture(self) -> None:
        self._run_background("stop", self.engine.stop)
        self.status_var.set("正在停止抓包。")
        self.stop_button.configure(state=tk.DISABLED)

    def _clear_packets(self) -> None:
        if self.engine.running:
            messagebox.showwarning("正在抓包", "请先停止抓包，再清空列表。")
            return
        self.store.clear()
        self.packet_tree.delete(*self.packet_tree.get_children())
        self.status_var.set("抓包列表已清空。")

    def _choose_output(self) -> None:
        export_format = EXPORT_FORMATS[self.export_format_var.get()]
        if export_format == "multi":
            directory = filedialog.askdirectory(title="选择多文件导出目录")
            if directory:
                self.output_path_var.set(directory)
            return

        suffix = ".md" if export_format == "markdown" else ".txt"
        file_path = filedialog.asksaveasfilename(
            title="选择导出文件",
            defaultextension=suffix,
            filetypes=[("Markdown", "*.md")] if suffix == ".md" else [("Text", "*.txt")],
        )
        if file_path:
            self.output_path_var.set(file_path)

    def _suggest_output_path(self) -> None:
        base = Path.cwd() / "exports"
        export_format = EXPORT_FORMATS[self.export_format_var.get()]
        if export_format == "multi":
            self.output_path_var.set(str(base / "packets"))
        elif export_format == "markdown":
            self.output_path_var.set(str(base / "sunny_capture.md"))
        else:
            self.output_path_var.set(str(base / "sunny_capture.txt"))

    def _export_packets(self) -> None:
        keyword = self.keyword_var.get()
        packets = self.store.filter_by_host_keyword(keyword)
        if not packets:
            messagebox.showinfo("没有可导出的抓包", "没有匹配当前域名关键词的抓包。")
            return

        export_format = EXPORT_FORMATS[self.export_format_var.get()]
        try:
            files = export_packets(packets, self.output_path_var.get(), export_format)  # type: ignore[arg-type]
        except Exception as exc:
            messagebox.showerror("导出失败", str(exc))
            return
        self.status_var.set(f"已导出 {len(packets)} 条抓包，生成 {len(files)} 个文件。")
        messagebox.showinfo("导出完成", "\n".join(str(path) for path in files[:20]))

    def _run_background(self, event_name: str, work: Any) -> None:
        def runner() -> None:
            try:
                result = work()
            except Exception as exc:
                self.events.put((f"{event_name}_error", exc))
                return
            self.events.put((f"{event_name}_done", result))

        threading.Thread(target=runner, daemon=True).start()

    def _emit_packet(self, update: PacketUpdate) -> None:
        self.events.put(("packet", update))

    def _emit_status(self, message: str) -> None:
        self.events.put(("status", message))

    def _drain_events(self) -> None:
        while True:
            try:
                event_name, payload = self.events.get_nowait()
            except queue.Empty:
                break
            self._handle_event(event_name, payload)
        self.root.after(120, self._drain_events)

    def _handle_event(self, event_name: str, payload: Any) -> None:
        if event_name == "packet":
            self._upsert_packet_row(payload.packet)
            return
        if event_name == "status":
            self.status_var.set(str(payload))
            return
        if event_name == "cert_check_done":
            self.cert_busy = False
            self.certificate_ready.set(bool(payload.ok))
            self.http_only_skip.set(False)
            if payload.ok:
                self._set_certificate_state("trusted", "证书已安装", payload.message)
            else:
                self._set_certificate_state("missing", "未检测到证书", payload.message)
            self.status_var.set(payload.message)
            self._update_controls()
            return
        if event_name == "cert_check_error":
            self.cert_busy = False
            self.certificate_ready.set(False)
            self._set_certificate_state("error", "证书检查失败", str(payload))
            self.status_var.set(f"证书检查失败：{payload}")
            self._update_controls()
            return
        if event_name == "cert_done":
            self.cert_busy = False
            self.certificate_ready.set(bool(payload.ok))
            if payload.ok:
                self.http_only_skip.set(False)
                self._set_certificate_state("trusted", "证书已安装", payload.message)
            else:
                self._set_certificate_state("missing", "证书未通过验证", payload.message)
            self.status_var.set(payload.message)
            self._update_controls()
            return
        if event_name == "cert_error":
            self.cert_busy = False
            self.certificate_ready.set(False)
            self._set_certificate_state("error", "证书安装失败", str(payload))
            self.status_var.set(f"证书安装失败：{payload}")
            self._update_controls()
            return
        if event_name == "start_done":
            self.status_var.set("抓包已启动。")
            self._refresh_capture_summary()
            self._update_controls()
            return
        if event_name == "start_error":
            self.status_var.set(f"启动失败：{payload}")
            messagebox.showerror("启动失败", str(payload))
            self._update_controls()
            return
        if event_name == "stop_done":
            self.status_var.set("抓包已停止，可以导出。")
            self._refresh_capture_summary()
            self._update_controls()
            return
        if event_name == "stop_error":
            self.status_var.set(f"停止失败：{payload}")
            messagebox.showerror("停止失败", str(payload))
            self._update_controls()

    def _set_certificate_state(self, state: str, title: str, detail: str) -> None:
        self.cert_title_var.set(title)
        self.cert_detail_var.set(detail)
        self.cert_badge.configure(text=CERT_BADGE_TEXT.get(state, state), style=CERT_BADGE_STYLES.get(state, "InfoBadge.TLabel"))

    def _refresh_capture_summary(self) -> None:
        process_name = self.process_var.get().strip() or "未填写进程名"
        status = "正在运行" if self.engine.running else "等待开始"
        self.capture_summary_var.set(f"目标进程：{process_name} · {status}")

    def _update_driver_help(self) -> None:
        self.driver_help_var.set(DRIVE_HELP.get(self.drive_mode_var.get(), ""))

    def _upsert_packet_row(self, packet: Any) -> None:
        item_id = str(packet.message_id)
        status = "ERROR" if packet.error else str(packet.response_status_code or "PENDING")
        values = (packet.seq, packet.request_time, packet.pid, packet.method, status, packet.url)
        if self.packet_tree.exists(item_id):
            self.packet_tree.item(item_id, values=values)
        else:
            self.packet_tree.insert("", tk.END, iid=item_id, values=values)
            self.packet_tree.see(item_id)

    def _update_controls(self) -> None:
        can_start = (self.certificate_ready.get() or self.http_only_skip.get()) and not self.engine.running and not self.cert_busy
        cert_actions_enabled = not self.engine.running and not self.cert_busy
        self.start_button.configure(state=tk.NORMAL if can_start else tk.DISABLED)
        self.stop_button.configure(state=tk.NORMAL if self.engine.running else tk.DISABLED)
        self.clear_button.configure(state=tk.DISABLED if self.engine.running else tk.NORMAL)
        self.install_cert_button.configure(state=tk.NORMAL if cert_actions_enabled else tk.DISABLED)
        self.skip_cert_button.configure(state=tk.NORMAL if cert_actions_enabled else tk.DISABLED)
        self.recheck_cert_button.configure(state=tk.NORMAL if cert_actions_enabled else tk.DISABLED)
        self._refresh_capture_summary()

    def _on_close(self) -> None:
        if self.engine.running:
            if not messagebox.askyesno("退出", "抓包仍在运行，是否停止并退出？"):
                return
            try:
                self.engine.stop()
            except Exception as exc:
                messagebox.showerror("停止失败", str(exc))
                return
        self.root.destroy()


def main() -> None:
    if not _acquire_single_instance():
        return
    root = tk.Tk()
    SunnyCaptureApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()