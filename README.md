# SunnyNet HTTP/HTTPS 驱动抓包工具

这是基于当前 SunnyNet Python SDK 的 Windows GUI 抓包工具。

## 功能

- 输入进程名后用 SunnyNet 驱动模式抓包。
- 只处理 HTTP/HTTPS，忽略 UDP、原始 TCP、WebSocket 内容。
- 程序启动自动检查 SunnyNet HTTPS 根证书是否已安装，未安装时再引导安装/修复。
- 停止抓包后，可按域名关键词过滤并导出。
- 支持导出：
  - 单文件 Markdown
  - 单文件 TXT
  - 多文件 TXT，每条请求一个文件，文件名前缀保留顺序。

## 运行

必须使用管理员权限运行，否则证书安装或驱动加载可能失败。

```bash
python app.py
```

流程：

1. 打开软件后等待自动证书检查。
2. 如果提示未安装，点击“安装/修复证书”；如果只抓 HTTP，可以点击“只抓 HTTP”。
3. 输入进程名，例如 `chrome.exe`。
4. 点击“开始抓包”。
5. 操作目标程序。
6. 点击“停止抓包”。
7. 填写域名关键词和导出格式后导出。

## HTTPS 说明

驱动模式只负责把目标进程流量导入 SunnyNet。HTTPS 明文解析仍依赖 SunnyNet 根证书被系统和目标进程信任。

如果目标程序不信任系统证书，或做了证书锁定，安装证书后仍可能无法解密 HTTPS。这是目标程序的信任边界限制。

## 打包 exe

先安装打包依赖：

```bash
pip install -r requirements.txt
```

然后执行：

```bash
build.bat
```

产物：

```text
dist\SunnyCapture.exe
```

打包参数中包含 `--uac-admin`，运行 exe 时会请求管理员权限。

## 导出格式

每个包都会包含：

- `seq`：抓包顺序，越小越早。
- `request_time` / `response_time` / `duration_ms`。
- 请求：method、url、host、pid、headers、cookies、body。
- 响应：status、server_address、headers、body。
- body：文本可读时直接导出；二进制或无法安全解码时导出 base64、长度和 sha256。