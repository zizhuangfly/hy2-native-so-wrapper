#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
# 必须在加载 Go 动态库前设置内存软上限，防止 256MB 小容器 OOM 崩溃
os.environ.setdefault("GOMEMLIMIT", "180MiB")
os.environ.setdefault("GOGC", "50")

import sys
import ssl
import re
import json
import time
import base64
import hashlib
import shutil
import signal
import ctypes
import threading
import urllib.request
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler

# ======================== 环境变量定义 ========================
HY2_PORT = os.environ.get('HY2_PORT') or os.environ.get('SERVER_PORT') or '25248'              # 必填：容器开放的直连 UDP/TCP 端口
UUID = os.environ.get('UUID', 'c4e478ad-369f-424f-b6bd-54d76f63bfd8') # 必填：Hy2 连接密码
SNI = os.environ.get('SNI', 'bing.com')                     # TLS 伪装域名
MASQUERADE = os.environ.get('MASQUERADE', 'https://bing.com') # 流量伪装目标站
PORT = int(os.environ.get('PORT', '3000'))                  # HTTP 订阅及伪装网页端口
SUB_PATH = os.environ.get('SUB_PATH', 'sub')                # 订阅访问路径，默认 /sub
NAME = os.environ.get('NAME', '')                           # 节点名称前缀
FILE_PATH = os.environ.get('FILE_PATH', '.cache')           # 临时运行目录
CHAT_ID = os.environ.get('CHAT_ID', '')                     # Telegram 推送 Chat ID（可选）
BOT_TOKEN = os.environ.get('BOT_TOKEN', '')                 # Telegram 机器人 Token（可选）
SHOW_LOG = os.environ.get('SHOW_LOG', 'true').lower() not in ('false', 'disable', 'no')
SO_SHA256 = os.environ.get('SO_SHA256', '').strip().lower() # 可选：校验动态库哈希值

# 默认动态库地址（请替换为你的 GitHub 仓库 Release 链接，或通过环境变量 SO_URL 传入）
DEFAULT_SO_URL = "https://github.com{arch}.so"
SO_URL = os.environ.get('SO_URL', DEFAULT_SO_URL)
# ==============================================================

ROOT = os.getcwd()
runtime_dir = os.path.join(ROOT, FILE_PATH)
sub_txt_path = os.path.join(runtime_dir, 'sub.txt')
subscribe_route = '/' + SUB_PATH.lstrip('/')


def log(*args, **kwargs):
    if SHOW_LOG:
        print(*args, **kwargs, flush=True)


def get_arch() -> str:
    machine = os.uname().machine.lower()
    if machine in ('arm64', 'aarch64'):
        return 'arm64'
    return 'amd64'


def sha256_file(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


def http_get_text(url: str, timeout: int = 5) -> str:
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode('utf-8').strip()


def cleanup_files(keep_sub: bool = True):
    keep = {'sub.txt', 'cert.pem', 'private.key'} if keep_sub else set()
    if os.path.exists(runtime_dir):
        for fname in os.listdir(runtime_dir):
            if fname in keep:
                continue
            fpath = os.path.join(runtime_dir, fname)
            try:
                if os.path.isdir(fpath):
                    shutil.rmtree(fpath)
                else:
                    os.unlink(fpath)
            except Exception:
                pass


def clear_console():
    os.system('clear' if os.name == 'posix' else 'cls')


def download_library(url: str, target: str, expected_sha256: str = '') -> str:
    if os.path.exists(target) and os.path.getsize(target) > 1024 * 1024:
        if not expected_sha256 or sha256_file(target) == expected_sha256:
            log(f"Using cached library: {target}")
            return target

    os.makedirs(runtime_dir, exist_ok=True)
    tmp = target + '.download'
    log(f"Downloading native library -> {target}")
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=180) as resp, open(tmp, 'wb') as f:
            while True:
                chunk = resp.read(8192)
                if not chunk:
                    break
                f.write(chunk)
        if expected_sha256 and sha256_file(tmp) != expected_sha256:
            raise RuntimeError("SHA-256 verification failed for downloaded library")
        os.replace(tmp, target)
        os.chmod(target, 0o755)
        return target
    except Exception:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except Exception:
                pass
        raise

def get_server_ip() -> str:
    for api in ('http://ip.sb', 'https://ipify.org'):
        try:
            ip = http_get_text(api, timeout=4)
            if ip and '.' in ip:
                return ip
        except Exception:
            pass
    try:
        ip6 = http_get_text('http://ip.sb', timeout=4)
        if ip6 and ':' in ip6:
            return f"[{ip6}]"
    except Exception:
        pass
    return "YOUR_SERVER_IP"


def get_meta_info() -> str:
    try:
        data = json.loads(http_get_text('https://ip.sb', timeout=4))
        if data.get('country_code') and data.get('isp'):
            return f"{data['country_code']}-{data['isp']}".replace(' ', '_')
    except Exception:
        pass
    try:
        data = json.loads(http_get_text('http://ip-api.com', timeout=4))
        if data.get('status') == 'success' and data.get('countryCode') and data.get('org'):
            return f"{data['countryCode']}-{data['org']}".replace(' ', '_')
    except Exception:
        pass
    return 'Hy2Node'

def get_cert_pin_sha256(cert_path: str) -> str:
    """读取 PEM 证书，转换为 DER 格式并计算冒号分隔的大写 SHA-256 指纹"""
    with open(cert_path, 'r', encoding='utf-8') as f:
        pem_data = f.read()
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_data)
    hex_str = hashlib.sha256(der_bytes).hexdigest().upper()
    return ':'.join(hex_str[i:i+2] for i in range(0, len(hex_str), 2))

def generate_link(cert_path: str) -> str:
    ip = get_server_ip()
    isp = get_meta_info()
    pin = get_cert_pin_sha256(cert_path)
    remark = urllib.parse.quote(f"{NAME}-{isp}" if NAME else isp)
    
    # 规范格式：自签证书搭配 insecure=1 与 pinSHA256 双重参数，兼容 Hysteria2 / Mihomo / sing-box / Xray
    link = f"hysteria2://{UUID}@{ip}:{HY2_PORT}/?sni={SNI}&insecure=1&pinSHA256={pin}&alpn=h3#{remark}"
    encoded = base64.b64encode(link.encode('utf-8')).decode('utf-8')

    os.makedirs(runtime_dir, exist_ok=True)
    with open(sub_txt_path, 'w', encoding='utf-8') as f:
        f.write(encoded)

    log('\033[32m' + link + '\033[0m')
    log('\033[35mLogs will be cleared in 45 seconds.\033[0m')
    return encoded


def send_telegram(encoded_sub: str):
    if not BOT_TOKEN or not CHAT_ID:
        return
    try:
        title = NAME if NAME else "Hy2-Bot"
        escaped_title = re.sub(r'([_*[\]()~`>#+=|{}.!-])', r'\\\1', title)
        text = f"*{escaped_title} 节点通知*\n`{encoded_sub}`"
        url = f"https://telegram.org{BOT_TOKEN}/sendMessage"
        payload = urllib.parse.urlencode({
            'chat_id': CHAT_ID,
            'text': text,
            'parse_mode': 'MarkdownV2'
        }).encode('utf-8')
        req = urllib.request.Request(url, data=payload, method='POST')
        with urllib.request.urlopen(req, timeout=20):
            log("Telegram notification sent.")
    except Exception as e:
        log(f"Telegram push failed: {e}")


class SubscriptionHandler(BaseHTTPRequestHandler):
    encoded_content = ""

    def do_GET(self):
        if self.path == subscribe_route:
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.end_headers()
            self.wfile.write(self.encoded_content.encode('utf-8'))
        elif self.path == '/':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(b'<html><body><h3>Bot is active and healthy.</h3></body></html>')
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'Not Found')

    def log_message(self, format, *args):
        pass


def start_http_server(encoded_sub: str, port: int) -> HTTPServer:
    SubscriptionHandler.encoded_content = encoded_sub
    server = HTTPServer(('0.0.0.0', port), SubscriptionHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    log(f"HTTP subscription service listening on port {port}")
    return server


def main():
    if not str(HY2_PORT).isdigit() or not (1 <= int(HY2_PORT) <= 65535):
        raise ValueError(f"Invalid HY2_PORT: {HY2_PORT}")

    os.makedirs(runtime_dir, exist_ok=True)
    cleanup_files(keep_sub=False)

    arch = get_arch()
    so_url = SO_URL.format(arch=arch)
    so_path = os.path.join(runtime_dir, 'libhy2.so')
    cert_path = os.path.join(runtime_dir, 'cert.pem')
    key_path = os.path.join(runtime_dir, 'private.key')
    conf_path = os.path.join(runtime_dir, 'config.yaml')

    # 1. 下载并加载动态库
    download_library(so_url, so_path, SO_SHA256)
    lib = ctypes.CDLL(so_path)
    lib.GenCert.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.GenCert.restype = ctypes.c_int
    lib.StartHy2.argtypes = [ctypes.c_char_p]
    lib.StartHy2.restype = ctypes.c_int
    lib.StopHy2.argtypes = []
    lib.StopHy2.restype = ctypes.c_int

    # 2. 生成自签证书
    if lib.GenCert(cert_path.encode('utf-8'), key_path.encode('utf-8')) != 0:
        raise RuntimeError("Failed to generate TLS certificate")

    # 3. 写入优化后的 Hysteria 2 配置
    yaml_cfg = f"""listen: :{HY2_PORT}

tls:
  cert: {cert_path}
  key: {key_path}

auth:
  type: password
  password: {UUID}

masquerade:
  type: proxy
  proxy:
    url: {MASQUERADE}
    rewriteHost: true

quic:
  initStreamReceiveWindow: 8388608
  maxStreamReceiveWindow: 8388608
  initConnReceiveWindow: 20971520
  maxConnReceiveWindow: 20971520
"""
    with open(conf_path, 'w', encoding='utf-8') as f:
        f.write(yaml_cfg)

    # 4. 注册优雅退出信号
    http_server = None

    def shutdown_handler(signum, frame):
        log("Shutting down gracefully...")
        try:
            lib.StopHy2()
        except Exception:
            pass
        if http_server:
            try:
                http_server.shutdown()
            except Exception:
                pass
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    # 5. 主进程内启动 Hy2（无任何子进程）
    ret = lib.StartHy2(conf_path.encode('utf-8'))
    if ret != 0:
        raise RuntimeError(f"StartHy2 failed with code {ret}")
    time.sleep(1)

    # 6. 生成订阅、启动订阅服务并推送 TG
    encoded_sub = generate_link(cert_path)
    try:
        http_server = start_http_server(encoded_sub, PORT)
    except Exception as e:
        log(f"HTTP server skipped (port {PORT} unavailable): {e}")

    send_telegram(encoded_sub)

    # 7. 45秒后阅后即焚清理磁盘敏感文件并清屏
    def delayed_burn():
        time.sleep(45)
        cleanup_files(keep_sub=True)
        clear_console()
        print("App is running", flush=True)

    threading.Thread(target=delayed_burn, daemon=True).start()

    # 8. 保持主进程常驻
    while True:
        time.sleep(3600)


if __name__ == '__main__':
    main()
