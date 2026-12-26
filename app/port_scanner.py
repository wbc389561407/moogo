#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — port_scanner.py
端口检测引擎：扫描监听端口 + 三层归属识别 + 可达性分级 + Web 探测

三层识别体系（参考 nasdash）：
  1. 飞牛应用：cmdline 路径匹配 /vol*/@appcenter/<appname>/ -> 读 manifest
  2. Docker 容器：cgroup 匹配 docker-<id>.scope -> docker-proxy cmdline 获取端口映射
  3. 系统服务：进程名映射表（smbd/nginx/sshd 等）

数据来源：读取 scanner_worker.py（root 进程）写入的 scanner_data.json。
手动触发扫描时写 scanner_trigger 文件，通知 root 进程重新采集。
"""

import subprocess
import os
import re
import time
import socket
import ipaddress
import urllib.request
import urllib.error
import json as _json

# 自身端口（导航页不导航到自己）
DIRECT_PORT = int(os.environ.get("NASNAV_PORT", "9800"))
import ssl
import glob
from concurrent.futures import ThreadPoolExecutor, as_completed

# ============================================================
# 特权采集数据读取 — 从 scanner_data.json 读取（root 进程写入）
# 手动触发扫描时写 scanner_trigger 文件通知 root 进程采集
# ============================================================
_data_dir = os.environ.get("TRIM_PKGVAR", "/vol1/@appdata/moogo")
SCANNER_DATA_FILE = os.path.join(_data_dir, "scanner_data.json")
TRIGGER_FILE = os.path.join(_data_dir, "scanner_trigger")

# 采集数据缓存（60 秒 TTL，基于文件 mtime 判断是否需要重新读）
_collected_cache = {"data": None, "ts": 0, "mtime": 0}
_COLLECT_TTL = 60

# trigger 等待超时（秒）
_TRIGGER_WAIT_TIMEOUT = 30
_TRIGGER_POLL_INTERVAL = 1


def _trigger_collection():
    """写 trigger 文件，通知 scanner_worker 重新采集数据。

    scanner_worker 轮询检测到该文件后执行采集，
    采集完成后删除 trigger 文件。
    """
    try:
        os.makedirs(os.path.dirname(TRIGGER_FILE), exist_ok=True)
        with open(TRIGGER_FILE, "w") as f:
            f.write(_json.dumps({"cmd": "collect", "ts": time.time()}))
        # trigger 文件设 0666，root 可读+删
        os.chmod(TRIGGER_FILE, 0o666)
    except Exception:
        pass


def _wait_for_data_update(old_mtime):
    """等待 scanner_data.json 文件更新（mtime 变化）。

    scanner_worker 采集完成后会原子写入新文件，mtime 会变。
    """
    deadline = time.time() + _TRIGGER_WAIT_TIMEOUT
    while time.time() < deadline:
        try:
            mtime = os.path.getmtime(SCANNER_DATA_FILE)
            if mtime > old_mtime:
                return True
        except OSError:
            pass
        time.sleep(_TRIGGER_POLL_INTERVAL)
    return False


def _get_collected_data(force=False):
    """读取 scanner_worker 写入的采集数据（带缓存）

    force=True 时：
      1. 记录当前文件 mtime
      2. 写 trigger 文件通知 root 进程重新采集
      3. 轮询等待文件更新（最多 30 秒）
      4. 读取新数据

    返回 dict:
      ports: 端口列表
      proc_data: PID -> {cmdline, cgroup}
      docker_containers: 容器列表
      docker_inspect: {ip_mapping, id_mapping}
      fnos_apps: 飞牛应用列表
    """
    if not force and _collected_cache["data"] is not None:
        age = time.time() - _collected_cache["ts"]
        if age < _COLLECT_TTL:
            return _collected_cache["data"]

    if force:
        # 记录旧 mtime，写 trigger，等待更新
        try:
            old_mtime = os.path.getmtime(SCANNER_DATA_FILE)
        except OSError:
            old_mtime = 0

        _trigger_collection()
        _wait_for_data_update(old_mtime)

    # 读取数据文件
    try:
        with open(SCANNER_DATA_FILE, "r", encoding="utf-8") as f:
            data = _json.load(f)
        _collected_cache["data"] = data
        _collected_cache["ts"] = time.time()
        return data
    except (FileNotFoundError, _json.JSONDecodeError, OSError):
        return {"error": "scanner data not available yet"}

# ============================================================
# 缓存：飞牛应用 manifest 缓存（30 秒有效）
# ============================================================
_fnos_apps_cache = {}
_fnos_apps_cache_time = 0
_FNOS_APPS_CACHE_TTL = 30


# ============================================================
# 1. 端口列表 — 从辅助进程获取（辅助进程以 root 调 ss -tunlp）
# ============================================================

def get_listening_ports():
    """获取所有监听的 TCP/UDP 端口（通过辅助进程采集）

    返回 list of dict:
      proto, addr, port, state, pid, process, local_addr
    """
    data = _get_collected_data()
    if not data or "error" in data:
        err_msg = data.get("error", "scanner unavailable") if data else "scanner unavailable"
        return [{"error": err_msg}]

    ports = data.get("ports", [])
    if not ports:
        return [{"error": "no ports data"}]

    return ports


def _parse_addr_port(local_addr):
    """解析 ss 输出的地址:端口格式

    支持:
      0.0.0.0:8080       → ("0.0.0.0", 8080)
      127.0.0.1:5432     → ("127.0.0.1", 5432)
      [::]:8080          → ("::", 8080)
      [::1]:5432         → ("::1", 5432)
      *:8384             → ("*", 8384)
      192.168.5.186:49152 → ("192.168.5.186", 49152)
    """
    # IPv6 格式 [::]:8080
    if local_addr.startswith("["):
        idx = local_addr.rfind("]")
        addr = local_addr[1:idx]
        port_part = local_addr[idx + 2:]  # 跳过 ]:
        try:
            return addr, int(port_part)
        except ValueError:
            return None, None

    # 普通格式 addr:port 或 *:port
    if ":" in local_addr:
        addr, port_str = local_addr.rsplit(":", 1)
        try:
            return addr, int(port_str)
        except ValueError:
            return None, None

    return None, None


# ============================================================
# 2. 飞牛应用识别
# ============================================================

def _scan_fnos_apps():
    """扫描飞牛应用 manifest（通过辅助进程采集 /var/apps/）"""
    global _fnos_apps_cache, _fnos_apps_cache_time

    now = time.time()
    if _fnos_apps_cache and (now - _fnos_apps_cache_time) < _FNOS_APPS_CACHE_TTL:
        return _fnos_apps_cache

    data = _get_collected_data()
    apps = {}
    if data and "error" not in data:
        apps = data.get("fnos_apps", {})

    _fnos_apps_cache = apps
    _fnos_apps_cache_time = now
    return apps


def _read_manifest(manifest_path, appname):
    """读取飞牛应用 manifest 文件"""
    try:
        with open(manifest_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        def extract(key):
            # 匹配 key = value 或 key="value"
            m = re.search(rf'^{key}\s*=\s*"?(.+?)"?\s*$', content, re.M)
            return m.group(1) if m else None

        display_name = extract("display_name")
        version = extract("version")
        service_port = extract("service_port")

        # display_name 可能是变量 ${common.display_name}，用映射表或 appname 兜底
        if not display_name or display_name.startswith("${"):
            display_name = _APPNAME_CN_MAP.get(appname, appname)

        # 图标路径
        icon_path = None
        for p in [f"/var/apps/{appname}/ICON.PNG",
                   f"/var/apps/{appname}/ICON_256.PNG"]:
            if os.path.exists(p):
                icon_path = p
                break

        return {
            "appname": appname,
            "display_name": display_name,
            "version": version or "",
            "service_port": service_port if service_port and not service_port.startswith("${") else None,
            "icon": icon_path,
        }
    except Exception:
        return None


def _find_app_by_service_port(port):
    """通过端口号反查飞牛应用

    遍历所有已安装飞牛应用的 manifest service_port 字段，
    如果某个应用声明了该端口作为 service_port，返回该应用信息。

    这解决了「运行时依赖」问题：例如 Octop 的进程可执行文件路径是
    /var/apps/python312/target/bin/python3.12，cmdline 路径匹配会
    误识别为 python312，但 octop-native 的 manifest 声明了 service_port=8089，
    通过端口反查可以正确归属。
    """
    if not port:
        return None

    apps = _scan_fnos_apps()
    for appname, info in apps.items():
        sp = info.get("service_port")
        if sp and str(sp) == str(port):
            return {
                "type": "fnos_app",
                "name": info["display_name"],
                "icon": info.get("icon"),
                "detail": f"飞牛应用 · {appname}",
                "appname": appname,
            }

    return None


def identify_fnos_app(pid, port=None):
    """通过 PID 反查飞牛应用

    策略（按优先级）：
    1. 端口反查：如果传入了 port，先检查是否有飞牛应用声明了该端口为 service_port。
       这能正确识别「运行时依赖」场景，例如 Octop 用 python3.12 运行，
       cmdline 路径指向 python312 目录，但 service_port=8089 属于 octop-native。
    2. cmdline 路径匹配：读 /proc/<pid>/cmdline，匹配 /vol*/@appcenter/<appname>/
       或 /usr/local/apps/@appcenter/<appname>/ 或 /var/apps/<appname>/
       匹配到的 appname 去 manifest 读取应用信息。
       注意：不跳过没有 service_port 的应用，因为很多飞牛应用（如 Lucky、moogo）
       没有在 manifest 中声明 service_port，但它们确实是飞牛应用且有图标。
       「运行时依赖」误匹配（如 python312）已由策略1的端口反查优先解决。
    """
    if not pid:
        return None

    # 策略1：端口反查（最高优先级）
    if port:
        app_by_port = _find_app_by_service_port(port)
        if app_by_port:
            return app_by_port

    try:
        cmdline = _read_proc_file(pid, "cmdline")
        if not cmdline:
            return None

        # 匹配路径中的 appname
        # 路径格式：/vol1/@appcenter/syncthing/server/syncthing
        #          /usr/local/apps/@appcenter/trim.media/trim-media
        #          /vol1/@appcenter/fnblackboard/server/fnblackboard
        #          /vol1/@appcenter/Lucky/bin/amd64/lucky
        patterns = [
            r'/vol\d+/@appcenter/([^/]+)/',
            r'/usr/local/apps/@appcenter/([^/]+)/',
            r'/var/apps/([^/]+)/',
        ]

        apps = _scan_fnos_apps()

        for pattern in patterns:
            m = re.search(pattern, cmdline)
            if m:
                appname = m.group(1)
                if appname in apps:
                    info = apps[appname]
                    return {
                        "type": "fnos_app",
                        "name": info["display_name"],
                        "icon": info.get("icon"),
                        "detail": f"飞牛应用 · {appname}",
                        "appname": appname,
                    }

    except Exception:
        pass

    return None


def _read_proc_file(pid, filename):
    """读取 /proc/<pid>/<filename>（通过辅助进程采集的 proc_data）"""
    if not pid:
        return None
    data = _get_collected_data()
    if not data or "error" in data:
        return None
    proc_data = data.get("proc_data", {})
    info = proc_data.get(str(pid))
    if not info:
        return None
    val = info.get(filename)
    if val is None:
        return None
    if filename == "cmdline":
        return val.strip() if val else ""
    return val.strip() if val else None


# ============================================================
# 3. Docker 容器识别
# ============================================================

def identify_docker_container(pid):
    """通过 PID 识别 Docker 容器

    策略：
    1. 读 /proc/<pid>/cgroup，匹配 docker-<container_id>.scope
    2. 用 docker inspect 获取容器名和镜像
    """
    if not pid:
        return None

    try:
        cgroup = _read_proc_file(pid, "cgroup")
        if not cgroup:
            return None

        # 匹配 docker-<container_id>.scope
        # 格式：0::/system.slice/docker-d0623f00e9bce630b567e7bb2744417d1e62b364642870ce667c419f7e82973e.scope
        m = re.search(r'docker-([a-f0-9]{64})\.scope', cgroup)
        if m:
            container_id = m.group(1)[:12]  # 短 ID
            return _get_docker_container_info(container_id)

    except Exception:
        pass

    return None


def _get_docker_container_info(container_id):
    """通过容器 ID 获取容器信息（从辅助进程采集的批量缓存中查找）"""
    # 从批量缓存中查找
    cid_mapping = _get_container_id_mapping()
    if container_id in cid_mapping:
        info = cid_mapping[container_id]
        return {
            "type": "docker",
            "name": info["name"],
            "icon": None,
            "detail": f"Docker 容器 · {info['image']}" if info.get("image") else "Docker 容器",
            "container_id": container_id,
            "image": info.get("image", ""),
            "status": info.get("status", ""),
        }

    # 缓存未命中，返回基本信息（不再直接调 docker inspect，避免特权操作）
    return {
        "type": "docker",
        "name": f"容器 {container_id}",
        "icon": None,
        "detail": f"Docker 容器 · {container_id}",
        "container_id": container_id,
        "image": "",
        "status": "",
    }


def identify_docker_proxy(pid):
    """识别 docker-proxy 进程并提取端口映射

    docker-proxy cmdline 格式:
      /usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 50086 -container-ip 172.20.0.2 -container-port 50086
    """
    if not pid:
        return None

    cmdline = _read_proc_file(pid, "cmdline")
    if not cmdline or "docker-proxy" not in cmdline:
        return None

    proto = re.search(r'-proto\s+(\w+)', cmdline)
    host_ip = re.search(r'-host-ip\s+([\d.]+)', cmdline)
    host_port = re.search(r'-host-port\s+(\d+)', cmdline)
    container_ip = re.search(r'-container-ip\s+([\d.]+)', cmdline)
    container_port = re.search(r'-container-port\s+(\d+)', cmdline)

    if host_port:
        # 尝试找到对应的容器
        container_info = None
        if container_ip:
            container_info = _find_container_by_ip(container_ip.group(1))

        return {
            "type": "docker_proxy",
            "name": container_info["name"] if container_info else f"Docker 端口 {host_port.group(1)}",
            "icon": None,
            "detail": f"Docker 映射 · {host_port.group(1)}→{container_port.group(1) if container_port else '?'}" +
                      (f" · {container_info['image']}" if container_info else ""),
            "proto": proto.group(1) if proto else "tcp",
            "host_ip": host_ip.group(1) if host_ip else "0.0.0.0",
            "host_port": int(host_port.group(1)),
            "container_ip": container_ip.group(1) if container_ip else None,
            "container_port": int(container_port.group(1)) if container_port else None,
        }

    return None


def _find_container_by_ip(ip):
    """通过容器 IP 找到容器（批量 inspect + 内存查找）"""
    if not ip:
        return None
    # 用批量缓存避免逐个 inspect
    mapping = _get_container_ip_mapping()
    return mapping.get(ip)


# 缓存：IP → 容器信息 + container_id → 容器信息（60 秒有效，避免扫描期间重复 docker inspect）
_container_ip_cache = {}
_container_id_cache = {}
_container_cache_time = 0
_CONTAINER_CACHE_TTL = 60


def _get_container_ip_mapping():
    """一次 docker inspect 拿全部容器信息，建立 IP→{name,image} 映射"""
    # 批量刷新（同时更新 IP 映射和 ID 映射）
    _refresh_container_cache()
    return _container_ip_cache


def _get_container_id_mapping():
    """获取 container_id → {name, image, status} 映射"""
    _refresh_container_cache()
    return _container_id_cache


def _refresh_container_cache():
    """从辅助进程获取 Docker 容器信息（批量 docker inspect）"""
    global _container_ip_cache, _container_id_cache, _container_cache_time

    now = time.time()
    if (_container_ip_cache or _container_id_cache) and (now - _container_cache_time) < _CONTAINER_CACHE_TTL:
        return

    data = _get_collected_data()
    ip_mapping = {}
    id_mapping = {}
    if data and "error" not in data:
        docker_inspect = data.get("docker_inspect", {})
        ip_mapping = docker_inspect.get("ip_mapping", {})
        id_mapping = docker_inspect.get("id_mapping", {})

    _container_ip_cache = ip_mapping
    _container_id_cache = id_mapping
    _container_cache_time = now


def get_docker_containers():
    """获取所有运行中的 Docker 容器及端口映射（通过辅助进程采集）"""
    data = _get_collected_data()
    if not data or "error" in data:
        return []
    return data.get("docker_containers", [])


# ============================================================
# 4. 系统服务识别
# ============================================================

# 飞牛应用 appname → 中文名映射表（manifest display_name 为变量时兜底）
_APPNAME_CN_MAP = {
    "trim.media":        "飞牛影视",
    "trim.music":        "飞牛音乐",
    "trim.photos":       "飞牛相册",
    "trim.file":         "飞牛文件管理",
    "trim.chat":         "飞牛聊天",
    "trim.download":     "飞牛下载",
    "trim.transmission": "飞牛下载",
    "trim.qbittorrent":  "飞牛下载",
    "trim.aria2":        "飞牛下载",
    "trim.sync":         "飞牛同步",
    "trim.docker":       "Docker 管理",
    "trim.monitor":      "系统监控",
    "trim.security":     "安全中心",
    "trim.network":      "网络工具",
    "trim.backup":       "备份恢复",
    "trim.user":         "用户管理",
    "trim.storage":      "存储管理",
    "trim.terminal":     "终端",
    "trim.ddns":         "DDNS",
    "trim.cert":         "证书管理",
    "trim.upnp":         "UPnP",
    "moogo":             "牛达导航",
    "syncthing":         "Syncthing",
    "jellyfin":          "Jellyfin",
    "emby":              "Emby",
    "plex":              "Plex",
    "navidrome":         "Navidrome",
    "qbittorrent":       "qBittorrent",
    "transmission":      "Transmission",
    "aria2":             "Aria2",
}

FNOS_SYSTEM_SERVICES = {
    "nginx":        {"name": "飞牛 Web 管理后台", "detail": "系统服务 · Nginx"},
    "sshd":         {"name": "SSH 远程登录", "detail": "系统服务 · OpenSSH"},
    "smbd":         {"name": "飞牛文件共享 (SMB)", "detail": "系统服务 · Samba"},
    "nmbd":         {"name": "飞牛 NetBIOS", "detail": "系统服务 · Samba"},
    "nfsd":         {"name": "飞牛 NFS 共享", "detail": "系统服务 · NFS"},
    "rpcbind":      {"name": "飞牛 RPC 服务", "detail": "系统服务 · RPC"},
    "dockerd":      {"name": "Docker 引擎", "detail": "系统服务 · Docker"},
    "docker-proxy": {"name": "Docker 端口代理", "detail": "系统服务 · docker-proxy"},
    "containerd":   {"name": "容器运行时", "detail": "系统服务 · containerd"},
    "postgres":     {"name": "PostgreSQL 数据库", "detail": "系统服务 · PostgreSQL"},
    "redis-server": {"name": "Redis 缓存", "detail": "系统服务 · Redis"},
    "avahi-daemon": {"name": "mDNS 服务发现", "detail": "系统服务 · Avahi"},
    "NetworkManager": {"name": "网络管理器", "detail": "系统服务 · NetworkManager"},
    "cron":         {"name": "定时任务", "detail": "系统服务 · Cron"},
    "systemd":      {"name": "系统管理器", "detail": "系统服务 · systemd"},
    "upnp_service": {"name": "UPnP 服务", "detail": "系统服务 · UPnP"},
    "pxy":          {"name": "飞牛代理服务", "detail": "系统服务 · Proxy"},
}


def identify_system_service(process_name, pid):
    """识别飞牛系统服务"""
    if not process_name:
        return None

    name_lower = process_name.lower()

    # docker-proxy 特殊处理
    if "docker-proxy" in name_lower:
        proxy_info = identify_docker_proxy(pid)
        if proxy_info:
            return proxy_info
        return {"type": "system", "name": "Docker 端口代理", "icon": None,
                "detail": "系统服务 · docker-proxy"}

    # 直接匹配已知服务
    for key, info in FNOS_SYSTEM_SERVICES.items():
        if key in name_lower:
            return {"type": "system", "name": info["name"], "icon": None,
                    "detail": info["detail"]}

    # 检查是否是内核线程
    if pid and pid <= 2:
        return {"type": "kernel", "name": "内核", "icon": None, "detail": "内核线程"}

    return None


# ============================================================
# 5. 归属识别 — 统一入口
# ============================================================

def identify_port_owner(pid, process_name, port=None):
    """三层识别端口归属

    返回 dict: type, name, icon, detail
    type: fnos_app / docker / docker_proxy / system / kernel / unknown
    """
    # 第一层：飞牛应用（传入 port 优先用 service_port 反查）
    fnos_app = identify_fnos_app(pid, port)
    if fnos_app:
        return fnos_app

    # 第二层：Docker 容器
    docker_container = identify_docker_container(pid)
    if docker_container:
        return docker_container

    # docker-proxy 特殊处理
    if process_name and "docker-proxy" in process_name.lower():
        proxy_info = identify_docker_proxy(pid)
        if proxy_info:
            return proxy_info

    # 第三层：系统服务
    sys_service = identify_system_service(process_name, pid)
    if sys_service:
        return sys_service

    # 兜底
    return {
        "type": "unknown",
        "name": process_name or "未知进程",
        "icon": None,
        "detail": f"PID {pid}" if pid else "",
    }


# ============================================================
# 6. 可达性分级
# ============================================================

def classify_reachability(addr, proto):
    """三级可达性分类

    返回: external(对外) / container(容器网) / local(仅本机)
    """
    if addr in ("0.0.0.0", "::", "*"):
        return "external"

    if addr in ("127.0.0.1", "::1", "localhost"):
        return "local"

    # Docker 网段
    try:
        ip = ipaddress.ip_address(addr)
        if ip.is_loopback:
            return "local"
        # Docker 桥接网络: 172.17.0.0/16 ~ 172.31.0.0/12
        if str(ip).startswith("172."):
            try:
                net = ipaddress.ip_network(f"{addr}/12", strict=False)
                if ip in net:
                    return "container"
            except Exception:
                pass
        if ip.is_private:
            return "external"  # 其他私有 IP 视为对外（局域网可达）
    except Exception:
        pass

    return "external"


# ============================================================
# 7. Web 端口探测
# ============================================================

def probe_web_port(addr, port):
    """探测端口是否提供 HTTP/HTTPS 服务

    同时尝试 HTTP 和 HTTPS，优先返回状态码 200 的结果。
    返回 dict: is_web, scheme, url, status, title
    """
    # 目标地址：对外用 NAS IP，本机用 127.0.0.1
    if addr in ("0.0.0.0", "::", "*"):
        target = "127.0.0.1"
    elif addr in ("127.0.0.1", "::1"):
        target = "127.0.0.1"
    else:
        target = addr

    # 同时探测 HTTP 和 HTTPS
    http_result = _try_http(target, port)
    https_result = _try_https(target, port)

    # 优先返回 200 的结果，HTTP 优先于 HTTPS
    if http_result and http_result.get("status") == 200:
        return http_result
    if https_result and https_result.get("status") == 200:
        return https_result

    # 都不是 200，但只要有 Web 响应就返回（is_web=True，status 非 200），
    # 由 get_nav_items() 根据状态码决定是否纳入导航
    if http_result and http_result["is_web"]:
        return http_result
    if https_result and https_result["is_web"]:
        return https_result

    return {"is_web": False}


def _try_http(target, port):
    """尝试 HTTP 连接（一次 GET 同时拿状态码和 title，省掉额外请求）"""
    url = f"http://{target}:{port}/"
    try:
        req = urllib.request.Request(url)
        resp = urllib.request.urlopen(req, timeout=2)
        title = _extract_title_from_data(resp.read(4096))
        return {
            "is_web": True, "scheme": "http", "url": url,
            "status": resp.status, "title": title,
        }
    except urllib.error.HTTPError as e:
        # 有 HTTP 响应 = 是 Web 端口，尝试从错误页提 title
        title = None
        try:
            title = _extract_title_from_data(e.read(4096))
        except Exception:
            pass
        return {
            "is_web": True, "scheme": "http", "url": url,
            "status": e.code, "title": title,
        }
    except Exception:
        return None


def _try_https(target, port):
    """尝试 HTTPS 连接（一次 GET 同时拿状态码和 title）"""
    url = f"https://{target}:{port}/"
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url)
        resp = urllib.request.urlopen(req, timeout=2, context=ctx)
        title = _extract_title_from_data(resp.read(4096))
        return {
            "is_web": True, "scheme": "https", "url": url,
            "status": resp.status, "title": title,
        }
    except urllib.error.HTTPError as e:
        title = None
        try:
            title = _extract_title_from_data(e.read(4096))
        except Exception:
            pass
        return {
            "is_web": True, "scheme": "https", "url": url,
            "status": e.code, "title": title,
        }
    except Exception:
        return None


def _extract_title_from_data(data):
    """从已读取的 HTML 字节中提取 <title>"""
    if not data:
        return None
    try:
        html = data.decode("utf-8", errors="ignore")
        m = re.search(r'<title[^>]*>(.*?)</title>', html, re.I | re.S)
        if m:
            return m.group(1).strip()[:80]
    except Exception:
        pass
    return None


# ============================================================
# 8b. 挂在飞牛主页端口下的飞牛应用（不单独监听端口）
# ============================================================

# 复用飞牛主页端口的飞牛应用：appname -> 页面路径
# 这些应用没有自己的监听端口，页面由飞牛主页（nginx 80/443）按路径转发，
# 仅靠端口扫描发现不了。
FNOS_PATH_APPS = {
    "trim.music": "/music",
}

# 本次扫描得到的飞牛主页卡片，供挂在它下面的飞牛应用复用地址（由 get_nav_items 填充）
_fnos_home = None


def _fnos_path_app_items():
    """已安装、且飞牛主页在线时，为挂在其端口下的飞牛应用生成卡片

    判断依据是「飞牛应用」列表里是否有该应用（root 采集进程读取 /var/apps/）；
    地址直接复用飞牛主页卡片的协议和端口，后面加上应用路径。不单独请求该路径。
    """
    items = []
    apps = _scan_fnos_apps()
    home = _fnos_home
    if not home or not home.get("url"):
        return items
    for appname, path in FNOS_PATH_APPS.items():
        info = apps.get(appname)
        if not info:
            continue
        items.append({
            "name": info.get("display_name") or _APPNAME_CN_MAP.get(appname, appname),
            "url": home["url"].rstrip("/") + path,
            "title": None,
            "icon": info.get("icon"),
            "port": home["port"],
            "ports": [home["port"]],
            "owner_type": "fnos_app",
            "detail": f"飞牛应用 · {appname}",
            "http_status": home.get("http_status", 200),
            "endpoints": [ep.rstrip("/") + path for ep in (home.get("endpoints") or [home["url"]])],
            "item_id": "svc_" + appname,
            "appname": appname,
        })
    return items


# ============================================================
# 8. 主扫描入口（带缓存）
# ============================================================

# 扫描结果缓存（60 秒有效，避免每次 /api/ports 请求都实时扫描）
_scan_cache = {"data": None, "ts": 0, "scanning": False}
_SCAN_CACHE_TTL = 60

# 扫描状态（供前端轮询）
_scan_status = {
    "scan_id": None,
    "status": "idle",        # idle / scanning / done / error
    "started_at": None,
    "finished_at": None,
    "error": None,
}


def scan_all_ports(force=False):
    """完整端口扫描：端口列表 + 归属识别 + 可达性 + Web 探测

    默认走缓存（60 秒 TTL），force=True 时强制重新扫描并刷新缓存。

    返回 dict:
      ports: 端口详情列表
      docker: Docker 容器列表
      fnos_apps: 飞牛应用列表
      summary: 统计信息
    """
    # 检查缓存
    if not force and _scan_cache["data"] is not None:
        age = time.time() - _scan_cache["ts"]
        if age < _SCAN_CACHE_TTL:
            return _scan_cache["data"]

    # 强制扫描时，先刷新辅助进程采集缓存（强制拉取最新端口/Docker/proc 数据）
    if force:
        _get_collected_data(force=True)

    data = _do_scan_all_ports()

    # 缓存结果（即使出错也缓存，避免短时间内反复扫描失败）
    _scan_cache["data"] = data
    _scan_cache["ts"] = time.time()

    return data


def get_cached_scan():
    """只读缓存，不主动触发扫描。

    缓存为空（服务刚启动还没扫过）时，同步触发一次扫描并写入缓存。
    后续调用都直接返回缓存。
    """
    if _scan_cache["data"] is not None:
        return _scan_cache["data"]
    # 缓存为空，触发一次扫描（走缓存逻辑，会写入缓存）
    return scan_all_ports()


def _do_scan_all_ports():
    """实际执行完整端口扫描"""
    ports = get_listening_ports()

    if len(ports) == 1 and "error" in ports[0]:
        return {"error": ports[0]["error"]}

    # 去重：同一端口的多个进程合并（如 nginx 多 worker）
    seen = {}
    results = []

    for p in ports:
        key = f"{p['proto']}:{p['addr']}:{p['port']}:{p.get('pid', 0)}"
        if key in seen:
            continue
        seen[key] = True

        owner = identify_port_owner(p.get("pid"), p.get("process"), p.get("port"))
        reach = classify_reachability(p["addr"], p["proto"])

        results.append({
            "proto": p["proto"],
            "addr": p["addr"],
            "port": p["port"],
            "state": p["state"],
            "pid": p.get("pid"),
            "process": p.get("process"),
            "local_addr": p["local_addr"],
            "owner": owner,
            "reachability": reach,
            "web": {"is_web": False},  # 占位，后面并行填充
        })

    # ===== Web 探测并行化 =====
    # 对所有 TCP + 对外端口进行 Web 探测（不再限制已知端口白名单）
    probe_tasks = []
    for i, r in enumerate(results):
        if r["proto"].startswith("tcp") and r["reachability"] == "external":
            probe_tasks.append((i, r["addr"], r["port"]))

    if probe_tasks:
        # 线程池并发探测，最多 16 个并发
        with ThreadPoolExecutor(max_workers=min(16, len(probe_tasks))) as executor:
            futures = {}
            for idx, addr, port in probe_tasks:
                future = executor.submit(probe_web_port, addr, port)
                futures[future] = idx

            for future in as_completed(futures):
                idx = futures[future]
                try:
                    web_info = future.result()
                    if web_info:
                        results[idx]["web"] = web_info
                except Exception:
                    pass  # 保持占位的 {"is_web": False}

    # 统计
    # web 统计与 get_nav_items() 使用相同过滤条件：
    # 仅 TCP + 对外 + is_web + 状态码 200 或 4XX（排除 404）+ 去重
    _web_seen_ports = set()
    _web_count = 0
    for r in results:
        if not r["proto"].startswith("tcp"):
            continue
        if r["reachability"] != "external":
            continue
        if not r["web"]["is_web"]:
            continue
        status = r["web"].get("status")
        if status is None or status == 404 or (status >= 500 and status < 600):
            continue
        if r["port"] in _web_seen_ports:
            continue
        _web_seen_ports.add(r["port"])
        _web_count += 1

    summary = {
        "total": len(results),
        "external": sum(1 for r in results if r["reachability"] == "external"),
        "container": sum(1 for r in results if r["reachability"] == "container"),
        "local": sum(1 for r in results if r["reachability"] == "local"),
        "web": _web_count,
        "fnos_app": sum(1 for r in results if r["owner"]["type"] == "fnos_app"),
        "docker": sum(1 for r in results if r["owner"]["type"] in ("docker", "docker_proxy")),
        "system": sum(1 for r in results if r["owner"]["type"] == "system"),
        "unknown": sum(1 for r in results if r["owner"]["type"] == "unknown"),
    }

    # 飞牛应用列表
    fnos_apps = list(_scan_fnos_apps().values())

    # Docker 容器列表
    docker_containers = get_docker_containers()

    return {
        "ports": results,
        "docker": docker_containers,
        "fnos_apps": fnos_apps,
        "summary": summary,
        "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def get_nav_items():
    """获取导航页数据：仅返回有 Web 服务的对外端口

    从端口检测缓存中读取，不独立触发扫描。
    缓存为空时由 get_cached_scan() 首次触发一次扫描。

    合并规则：
      - 同一飞牛应用（appname）的多个端口 → 合并为一张卡片，endpoints 含多个 URL
      - 飞牛系统服务（nginx 等 80/443 端口）→ 合并为"飞牛 fnOS"一张卡片

    返回 list of dict: name, url, title, icon, port, owner_type, detail, http_status, endpoints
    """
    data = get_cached_scan()
    if "error" in data:
        return []

    # 局域网 IP 只查一次，循环中复用
    nas_ip = _get_nas_ip()

    # 第一遍：收集所有有效的 Web 端口
    raw_items = []
    seen_ports = set()

    for p in data["ports"]:
        if not p["proto"].startswith("tcp"):
            continue
        if p["reachability"] != "external":
            continue
        if not p["web"]["is_web"]:
            continue
        # 纳入所有有 Web 响应的端口（200 + 4XX，排除 404）
        # 4XX 状态码（如 401/403）可能可以访问，只是需要验证
        # 404 表示该路径无内容，排除
        status = p["web"].get("status")
        if status is None or status == 404 or (status >= 500 and status < 600):
            continue
        if p["port"] in seen_ports:
            continue
        seen_ports.add(p["port"])

        owner = p["owner"]
        web = p["web"]

        # 导航名称优先级：飞牛应用名 > 网页标题 > 进程名 > 端口号
        name = owner["name"]
        if owner["type"] == "unknown" and web.get("title"):
            name = web["title"]
        elif owner["type"] == "system" and web.get("title"):
            name = web["title"]

        # URL 需要替换为 NAS 局域网 IP（不能用 127.0.0.1）
        url = web.get("url", "")
        if "127.0.0.1" in url and nas_ip:
            url = url.replace("127.0.0.1", nas_ip)

        raw_items.append({
            "name": name,
            "url": url,
            "title": web.get("title"),
            "icon": owner.get("icon"),
            "port": p["port"],
            "owner_type": owner["type"],
            "detail": owner.get("detail", ""),
            "http_status": web.get("status"),
            "appname": owner.get("appname"),  # 飞牛应用名（用于合并）
        })

    # 第二遍：合并同属一个飞牛应用的端口
    # 合并 key 优先级：appname（飞牛应用）> 系统服务合并组
    merge_groups = {}  # key -> { items: [], name, icon, detail, owner_type }

    for item in raw_items:
        # 确定合并 key
        merge_key = None

        if item["owner_type"] == "fnos_app" and item.get("appname"):
            # 同一飞牛应用的多个端口合并
            merge_key = f"fnos_app:{item['appname']}"
        elif item["owner_type"] == "system" and "nginx" in (item.get("detail") or "").lower():
            # 飞牛系统服务 nginx（80/443 等）合并为"飞牛 fnOS"
            merge_key = "fnos_system"

        if merge_key is None:
            # 不需要合并，直接作为独立导航项
            merge_groups[id(item)] = {
                "items": [item],
                "name": item["name"],
                "icon": item["icon"],
                "detail": item["detail"],
                "owner_type": item["owner_type"],
            }
        else:
            if merge_key not in merge_groups:
                # 确定合并组的显示名称
                if merge_key == "fnos_system":
                    group_name = "飞牛 fnOS"
                else:
                    group_name = item["name"]  # 用飞牛应用的 display_name

                merge_groups[merge_key] = {
                    "items": [],
                    "name": group_name,
                    "icon": item["icon"],
                    "detail": item["detail"],
                    "owner_type": item["owner_type"],
                }
            merge_groups[merge_key]["items"].append(item)

    # 第三遍：从合并组生成导航项
    nav_items = []
    for group in merge_groups.values():
        items = group["items"]
        # 按 HTTP 状态码排序：200 优先，然后 4XX
        items.sort(key=lambda x: (0 if x["http_status"] == 200 else 1, x["port"]))

        primary = items[0]
        endpoints = [it["url"] for it in items]

        # 所有端口的 title 合并去重
        titles = [it["title"] for it in items if it.get("title")]
        title = titles[0] if titles else None

        nav_items.append({
            "name": group["name"],
            "url": primary["url"],  # 主 URL（状态码最优的）
            "title": title,
            "icon": group["icon"],
            "port": primary["port"],  # 主端口
            "ports": [it["port"] for it in items],  # 所有端口
            "owner_type": group["owner_type"],
            "detail": group["detail"],
            "http_status": primary["http_status"],
            "endpoints": endpoints,  # 所有候选地址
        })

    # 按端口号排序输出
    nav_items.sort(key=lambda x: x["port"])
    # 挂在飞牛主页端口下的飞牛应用（如飞牛音乐）：复用飞牛主页卡片的地址
    global _fnos_home
    _fnos_home = next((it for it in nav_items if it.get("name") == "飞牛 fnOS"), None)
    return nav_items + _fnos_path_app_items()


def _get_nas_ip():
    """获取 NAS 的局域网 IP"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


# ============================================================
# 9. 端口扫描状态管理（供前端轮询）
# ============================================================
import threading as _threading

_scan_status_lock = _threading.Lock()


def get_scan_status():
    """获取当前端口扫描状态"""
    with _scan_status_lock:
        return dict(_scan_status)


def start_scan():
    """触发一次端口扫描（后台线程执行），立即返回 scan_id

    如果已经在扫描中，返回当前 scan_id 不重复触发。
    """
    with _scan_status_lock:
        if _scan_status["status"] == "scanning":
            return _scan_status["scan_id"]

        scan_id = f"portscan_{int(time.time())}"
        _scan_status.update({
            "scan_id": scan_id,
            "status": "scanning",
            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": None,
            "error": None,
        })

    def _do():
        try:
            scan_all_ports(force=True)
            with _scan_status_lock:
                _scan_status.update({
                    "status": "done",
                    "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                })
        except Exception as e:
            with _scan_status_lock:
                _scan_status.update({
                    "status": "error",
                    "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "error": str(e),
                })

    t = _threading.Thread(target=_do, daemon=True)
    t.start()
    return scan_id
