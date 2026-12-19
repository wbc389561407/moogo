#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nasnav — port_scanner.py
端口检测引擎：扫描监听端口 + 三层归属识别 + 可达性分级 + Web 探测

三层识别体系（参考 nasdash）：
  1. 飞牛应用：cmdline 路径匹配 /vol*/@appcenter/<appname>/ → 读 manifest
  2. Docker 容器：cgroup 匹配 docker-<id>.scope → docker-proxy cmdline 获取端口映射
  3. 系统服务：进程名映射表（smbd/nginx/sshd 等）
"""

import subprocess
import os
import re
import time
import socket
import ipaddress
import urllib.request
import urllib.error

# 自身端口（导航页不导航到自己）
DIRECT_PORT = int(os.environ.get("NASNAV_PORT", "9800"))
import ssl
import glob
import json as _json
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache

# ============================================================
# 缓存：飞牛应用 manifest 缓存（30 秒有效）
# ============================================================
_fnos_apps_cache = {}
_fnos_apps_cache_time = 0
_FNOS_APPS_CACHE_TTL = 30


# ============================================================
# 1. 端口扫描 — ss -tunlp 解析
# ============================================================

def get_listening_ports():
    """获取所有监听的 TCP/UDP 端口

    返回 list of dict:
      proto, addr, port, state, pid, process, local_addr
    """
    try:
        result = subprocess.run(
            ["ss", "-tunlp"],
            capture_output=True, text=True, timeout=5
        )
    except Exception as e:
        return [{"error": str(e)}]

    ports = []
    lines = result.stdout.strip().split("\n")

    for line in lines[1:]:  # 跳过表头
        parts = line.split()
        if len(parts) < 6:
            continue

        proto = parts[0]             # tcp / udp / tcp6 / udp6
        # recv_q = parts[1]
        # send_q = parts[2]
        local_addr = parts[4]        # 0.0.0.0:8080 或 [::]:8080 或 127.0.0.1:8080
        # peer_addr = parts[5]

        # 解析地址和端口
        addr, port = _parse_addr_port(local_addr)
        if port is None:
            continue

        # 提取 PID 和进程名
        # ss -p 格式: users:(("process_name",pid=1234,fd=5))
        # 同一端口可能有多个进程
        detail = " ".join(parts[5:]) if len(parts) > 5 else ""
        # 从第 6 列开始合并（因为 Peer Address 后面才是 Process 列）
        detail = " ".join(parts[5:])  # 包含 Peer Address:Port 和 Process
        # 实际 Process 在最后一个 users:(...) 中
        users_match = re.findall(
            r'users:\(\("([^"]+)",pid=(\d+),fd=(\d+)\)', detail
        )

        state = "LISTEN" if proto.startswith("tcp") else "UNCONN"

        if users_match:
            for proc_name, pid_str, fd in users_match:
                ports.append({
                    "proto": proto,
                    "addr": addr,
                    "port": port,
                    "state": state,
                    "pid": int(pid_str),
                    "process": proc_name,
                    "local_addr": local_addr,
                })
        else:
            # 没有进程信息（可能权限不足）
            ports.append({
                "proto": proto,
                "addr": addr,
                "port": port,
                "state": state,
                "pid": None,
                "process": None,
                "local_addr": local_addr,
            })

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
    """扫描 /var/apps/ 下所有已安装飞牛应用，建立 appname→info 映射"""
    global _fnos_apps_cache, _fnos_apps_cache_time

    now = time.time()
    if _fnos_apps_cache and (now - _fnos_apps_cache_time) < _FNOS_APPS_CACHE_TTL:
        return _fnos_apps_cache

    apps = {}
    apps_dir = "/var/apps"
    if not os.path.isdir(apps_dir):
        return apps

    for name in os.listdir(apps_dir):
        manifest_path = os.path.join(apps_dir, name, "manifest")
        if not os.path.isfile(manifest_path):
            continue
        info = _read_manifest(manifest_path, name)
        if info:
            apps[name] = info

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

        # display_name 可能是变量 ${common.display_name}，用 appname 兜底
        if not display_name or display_name.startswith("${"):
            display_name = appname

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


def identify_fnos_app(pid):
    """通过 PID 反查飞牛应用

    策略：
    1. 读 /proc/<pid>/cmdline，匹配 /vol*/@appcenter/<appname>/ 或 /usr/local/apps/@appcenter/<appname>/
    2. 匹配到的 appname 去 /var/apps/<appname>/manifest 读取应用信息
    """
    if not pid:
        return None

    try:
        cmdline = _read_proc_file(pid, "cmdline")
        if not cmdline:
            return None

        # 匹配路径中的 appname
        # 路径格式：/vol1/@appcenter/syncthing/server/syncthing
        #          /usr/local/apps/@appcenter/trim.media/trim-media
        #          /vol1/@appcenter/fnblackboard/server/fnblackboard
        patterns = [
            r'/vol\d+/@appcenter/([^/]+)/',
            r'/usr/local/apps/@appcenter/([^/]+)/',
            r'/var/apps/([^/]+)/',
        ]

        for pattern in patterns:
            m = re.search(pattern, cmdline)
            if m:
                appname = m.group(1)
                apps = _scan_fnos_apps()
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
    """安全读取 /proc/<pid>/<filename>"""
    try:
        path = f"/proc/{pid}/{filename}"
        with open(path, "r", encoding="latin-1", errors="ignore") as f:
            if filename == "cmdline":
                return f.read().replace("\x00", " ").strip()
            return f.read().strip()
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return None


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
    """通过 docker inspect 获取容器信息（优先用批量缓存，未命中才单独 inspect）"""
    # 优先从批量缓存中查找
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

    # 缓存未命中（容器可能刚启动），单独 inspect 兜底
    try:
        result = subprocess.run(
            ["docker", "inspect",
             "--format", "{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.Config.ExposedPorts}}",
             container_id],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0 and result.stdout.strip():
            parts = result.stdout.strip().split("|")
            name = parts[0].lstrip("/") if parts else container_id
            image = parts[1] if len(parts) > 1 else ""
            status = parts[2] if len(parts) > 2 else ""
            return {
                "type": "docker",
                "name": name,
                "icon": None,
                "detail": f"Docker 容器 · {image}" if image else "Docker 容器",
                "container_id": container_id,
                "image": image,
                "status": status,
            }
    except Exception:
        pass

    return {
        "type": "docker",
        "name": f"容器 {container_id}",
        "icon": None,
        "detail": f"Docker 容器 · {container_id}",
        "container_id": container_id,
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
    """批量 docker inspect，同时刷新 IP 映射和 container_id 映射"""
    global _container_ip_cache, _container_id_cache, _container_cache_time

    now = time.time()
    if (_container_ip_cache or _container_id_cache) and (now - _container_cache_time) < _CONTAINER_CACHE_TTL:
        return

    ip_mapping = {}
    id_mapping = {}
    try:
        # 先拿到所有容器 ID
        ids_result = subprocess.run(
            ["docker", "ps", "-q"],
            capture_output=True, text=True, timeout=5
        )
        cids = [c.strip() for c in ids_result.stdout.strip().split("\n") if c.strip()]
        if not cids:
            _container_ip_cache = ip_mapping
            _container_id_cache = id_mapping
            _container_cache_time = now
            return

        # 一次 inspect 全部容器（同时拿 ID、名称、镜像、状态、IP）
        result = subprocess.run(
            ["docker", "inspect",
             "--format",
             "{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
             *cids],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                parts = line.split("|")
                if len(parts) < 4:
                    continue
                full_id = parts[0]        # 完整容器 ID（64 字符）
                name = parts[1].lstrip("/")
                image = parts[2]
                status = parts[3]
                ips_str = parts[4].strip() if len(parts) > 4 else ""

                container_info = {"name": name, "image": image, "status": status}

                # 短 ID（12 字符）→ info 映射
                short_id = full_id[:12]
                id_mapping[short_id] = container_info

                # IP → info 映射
                for ip in ips_str.split():
                    if ip:
                        ip_mapping[ip] = {"name": name, "image": image}
    except Exception:
        pass

    _container_ip_cache = ip_mapping
    _container_id_cache = id_mapping
    _container_cache_time = now


def get_docker_containers():
    """获取所有运行中的 Docker 容器及端口映射"""
    try:
        result = subprocess.run(
            ["docker", "ps", "--format",
             "{{.ID}}|{{.Names}}|{{.Ports}}|{{.Image}}|{{.Status}}"],
            capture_output=True, text=True, timeout=5
        )
        containers = []
        for line in result.stdout.strip().split("\n"):
            if not line:
                continue
            parts = line.split("|")
            cid = parts[0]
            name = parts[1] if len(parts) > 1 else ""
            ports_raw = parts[2] if len(parts) > 2 else ""
            image = parts[3] if len(parts) > 3 else ""
            status = parts[4] if len(parts) > 4 else ""

            containers.append({
                "id": cid,
                "name": name,
                "image": image,
                "status": status,
                "ports_raw": ports_raw,
                "port_mappings": _parse_docker_ports(ports_raw),
            })
        return containers
    except Exception:
        return []


def _parse_docker_ports(ports_str):
    """解析 docker ps 的端口映射字符串"""
    mappings = []
    if not ports_str or ports_str == "<no ports>":
        return mappings

    for part in ports_str.split(", "):
        part = part.strip()
        # 0.0.0.0:8080->80/tcp
        m = re.match(r'([\d.]+):(\d+)->(\d+)/(\w+)', part)
        if m:
            mappings.append({
                "host_addr": m.group(1),
                "host_port": int(m.group(2)),
                "container_port": int(m.group(3)),
                "proto": m.group(4),
            })
        else:
            # :::8080->80/tcp
            m = re.match(r':::(\d+)->(\d+)/(\w+)', part)
            if m:
                mappings.append({
                    "host_addr": "::",
                    "host_port": int(m.group(1)),
                    "container_port": int(m.group(2)),
                    "proto": m.group(3),
                })
            else:
                # 仅容器内部端口: 80/tcp
                m = re.match(r'(\d+)/(\w+)', part)
                if m:
                    mappings.append({
                        "host_addr": None,
                        "host_port": None,
                        "container_port": int(m.group(1)),
                        "proto": m.group(2),
                    })

    return mappings


# ============================================================
# 4. 系统服务识别
# ============================================================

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

def identify_port_owner(pid, process_name):
    """三层识别端口归属

    返回 dict: type, name, icon, detail
    type: fnos_app / docker / docker_proxy / system / kernel / unknown
    """
    # 第一层：飞牛应用
    fnos_app = identify_fnos_app(pid)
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

# 常见 Web 端口范围
WEB_PORTS_KNOWN = {
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
    443, 444, 445,
    1080, 3000, 3001, 3002, 3030,
    4443, 4567, 5000, 5001, 5443, 5555,
    6666, 7000, 7001, 7080,
    8000, 8001, 8002, 8003, 8004, 8005, 8006, 8008, 8009, 8010,
    8080, 8081, 8082, 8083, 8084, 8085, 8086, 8088, 8090,
    8443, 8444, 8888, 8889, 9000, 9001, 9009, 9090, 9091,
    9999, 18080,
}

# 飞牛常见 Web 端口
FNOS_WEB_PORTS = {80, 443, 5666, 5667, 9990, 8005, 8384, 5166, 5140, 18080}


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

        owner = identify_port_owner(p.get("pid"), p.get("process"))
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
    # 仅 TCP + 对外 + is_web + 状态码 200 + 去重
    _web_seen_ports = set()
    _web_count = 0
    for r in results:
        if not r["proto"].startswith("tcp"):
            continue
        if r["reachability"] != "external":
            continue
        if not r["web"]["is_web"]:
            continue
        if r["web"].get("status") != 200:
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

    返回 list of dict: name, url, title, icon, port, owner_type, detail
    """
    data = get_cached_scan()
    if "error" in data:
        return []

    # 局域网 IP 只查一次，循环中复用
    nas_ip = _get_nas_ip()

    nav_items = []
    seen_ports = set()

    for p in data["ports"]:
        if not p["proto"].startswith("tcp"):
            continue
        if p["reachability"] != "external":
            continue
        if not p["web"]["is_web"]:
            continue
        # 只纳入状态码 200 的端口
        if p["web"].get("status") != 200:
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

        nav_items.append({
            "name": name,
            "url": url,
            "title": web.get("title"),
            "icon": owner.get("icon"),
            "port": p["port"],
            "owner_type": owner["type"],
            "detail": owner.get("detail", ""),
        })

    return nav_items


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
