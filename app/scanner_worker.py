#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — scanner_worker.py  (特权采集辅助进程)

以 root 身份运行，不监听任何网络端口或 Unix Socket。
通过文件触发机制工作：
  - 轮询 scanner_trigger 文件（每 2 秒检查一次）
  - 检测到 trigger 文件时执行一次采集
  - 采集结果原子写入 scanner_data.json（先写 .tmp 再 rename）
  - 采集完成后删除 trigger 文件
  - 每天定时采集一次（确保数据不过期）

文件权限：
  scanner_trigger   0666  — moogo 用户写，root 读+删
  scanner_data.json 0644  — root 写，moogo 读
"""

import os
import sys
import json
import re
import time
import subprocess

# ============================================================
# 路径配置
# ============================================================
DATA_DIR = os.environ.get("TRIM_PKGVAR", "/vol1/@appdata/moogo")
SCANNER_DATA_FILE = os.path.join(DATA_DIR, "scanner_data.json")
TRIGGER_FILE = os.path.join(DATA_DIR, "scanner_trigger")

POLL_INTERVAL = 2          # 轮询 trigger 文件的间隔（秒）
DAILY_INTERVAL = 86400     # 每日定时采集间隔（秒）

# ============================================================
# 1. 端口扫描 — ss -tunlp
# ============================================================

def get_listening_ports():
    """获取所有监听的 TCP/UDP 端口（含 PID/进程名，需 root）"""
    try:
        result = subprocess.run(
            ["ss", "-tunlp"],
            capture_output=True, text=True, timeout=5
        )
    except Exception as e:
        return [{"error": str(e)}]

    ports = []
    lines = result.stdout.strip().split("\n")

    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue

        proto = parts[0]
        local_addr = parts[4]

        addr, port = _parse_addr_port(local_addr)
        if port is None:
            continue

        detail = " ".join(parts[5:])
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
    """解析 ss 输出的地址:端口格式"""
    if local_addr.startswith("["):
        idx = local_addr.rfind("]")
        addr = local_addr[1:idx]
        port_part = local_addr[idx + 2:]
        try:
            return addr, int(port_part)
        except ValueError:
            return None, None

    if ":" in local_addr:
        addr, port_str = local_addr.rsplit(":", 1)
        try:
            return addr, int(port_str)
        except ValueError:
            return None, None

    return None, None


# ============================================================
# 2. /proc 批量读取（cmdline + cgroup）
# ============================================================

def read_proc_files(pid_list):
    """批量读取多个 PID 的 cmdline 和 cgroup

    返回 dict: pid(str) -> {"cmdline": str, "cgroup": str}
    """
    result = {}
    for pid in pid_list:
        if not pid:
            continue
        pid_str = str(pid)
        info = {"cmdline": None, "cgroup": None}
        try:
            path = f"/proc/{pid}/cmdline"
            with open(path, "r", encoding="latin-1", errors="ignore") as f:
                info["cmdline"] = f.read().replace("\x00", " ").strip()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
        try:
            path = f"/proc/{pid}/cgroup"
            with open(path, "r", encoding="latin-1", errors="ignore") as f:
                info["cgroup"] = f.read().strip()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
        result[pid_str] = info
    return result


# ============================================================
# 3. Docker 容器信息
# ============================================================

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
        m = re.match(r'([\d.]+):(\d+)->(\d+)/(\w+)', part)
        if m:
            mappings.append({
                "host_addr": m.group(1),
                "host_port": int(m.group(2)),
                "container_port": int(m.group(3)),
                "proto": m.group(4),
            })
        else:
            m = re.match(r':::(\d+)->(\d+)/(\w+)', part)
            if m:
                mappings.append({
                    "host_addr": "::",
                    "host_port": int(m.group(1)),
                    "container_port": int(m.group(2)),
                    "proto": m.group(3),
                })
            else:
                m = re.match(r'(\d+)/(\w+)', part)
                if m:
                    mappings.append({
                        "host_addr": None,
                        "host_port": None,
                        "container_port": int(m.group(1)),
                        "proto": m.group(2),
                    })
    return mappings


def get_docker_inspect_all():
    """批量 docker inspect，返回 IP->{name,image} 和 container_id->{name,image,status}"""
    ip_mapping = {}
    id_mapping = {}
    try:
        ids_result = subprocess.run(
            ["docker", "ps", "-q"],
            capture_output=True, text=True, timeout=5
        )
        cids = [c.strip() for c in ids_result.stdout.strip().split("\n") if c.strip()]
        if not cids:
            return {"ip_mapping": ip_mapping, "id_mapping": id_mapping}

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
                full_id = parts[0]
                name = parts[1].lstrip("/")
                image = parts[2]
                status = parts[3]
                ips_str = parts[4].strip() if len(parts) > 4 else ""

                container_info = {"name": name, "image": image, "status": status}
                short_id = full_id[:12]
                id_mapping[short_id] = container_info

                for ip in ips_str.split():
                    if ip:
                        ip_mapping[ip] = {"name": name, "image": image}
    except Exception:
        pass

    return {"ip_mapping": ip_mapping, "id_mapping": id_mapping}


# ============================================================
# 4. 飞牛应用 manifest 扫描
# ============================================================

def scan_fnos_apps():
    """扫描 /var/apps/ 下所有已安装飞牛应用"""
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
    return apps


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


APP_ICONS_DIR = os.path.join(DATA_DIR, "app_icons")

# 应用图标候选路径（相对 /var/apps/<appname>/，从大到小）
_APP_ICON_FILES = [
    "ICON_256.PNG",
    "ICON.PNG",
    "ui/images/icon_256.png",
    "ui/images/icon_64.png",
    "logo.png",
]


def _export_app_icon(appname):
    """把飞牛应用图标复制到数据目录 app_icons/<appname>.png，返回副本路径

    应用目录（/var/apps/<appname>/）里的图标只有 root 能读，页面服务
    （moogo 用户）无法直接复制；这里以 root 身份读出内容再写成所有用户可读的副本，
    页面服务取飞牛应用图标时优先使用这份副本。
    """
    if not appname or "/" in appname or appname in (".", ".."):
        return None
    app_dir = os.path.join("/var/apps", appname)
    for rel in _APP_ICON_FILES:
        src = os.path.join(app_dir, rel)
        try:
            with open(src, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if not data:
            continue
        try:
            os.makedirs(APP_ICONS_DIR, exist_ok=True)
            dst = os.path.join(APP_ICONS_DIR, appname + ".png")
            tmp = dst + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o644)
            os.rename(tmp, dst)
            return dst
        except OSError:
            continue
    return None


def _read_manifest(manifest_path, appname):
    """读取飞牛应用 manifest 文件"""
    try:
        with open(manifest_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        def extract(key):
            m = re.search(rf'^{key}\s*=\s*"?(.+?)"?\s*$', content, re.M)
            return m.group(1) if m else None

        display_name = extract("display_name")
        version = extract("version")
        service_port = extract("service_port")

        if not display_name or display_name.startswith("${"):
            display_name = _APPNAME_CN_MAP.get(appname, appname)

        icon_path = _export_app_icon(appname)

        return {
            "appname": appname,
            "display_name": display_name,
            "version": version or "",
            "service_port": service_port if service_port and not service_port.startswith("${") else None,
            "icon": icon_path,
        }
    except Exception:
        return None


# ============================================================
# 5. 采集入口 — 一次性返回所有数据
# ============================================================

def collect_all():
    """一次性采集所有需要特权的数据"""
    ports = get_listening_ports()

    # 收集所有 PID，批量读 /proc
    pid_set = set()
    for p in ports:
        pid = p.get("pid")
        if pid:
            pid_set.add(pid)
    proc_data = read_proc_files(list(pid_set))

    docker_containers = get_docker_containers()
    docker_inspect = get_docker_inspect_all()
    fnos_apps = scan_fnos_apps()

    return {
        "ports": ports,
        "proc_data": proc_data,
        "docker_containers": docker_containers,
        "docker_inspect": docker_inspect,
        "fnos_apps": fnos_apps,
        "timestamp": time.time(),
    }


# ============================================================
# 6. 原子写入数据文件
# ============================================================

def write_data_file(data):
    """原子写入采集数据到 JSON 文件

    先写入 .tmp 临时文件，再 rename 为正式文件名，
    确保 server.py 永远不会读到半截 JSON。
    设置 0644 权限：root 可写，moogo 用户可读。
    """
    os.makedirs(os.path.dirname(SCANNER_DATA_FILE), exist_ok=True)

    tmp_file = SCANNER_DATA_FILE + ".tmp"
    with open(tmp_file, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)

    os.chmod(tmp_file, 0o644)
    os.rename(tmp_file, SCANNER_DATA_FILE)


# ============================================================
# 7. 主循环 — 文件触发 + 每日定时
# ============================================================

def main():
    # 确保数据目录存在
    os.makedirs(DATA_DIR, exist_ok=True)

    # trigger 文件目录需要 moogo 用户可写（0666 放行）
    # DATA_DIR 本身由 cmd/main chown 给 moogo，这里不再处理

    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] scanner_worker started")
    print(f"  data_file:   {SCANNER_DATA_FILE}")
    print(f"  trigger_file: {TRIGGER_FILE}")
    sys.stdout.flush()

    # 启动时立即采集一次，确保有初始数据
    try:
        data = collect_all()
        write_data_file(data)
        print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] initial collection done")
        sys.stdout.flush()
    except Exception as e:
        print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR initial collection: {e}", file=sys.stderr)
        sys.stderr.flush()

    last_daily_time = time.time()

    while True:
        try:
            # 检查 trigger 文件是否存在
            if os.path.exists(TRIGGER_FILE):
                print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] trigger detected, collecting...")
                sys.stdout.flush()

                data = collect_all()
                write_data_file(data)

                # 删除 trigger 文件
                try:
                    os.unlink(TRIGGER_FILE)
                except FileNotFoundError:
                    pass

                print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] collection done (triggered)")
                sys.stdout.flush()

            # 每日定时采集
            now = time.time()
            if now - last_daily_time >= DAILY_INTERVAL:
                print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] daily scheduled collection...")
                sys.stdout.flush()

                data = collect_all()
                write_data_file(data)
                last_daily_time = now

                print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] collection done (daily)")
                sys.stdout.flush()

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] scanner_worker interrupted, exiting")
            sys.stdout.flush()
            break
        except Exception as e:
            print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR: {e}", file=sys.stderr)
            sys.stderr.flush()
            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
