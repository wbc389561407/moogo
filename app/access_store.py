#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — access_store.py
导航页（9800 端口）访问密码保护：设置持久化、密码校验、登录会话、登录失败限速

数据文件: <TRIM_PKGVAR>/access_settings.json
    {
        "version": 1,
        "password_enabled": true,      # 是否要求输入安全密码
        "password_hash": "pbkdf2_sha256$<迭代次数>$<salt>$<digest>",   # 登录时校验用（加盐哈希，不可逆）
        "password_plain": "1234",       # 密码明文，供管理页回显；没有这个键 = 旧版本设置的密码，需在管理页重新保存一次
        "session_key": "<64 位十六进制>",  # 签名 cookie 用；改密码或「退出所有设备」时更换
        "secret_path": "mypath",         # 安全入口路径（空字符串 = 不启用）；没有这个键时用安装向导的值
        "tour_done": true,              # 新手引导是否已完成；没有这个键（全新安装或从旧版本升级）表示还没看过，会引导一次
        "updated_at": "..."
    }

单独成文件、不放进 nav_items.json：导航数据会经 /api/nav/config 返回给 9800 端口的访问者，
密码哈希不能出现在其中。该文件只由本模块读写。密码明文只经管理接口（飞牛网关、仅管理员）返回给管理页，
不出现在导航数据接口和 9800 公开端口的任何响应里。

仅依赖 Python 标准库（hashlib / hmac / secrets）。
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

import nav_store

SETTINGS_FILE = os.path.join(nav_store.DATA_DIR, "access_settings.json")

PBKDF2_ITERATIONS = 120000
SESSION_TTL = 86400          # 登录状态保留 24 小时（与安全入口 cookie 一致）
MIN_PASSWORD_LEN = 4
MAX_PASSWORD_LEN = 64
MAX_FAILURES = 5             # 同一 IP 连续失败次数
LOCK_SECONDS = 300           # 锁定时长（秒）

# cookie 名
SESSION_COOKIE = "moogo_session"   # 安全密码登录状态
SECRET_COOKIE = "moogo_authed"     # 已通过安全入口（签名值，不可伪造）

# 安全入口路径允许的字符：字母、数字、- _ . ~（均为 URL 中的安全字符，不需要转义）
SECRET_PATH_RE = re.compile(r"^[A-Za-z0-9._~-]{1,64}$")
SECRET_PATH_MAX = 64
# 导航页端口上已被占用的路径，不能用作安全入口
SECRET_PATH_RESERVED = ("login", "logo.png", ".", "..")

_lock = threading.RLock()
_settings = None            # 内存缓存；None = 尚未读取
_config_error = False        # 配置文件读取失败（提示管理员重新保存）
_env_secret = ""            # 安装向导设置的安全入口路径（配置里没有 secret_path 时使用）
_failures = {}              # ip -> {"count": n, "first": ts, "locked_until": ts}


def _default():
    return {"version": 1, "password_enabled": False, "password_hash": "", "password_plain": "", "session_key": ""}


def _load():
    """读取配置并缓存。文件不存在按「未启用」处理；文件损坏时按未启用处理并记录错误"""
    global _settings, _config_error
    if _settings is not None:
        return _settings
    with _lock:
        if _settings is not None:
            return _settings
        data = None
        try:
            if os.path.exists(SETTINGS_FILE):
                with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
        except Exception:
            data = None
        if not isinstance(data, dict):
            _config_error = os.path.exists(SETTINGS_FILE)
            data = _default()
        else:
            _config_error = False
            for key, value in _default().items():
                data.setdefault(key, value)
        _settings = data
        return _settings


def _save(data):
    """原子写入；成功后更新内存缓存，失败抛出异常"""
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    global _settings
    tmp_file = SETTINGS_FILE + ".tmp"
    with open(tmp_file, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp_file, SETTINGS_FILE)
    try:
        os.chmod(SETTINGS_FILE, 0o600)
    except Exception:
        pass
    _settings = data
    _config_error = False


# ============================================================
# 密码哈希与校验
# ============================================================

def validate_password(password):
    """返回错误说明；合法返回 None"""
    if not isinstance(password, str):
        return "安全密码格式不正确"
    if len(password) < MIN_PASSWORD_LEN:
        return f"安全密码至少 {MIN_PASSWORD_LEN} 位"
    if len(password) > MAX_PASSWORD_LEN:
        return f"安全密码最多 {MAX_PASSWORD_LEN} 位"
    return None


def hash_password(password):
    """生成加盐 PBKDF2 哈希（格式与 Django 兼容）"""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        PBKDF2_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password):
    """校验密码；未设置密码或格式异常一律返回 False"""
    stored = _load().get("password_hash") or ""
    if not stored or not isinstance(password, str) or not password:
        return False
    try:
        algo, iterations, salt_b64, digest_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iterations)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    except Exception:
        return False
    return hmac.compare_digest(actual, expected)


# ============================================================
# 签名令牌（登录会话 cookie / 安全入口 cookie）
# 格式：<过期时间戳>.<HMAC-SHA256(用途|过期时间戳)>，十六进制签名
# ============================================================

def _session_key(rotate=False):
    """签名密钥；不存在时生成并持久化"""
    with _lock:
        data = dict(_load())
        if not rotate and data.get("session_key"):
            return bytes.fromhex(data["session_key"])
        data["session_key"] = secrets.token_hex(32)
        try:
            _save(data)
        except Exception:
            # 写入失败（只读目录等）：仅在本次运行内有效
            global _settings
            _settings = data
        return bytes.fromhex(data["session_key"])


def issue_token(purpose="session"):
    """签发一个 24 小时有效的令牌"""
    expires = str(int(time.time()) + SESSION_TTL)
    signature = hmac.new(_session_key(), ("%s|%s" % (purpose, expires)).encode("ascii"),
                         hashlib.sha256).hexdigest()
    return "%s.%s" % (expires, signature)


def verify_token(token, purpose="session"):
    """校验令牌签名与有效期"""
    if not isinstance(token, str) or token.count(".") != 1:
        return False
    expires, signature = token.split(".")
    if not expires.isdigit():
        return False
    if int(expires) < time.time():
        return False
    key = _load().get("session_key")
    if not key:
        return False
    expected = hmac.new(bytes.fromhex(key), ("%s|%s" % (purpose, expires)).encode("ascii"),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


# ============================================================
# 登录失败限速（内存，重启后清零）
# ============================================================

def locked_for(ip):
    """返回剩余锁定秒数；未锁定返回 0"""
    with _lock:
        entry = _failures.get(ip)
        # locked_until 为 0 表示只有失败记录、尚未锁定，不能清掉（否则计数永远到不了上限）
        if not entry or entry["locked_until"] <= 0:
            return 0
        remaining = int(entry["locked_until"] - time.time())
        if remaining <= 0:
            _failures.pop(ip, None)
            return 0
        return remaining


def record_failure(ip):
    with _lock:
        now = time.time()
        # 清理一小时前的记录，防止字典无限增长
        for key in [k for k, v in _failures.items() if now - v["first"] > 3600]:
            _failures.pop(key, None)
        entry = _failures.setdefault(ip, {"count": 0, "first": now, "locked_until": 0})
        entry["count"] += 1
        if entry["count"] >= MAX_FAILURES:
            entry["locked_until"] = now + LOCK_SECONDS
            entry["count"] = 0


def clear_failures(ip):
    with _lock:
        _failures.pop(ip, None)


# ============================================================
# 配置读写（管理接口 / 启动初始化）
# ============================================================

def is_password_enabled():
    return bool(_load().get("password_enabled"))


# ============================================================
# 安全入口路径（空字符串 = 不启用）
# 初始值来自安装向导；在管理页保存过后以保存的值为准
# ============================================================

def get_secret_path():
    """当前生效的安全入口路径（空字符串 = 未启用）"""
    data = _load()
    if "secret_path" in data:
        return data.get("secret_path") or ""
    return _env_secret


_tour_needed = False   # 本次安装是否需要在管理页显示新手引导（启动时由 init_tour 判定）


def init_tour():
    """启动时调用一次，判定本次是否需要在管理页显示新手引导。

    配置里还没有「引导已完成」的记录就显示：全新安装，以及从没有这个功能的旧版本升级上来，都会引导一次。
    看完或跳过后写入 tour_done，之后不再显示。
    """
    global _tour_needed
    _tour_needed = "tour_done" not in _load()


def is_tour_needed():
    """是否需要显示管理页新手引导（看完或跳过后为 False）"""
    return _tour_needed


def mark_tour_done():
    """记录新手引导已完成（看完或跳过），之后重启也不再显示"""
    global _tour_needed
    _tour_needed = False
    with _lock:
        data = dict(_load())
        data["tour_done"] = True
        try:
            _save(data)
        except Exception:
            pass
    return True


def validate_secret_path(value):
    """返回错误说明；合法返回 None（空字符串表示关闭安全入口，也合法）"""
    if not isinstance(value, str):
        return "安全入口路径格式不正确"
    if not value:
        return None
    if len(value) > SECRET_PATH_MAX or not SECRET_PATH_RE.match(value):
        return "安全入口路径只能包含字母、数字和 - _ . ~，长度 1–64 位"
    if value in SECRET_PATH_RESERVED:
        return "「%s」已被占用，请换一个路径" % value
    return None


def get_state():
    """供管理页展示；不包含密码哈希和签名密钥。

    password 是密码明文（供管理页回显），只在飞牛网关侧的管理接口里返回；
    password_readable 为 False 表示密码是旧版本设置的，还没有保存明文，需在管理页重新保存一次才能显示。
    """
    plain = _load().get("password_plain")
    return {
        "password_enabled": bool(_load().get("password_enabled")),
        "has_password": bool(_load().get("password_hash")),
        "password": plain if isinstance(plain, str) else "",
        "password_readable": bool(plain),
        "secret_path": get_secret_path(),
        "config_error": _config_error,
        "session_hours": SESSION_TTL // 3600,
    }


def configure(password_enabled=None, new_password=None, logout_all=False, secret_path=None):
    """修改访问设置。

    password_enabled 为 None 时保持原值；new_password 不为 None 时更新密码；
    logout_all 使所有已登录状态失效；
    secret_path 不为 None 时更新安全入口路径（空字符串 = 关闭；不传 = 不修改）。
    返回 (ok, 错误说明或 None)
    """
    new_hash = None
    if new_password is not None:
        error = validate_password(new_password)
        if error:
            return False, error
        new_hash = hash_password(new_password)
    if secret_path is not None:
        error = validate_secret_path(secret_path)
        if error:
            return False, error
    with _lock:
        data = dict(_load())
        if password_enabled is None:
            password_enabled = bool(data.get("password_enabled"))
        password_enabled = bool(password_enabled)
        if password_enabled and not new_hash and not data.get("password_hash"):
            return False, "请先设置安全密码"
        data["password_enabled"] = password_enabled
        if new_hash:
            data["password_hash"] = new_hash
            data["password_plain"] = new_password
        # 路径确实变了才更换签名密钥；没有变化时也要写回，表示「管理页保存过」
        secret_changed = secret_path is not None and secret_path != get_secret_path()
        if secret_path is not None:
            data["secret_path"] = secret_path
        if secret_changed:
            # 旧的安全入口凭证和登录状态全部失效，旧链接随之作废
            data["session_key"] = secrets.token_hex(32)
        # 改密码、退出所有设备、首次启用（生成密钥）→ 更换签名密钥，旧 cookie 全部失效
        if new_hash or logout_all or not data.get("session_key"):
            data["session_key"] = secrets.token_hex(32)
        try:
            _save(data)
        except Exception as e:
            return False, "写入访问设置失败: %s" % e
        _failures.clear()
        return True, None


def init_from_env(raw_password, raw_secret=""):
    """启动时调用：安装向导里设置的安全密码（必填项）在首次运行时写入；
    安装向导里设置的安全入口路径作为初始值。

    已有配置（用户在管理页保存过）时以管理页为准，忽略向导的值。
    """
    global _env_secret
    _env_secret = (raw_secret or "").strip().strip("/") if isinstance(raw_secret, str) else ""
    if not raw_password:
        return
    with _lock:
        if os.path.exists(SETTINGS_FILE):
            return
        data = dict(_load())
        if data.get("password_hash"):
            return
        if validate_password(raw_password):
            return
        data["password_enabled"] = True
        data["password_hash"] = hash_password(raw_password)
        data["password_plain"] = raw_password
        try:
            _save(data)
        except Exception:
            pass
