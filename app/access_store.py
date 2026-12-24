#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — access_store.py
导航页（9800 端口）访问密码保护：设置持久化、密码校验、登录会话、登录失败限速

数据文件: <TRIM_PKGVAR>/access_settings.json
    {
        "version": 1,
        "password_enabled": true,      # 是否要求输入安全密码
        "password_hash": "pbkdf2_sha256$<迭代次数>$<salt>$<digest>",   # 只存哈希，不存明文
        "session_key": "<64 位十六进制>",  # 签名 cookie 用；改密码或「退出所有设备」时更换
        "updated_at": "..."
    }

单独成文件、不放进 nav_items.json：导航数据会经 /api/nav/config 返回给 9800 端口的访问者，
密码哈希不能出现在其中。该文件只由本模块读写，管理接口只返回「是否已设置」。

仅依赖 Python 标准库（hashlib / hmac / secrets）。
"""

import base64
import hashlib
import hmac
import json
import os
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

_lock = threading.RLock()
_settings = None            # 内存缓存；None = 尚未读取
_config_error = False        # 配置文件读取失败（提示管理员重新保存）
_failures = {}              # ip -> {"count": n, "first": ts, "locked_until": ts}


def _default():
    return {"version": 1, "password_enabled": False, "password_hash": "", "session_key": ""}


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


def get_state():
    """供管理页展示；不包含哈希和签名密钥"""
    data = _load()
    return {
        "password_enabled": bool(data.get("password_enabled")),
        "has_password": bool(data.get("password_hash")),
        "config_error": _config_error,
        "session_hours": SESSION_TTL // 3600,
    }


def configure(password_enabled, new_password=None, logout_all=False):
    """修改访问设置。new_password 不为 None 时更新密码；logout_all 使所有已登录状态失效。

    返回 (ok, 错误说明或 None)
    """
    new_hash = None
    if new_password is not None:
        error = validate_password(new_password)
        if error:
            return False, error
        new_hash = hash_password(new_password)
    with _lock:
        data = dict(_load())
        password_enabled = bool(password_enabled)
        if password_enabled and not new_hash and not data.get("password_hash"):
            return False, "请先设置安全密码"
        data["password_enabled"] = password_enabled
        if new_hash:
            data["password_hash"] = new_hash
        # 改密码、退出所有设备、首次启用（生成密钥）→ 更换签名密钥，旧 cookie 全部失效
        if new_hash or logout_all or not data.get("session_key"):
            data["session_key"] = secrets.token_hex(32)
        try:
            _save(data)
        except Exception as e:
            return False, "写入访问设置失败: %s" % e
        _failures.clear()
        return True, None


def init_from_env(raw_password):
    """启动时调用：安装向导里设置的安全密码（必填项）在首次运行时写入。

    已有配置（用户在管理页保存过）时以管理页为准，忽略向导的值。
    """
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
        try:
            _save(data)
        except Exception:
            pass
