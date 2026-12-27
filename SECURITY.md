# moogo 应用安全性说明

> 本文档面向飞牛应用商店审核团队，详细说明 moogo 应用的权限模型、进程隔离机制及文件访问控制方案。

---

## 一、应用概述

moogo 是一款 NAS 端口检测与自动导航应用，能够自动扫描局域网内所有 Web 服务端口，识别 Docker 容器和飞牛已安装应用，生成可视化导航页面。

**核心技术挑战**：端口扫描需要 root 权限（`ss -tunlp`、`/proc`、`docker`），但 Web 服务直接以 root 运行存在严重安全风险。moogo 采用 **双进程隔离架构** 解决此矛盾。

---

## 二、进程隔离架构

### 2.1 双进程模型

moogo 启动时由 `cmd/main` 脚本创建两个独立进程，各司其职：

| 进程 | 运行用户 | 职责 | 网络暴露面 |
|------|---------|------|-----------|
| `scanner_worker.py` | **root** | 特权数据采集（端口/Docker/进程/飞牛应用） | **无** — 不监听任何端口或 Socket |
| `server.py` | **moogo**（普通系统用户） | Web 页面服务 + API 接口 | 监听 Unix Socket + TCP 端口 |

### 2.2 为什么需要 root 启动

`config/privilege` 配置 `run-as: root`，原因如下：

- `cmd/main` 脚本需要执行 `su` 命令将 server.py 降权为 moogo 用户运行
- `su` 从 root 降权到普通用户**不需要密码**；从普通用户降权**需要密码**，会导致启动失败
- root 进程 `scanner_worker.py` 需要特权执行 `ss -tunlp`、读取 `/proc/*/cmdline`、调用 `docker ps/inspect`

### 2.3 降权流程

```
飞牛 trim_app_center 服务（root）
         │
         ▼
    cmd/main start（root）
         │
         ├──────────────────────────────────┐
         │                                  │
         ▼                                  ▼
  scanner_worker.py（root）            su -s /bin/bash moogo -c "..."
  · 不降权，直接以 root 运行             │
  · 不监听任何端口                       ▼
  · 只做数据采集                   server.py（moogo 用户）
  · 轮询文件触发                    · 监听 TCP 端口 + Unix Socket
                                   · 处理所有用户 HTTP 请求
                                   · 无法执行特权命令
```

**关键点**：Web 服务进程 `server.py` 以普通用户 `moogo` 运行，即使 Web 服务存在漏洞被攻击者利用，攻击者也只能获得 `moogo` 用户权限，无法直接获取 root 权限。

---

## 三、moogo 用户说明

### 3.1 用户创建

moogo 应用在安装时（`install_callback`）创建专用系统用户：

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin moogo
```

- **`--system`**：创建系统用户，不会出现在普通用户列表中
- **`--no-create-home`**：不创建 Home 目录，减少攻击面
- **`--shell /usr/sbin/nologin`**：禁止登录 Shell，moogo 用户无法通过 SSH/TTY 登录系统

### 3.2 用户特性

| 属性 | 值 | 说明 |
|------|-----|------|
| 用户类型 | 系统用户 | 不干扰系统正常用户管理 |
| Home 目录 | 无 | 不存在可写入的 Home 目录 |
| 登录 Shell | `/usr/sbin/nologin` | 无法交互式登录 |
| sudo 权限 | 无 | 无法执行任何特权命令 |
| 密码 | 未设置 | 无法通过密码认证登录 |

---

## 四、文件访问控制矩阵

### 4.1 核心数据文件权限

| 文件路径 | 写入者 | 读取者 | 权限 | moogo 用户能力 |
|---------|--------|--------|------|--------------|
| `scanner_data.json` | root（scanner_worker） | moogo（server.py） | `0644` | **只读** |
| `scanner_trigger` | moogo（server.py） | root（scanner_worker） | `0666` | **可写**（仅创建信号文件） |
| `nav_items.json` | moogo（nav_store） | moogo（nav_store） | `0644`（moogo 属主） | **可读写** |
| `icons/` 目录 | moogo（nav_store） | moogo（nav_store） | `0755`（moogo 属主） | **可读写** |
| `app.sock` | moogo（server.py） | 飞牛网关（root） | `0666` | **可读写** |
| `app.log` | root（main 重定向） | — | `0644` | 只读 |
| `app.pid` / `scanner.pid` | root（main） | root（main） | `0644` | 只读 |

### 4.2 权限设计原则

**单向数据流**：moogo → root 只能发送一个"触发信号"（写空文件 `scanner_trigger`）；root → moogo 只返回采集结果（写 `scanner_data.json`）。moogo 用户**无法篡改**采集到的端口/Docker 数据。

**最小权限**：每个文件权限严格按需设置：
- `scanner_data.json` 设为 `0644`：root 写、moogo 只读 — 防止 Web 进程篡改采集数据
- `scanner_trigger` 设为 `0666`：moogo 可写、root 可读可删 — 这是 moogo 唯一能"通知" root 进程的方式
- `app.sock` 设为 `0666`：确保飞牛网关（root 进程）能连接 moogo 创建的 Socket

**原子写入**：所有 JSON 文件写入采用"先写临时文件 `.tmp` 再 `rename`"模式，防止并发读取到半截 JSON 数据。

### 4.3 目录权限初始化

启动时 `cmd/main` 执行以下权限设置：

```bash
chown -R moogo:moogo "${TRIM_PKGVAR}"   # 持久数据目录 → moogo 用户
chown moogo:moogo "${APP_DIR}"           # 安装目录 → moogo 用户
```

仅授权 moogo 用户访问自身应用数据目录，不影响系统其他目录。

---

## 五、进程间通信安全

### 5.1 通信机制

两个进程之间**不使用 Socket 直接通信**，而是采用**文件触发机制**：

```
用户点击"手动扫描"
         │
         ▼
  server.py（moogo 用户）
  创建 scanner_trigger 空文件（0666）
         │
         ▼
  scanner_worker.py（root 用户）
  轮询检测到 trigger 文件（每 2 秒）
  执行特权采集：ss / docker / /proc
  原子写入 scanner_data.json（0644）
  删除 trigger 文件
         │
         ▼
  server.py 读取 scanner_data.json（只读）
  返回结果给前端
```

### 5.2 安全优势

- **root 进程零网络暴露**：`scanner_worker.py` 不监听任何端口或 Socket，无法被外部直接访问
- **不可伪造命令**：moogo 用户只能写一个空 trigger 文件触发采集，无法向 root 进程注入任何命令或参数
- **不可篡改结果**：采集数据由 root 写入 `0644` 文件，moogo 用户只读，无法修改采集结果

---

## 六、网络访问控制

### 6.1 监听端口

| 监听 | 类型 | 用途 | 访问控制 |
|------|------|------|---------|
| Unix Socket `/app/moogo/app.sock` | Unix Socket | 飞牛统一网关接入 | 由飞牛网关鉴权 |
| TCP 端口 `9800`（可配置） | HTTP | 局域网导航页 | 限制局域网访问 |

### 6.2 局域网限制

TCP 端口 `9800` 实施 **局域网访问限制**：

```python
# server.py — check_lan_only()
# 拒绝非私网 IP 访问
if not (ip.is_private or ip.is_loopback or ip.is_link_local):
    return Response("Forbidden: LAN access only", status=403)
```

- 放行：`127.0.0.1`、`10.x.x.x`、`172.16-31.x.x`、`192.168.x.x`、链路本地地址
- 拒绝：所有公网 IP 请求

### 6.3 安全入口（可选）

支持配置安全入口路径（安装向导配置，之后可在管理页「访问安全」中查看、修改、随机生成或关闭，保存后立即生效），未通过安全入口访问的请求返回无信息响应：

- 未配置安全入口：正常放行
- 配置安全入口后：必须访问 `/安全入口路径` 才能打开导航页，其他路径返回 `"are you ok ?"`（不泄露任何应用信息）
- 通过安全入口后下发的 cookie 为**签名值**（HMAC-SHA256，密钥保存在 `access_settings.json`），无法自行伪造；有效期 24 小时
- 路径格式：仅允许字母、数字和 `- _ . ~`（1–64 位），且不能是 `login`、`logo.png` 等已占用的路径，服务端校验；修改路径后签名密钥更换，旧 cookie 与旧链接全部失效
- 安全入口路径明文保存在 `access_settings.json`（权限 0600），仅飞牛管理员可在管理页查看

### 6.4 安全密码（安装时必设，可关闭）

导航页可要求输入安全密码（`access_store.py`）：

- **存储**：保存加盐 PBKDF2-SHA256 哈希（120000 次迭代，登录时校验用）和密码明文（管理页回显用）；设置文件权限 `0600`，密码不出现在任何导航数据接口中。密码明文只经飞牛网关侧的管理接口（要求管理员权限）返回，9800 公开端口的任何响应都不包含它
- **登录状态**：签名 cookie（`HttpOnly` + `SameSite=Lax`，24 小时）；修改密码或点「退出所有已登录设备」后，签名密钥更换，所有登录状态立即失效
- **防猜解**：同一 IP 连续输错 5 次锁定 5 分钟；密码比对使用恒定时间比较
- **与安全入口叠加**：两项同时开启时，必须先通过安全入口再输入密码
- **传输**：导航页为明文 HTTP，密码在局域网内明文传输（与飞牛网页的局域网访问一致），请勿在公网暴露该端口

### 6.5 管理接口鉴权

通过飞牛统一网关访问的管理接口（`/app/moogo/api/nav/*`）需要管理员权限：

```python
@require_admin()  # 检查 X-Trim-Isadmin 头，非管理员返回 403
def gw_nav_scan():
    ...
```

导航页公开端口（9800）的管理操作受 cookie 鉴权保护，未通过安全入口获取 cookie 的请求被拒绝；访问设置（`/app/moogo/api/access`）只在网关侧提供，公开端口无法访问。

---

## 七、网络请求范围

### 7.1 出站请求

moogo 的网络请求范围严格限制在**局域网内**：

| 请求目标 | 目的 | 范围 |
|---------|------|------|
| `http://<局域网IP>:<端口>/favicon.ico` | 获取卡片图标 | 仅局域网 IP |
| `https://api.github.com/repos/.../releases/latest` | 检查应用更新（仅版本号比对） | GitHub API（含国内镜像兜底） |

### 7.2 不涉及的操作

- **不上传任何用户数据**：不向任何外部服务器发送 NAS 上的文件、配置或扫描结果
- **不下载可执行文件**：更新检查只比对版本号并展示 Release 信息，不自动下载或安装任何文件
- **不执行远程命令**：不接受任何远程指令执行系统命令
- **不修改系统配置**：不修改防火墙、网络、系统服务配置

---

## 八、数据存储安全

### 8.1 数据存储位置

所有持久化数据存储在飞牛标准应用数据目录内，不触碰系统目录：

| 数据 | 路径 | 说明 |
|------|------|------|
| 导航配置 | `/vol1/@appdata/moogo/nav_items.json` | 卡片配置、分类、排序 |
| 图标文件 | `/vol1/@appdata/moogo/icons/` | favicon 和应用图标缓存 |
| 采集数据 | `/vol1/@appdata/moogo/scanner_data.json` | 端口扫描结果（root 写入） |
| 访问设置 | `/vol1/@appdata/moogo/access_settings.json` | 安全密码哈希与明文、登录签名密钥 |
| 应用日志 | `/vol1/@appdata/moogo/app.log` | 运行日志 |
| 应用代码 | `/vol1/@appcenter/moogo/` | 应用安装目录（只读） |

### 8.2 数据不外泄

- 扫描数据（端口列表、Docker 容器信息）仅存储在 NAS 本地
- 图标文件从局域网服务获取，缓存到本地 `icons/` 目录
- 不向任何第三方服务发送扫描结果或 NAS 配置信息

---

## 九、卸载安全

### 9.1 卸载行为

- 应用卸载时，飞牛 appcenter 自动清理 `/vol1/@appcenter/moogo/` 安装目录
- 持久数据 `/vol1/@appdata/moogo/` 保留（飞牛标准行为），用户可手动删除
- **moogo 系统用户**：卸载不自动删除（飞牛标准行为），用户可通过 `userdel moogo` 手动清理

### 9.2 不残留

- 不修改系统配置文件
- 不注册系统服务（由飞牛 appcenter 管理生命周期）
- 不修改 crontab 或定时任务
- 不安装任何 pip 包，不修改系统 Python 环境（v1.3.0 起仅依赖 Python 标准库。v1.2.3 及更早版本曾把 Flask 装到系统 Python，升级后该包不再被使用，可手动执行 `sudo pip3 uninstall flask` 清理）

---

## 十、安全总结

| 安全维度 | 措施 |
|---------|------|
| **进程隔离** | Web 服务以普通用户运行，特权采集进程零网络暴露 |
| **最小权限** | moogo 用户无 sudo、无 Shell、无 Home 目录 |
| **数据完整性** | root 写采集数据（0644），Web 进程只读不可篡改 |
| **网络限制** | TCP 端口仅允许局域网访问，拒绝公网请求 |
| **管理鉴权** | 网关管理接口要求飞牛管理员权限 |
| **数据不出户** | 所有数据存储在 NAS 本地，不上传任何外部服务 |
| **原子写入** | 所有配置文件采用原子写入，防止数据损坏 |
| **无远程命令** | 进程间通信仅通过空文件触发，不可注入命令 |
