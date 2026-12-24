# 牛达 MooGo

> 飞牛 fnOS 专用一键导航 — 自动检测 NAS 上的应用与端口，生成导航页，局域网内一键直达所有 Web 服务。

## 它解决什么问题

飞牛 NAS 上装了很多应用（影视、下载器、Syncthing、Docker 容器……），每个都有不同的端口。要用的时候得记端口号、手动输地址，或者翻飞牛应用中心一个个找。

**牛达**自动扫描所有监听端口，识别出是飞牛应用、Docker 容器还是系统服务，探测哪些有 Web 界面，然后生成一个导航页。局域网内手机、平板、电脑打开就能一键直达。

## 功能

### 端口检测引擎

- 解析 `ss -tunlp` 获取所有监听端口、PID、进程
- **三层识别**：
  - **飞牛应用** — 通过 `/proc/<pid>/cmdline` 反查 `/var/apps/*/manifest`，获取应用真名和图标
  - **Docker 容器** — 通过 `/proc/<pid>/cgroup` 匹配容器 ID，获取容器名和端口映射
  - **系统服务** — 内置飞牛系统服务映射表（nginx、sshd、smbd 等）
- **可达性分级**：对外（0.0.0.0）/ 容器网（172.x）/ 仅本机（127.0.0.1）
- **Web 探测**：对对外端口尝试 HTTP/HTTPS 请求，提取网页标题，过滤非 Web 端口

### 公开导航页（9800 端口）

- 局域网内任何设备直接访问，无需登录飞牛
- 科技风暗色 UI，卡片式展示
- 卡片数据持久化到 JSON 文件，打开秒加载
- 后台扫描发现新端口后自动标记"NEW"
- 新发现的卡片点击一次后自动转为正常状态
- 4 种排序策略：
  - **端口号排序** — 按端口号从小到大
  - **点击次数排序** — 常用的排前面
  - **添加顺序排序** — 先发现的排前面
  - **自由排序** — 拖拽卡片自定义位置
- 图标自动获取：飞牛应用图标 + favicon 下载
- 安全入口保护（可选）
- 安全密码保护（安装时必须设置，可在管理页关闭）

### 管理页面（飞牛网关）

- 嵌入飞牛桌面，需登录飞牛系统访问
- **卡片管理**（主功能）：
  - 扫描新服务
  - 批量选择 / 批量显示 / 批量隐藏 / 批量删除
  - 手动创建卡片（填 URL + 端口 + 名称，可直接带上自定义图标）
  - 导入浏览器书签（HTML 文件）：预览后勾选网址批量生成卡片，自动识别重复与本机已有服务，外部网站图标后台自动获取
  - 按来源筛选卡片（系统服务 / Docker / 飞牛应用 / 手动创建 / 外部导入）
  - 编辑卡片名称、备注、点击次数
  - 自定义卡片图标：选择或拖拽本地图片（PNG / JPG / WEBP / GIF / SVG / ICO，≤512KB），随时恢复自动获取
  - 控制每张卡片是否显示在导航页
- **端口检测**：
  - 统计卡片（总端口数 / 对外 / Docker / 飞牛应用 / 系统服务等）
  - 端口表格（协议 / 地址 / 端口 / 进程 / 来源 / 可达性 / Web 链接）
  - 搜索 + 快速过滤
- **飞牛应用列表**：
  - 飞牛应用中心安装的应用
  - Docker 容器列表

### 安全密码

安装向导中**必须设置**安全密码（4–64 位）。开启后，打开导航页会先进入密码页，输入正确后进入导航页；同一设备 24 小时内免输。

- **安装后修改或关闭**：管理页 → 「访问安全」，可以修改密码、退出所有已登录设备，或关闭「需要安全密码」改为允许直接访问
- **已登录的设备**：导航页右上角的锁形按钮可立即锁定，重新打开需再次输入密码
- **防猜解**：同一设备连续输错 5 次，锁定 5 分钟
- **从旧版本升级**：默认仍是允许直接访问，需要时在管理页开启（开启前先填写密码）

### 安全入口

安装时可配置安全入口路径，安装后也可在管理页 →「访问安全」中查看和修改（支持随机生成，保存后立即生效，旧链接随即失效）：

- **留空** — 直接访问 `http://IP:端口/` 打开导航页
- **填写（如 `mypath`）** — `http://IP:端口/` 返回 `are you ok ?`，只有 `http://IP:端口/mypath` 才能打开导航页（设 24h cookie，API 请求放行）
- **路径要求** — 字母、数字和 `- _ . ~`，1–64 位

管理页修改安全入口后，旧链接和旧的访问凭证立即失效，已打开导航页的设备需要用新地址重新访问；已输入安全密码的设备也需要重新登录。

安全入口与安全密码相互独立，也可以同时开启：此时需先访问安全入口，再输入安全密码。

### 安装/卸载向导

- **安装向导**：配置导航页端口 + 安全密码（必填）+ 安全入口路径（可选）
- **卸载向导**：选择是否清除导航配置数据（默认保留，重装恢复）

## 技术架构

```
飞牛网关 (:5666)                         局域网 (:9800)
    │                                       │
    ▼                                       ▼
/app/moogo → Unix Socket           TCP 端口 → public_app
    │                                       │
    ▼                                       ▼
  app (标准库 WSGI)                  public_app (标准库 WSGI)
  ├─ 端口检测（全功能）              ├─ 导航页（只读）
  ├─ 卡片管理                          ├─ /api/nav/config
  ├─ 飞牛应用列表                    ├─ /api/nav/click
  └─ 管理 API                        └─ 安全入口检查 + 安全密码检查
```

- **Python 3 标准库，零第三方依赖** — 使用飞牛系统自带 Python 3.11，启动时不需要 pip 安装任何包，无外网也能启动
- **自研微型 WSGI 框架（`wsgi_mini.py`）** — 路由 / 请求 / 响应约 250 行，仅实现本项目用到的能力
- **Unix Socket WSGI** — 自定义实现，不依赖 wsgiref.simple_server
- **TCP 多线程** — `ThreadingMixIn` + `WSGIServer`，后台扫描不阻塞前端
- **JSON 持久化** — 卡片数据、排序策略、点击统计存在 `nav_items.json`
- **前端独立 HTML** — `admin_page.html` / `nav_page.html`，无构建步骤

## 文件结构

```
moogo/
├── manifest                    # 应用身份：appname=moogo
├── config/
│   ├── privilege               # 权限：run-as=root
│   └── resource                # 资源声明
├── app/
│   ├── server.py               # 主服务：WSGI 服务器 + API 路由
│   ├── wsgi_mini.py            # 零依赖微型 WSGI 框架（路由 / 请求 / 响应）
│   ├── port_scanner.py         # 端口检测引擎（ss 解析 + 三层识别）
│   ├── nav_store.py            # 卡片持久化管理 + 排序逻辑
│   ├── access_store.py         # 导航页安全密码：设置存储、登录会话、失败限速
│   ├── admin_page.html         # 管理页面（飞牛网关）
│   ├── nav_page.html           # 公开导航页（9800 端口）
│   ├── login_page.html         # 安全密码输入页（9800 端口）
│   ├── logo.png                # 应用 logo
│   └── ui/
│       ├── config              # 桌面入口配置
│       └── images/             # 桌面图标
├── cmd/                        # 生命周期脚本
│   ├── main                    # 启停脚本
│   ├── install_init/callback   # 安装前/后
│   ├── upgrade_init/callback   # 升级前/后
│   ├── uninstall_init/callback # 卸载前/后
│   └── config_init/callback    # 配置前/后
├── wizard/
│   ├── install                 # 安装向导（端口 + 安全密码 + 安全入口）
│   └── uninstall               # 卸载向导（是否清除数据）
├── ICON.PNG                    # 64x64 应用图标
└── ICON_256.PNG                # 256x256 应用图标
```

## 安装

### 方式一：飞牛应用中心

1. 将 `moogo-1.3.21.fpk` 文件传到飞牛 NAS
2. 打开飞牛桌面 → 应用中心 → 右上角「手动安装」
3. 选择 FPK 文件，按向导设置安全密码（必填），并配置端口和安全入口

### 方式二：SSH 命令行

```bash
scp moogo-1.3.21.fpk fnos@<飞牛IP>:/tmp/
ssh fnos@<飞牛IP>
sudo appcenter-cli install-fpk /tmp/moogo-1.3.21.fpk
sudo appcenter-cli start moogo
```

## 使用

| 访问方式 | 地址 | 需要登录 | 说明 |
|----------|------|----------|------|
| 飞牛桌面 | 点击「牛达 MooGo」图标 | 是 | 管理页面（端口检测 + 卡片管理） |
| 局域网导航页 | `http://<飞牛IP>:9800/` | 安全密码（开启时） | 公开导航页（无安全入口时），需先输入安全密码 |
| 局域网导航页 | `http://<飞牛IP>:9800/<安全入口>` | 安全密码（开启时） | 公开导航页（有安全入口时） |

安全密码关闭时无需任何验证即可打开。

### 管理页面操作

1. **卡片管理 Tab** → 点击「扫描新服务」自动发现端口
2. 新发现的卡片默认不显示，在「未显示」列表打开「显示」开关开启；也可用页面上方的「新发现的服务」开关改为默认直接显示
3. 可批量操作、编辑、删除、手动创建
4. 切换排序策略（端口号 / 点击次数 / 添加顺序 / 自由排序）

### 导航页操作

- 打开 `http://<飞牛IP>:9800/` 或 `http://<飞牛IP>:9800/<安全入口>`
- 点击卡片直接跳转到对应服务
- 自由排序模式下可拖拽卡片调整位置
- 新发现的卡片点击一次后自动转为正常状态

## 开发

### 环境要求

- [fnpack](https://developer.fnnas.com/docs/cli/fnpack/) — FPK 打包工具（见下方安装步骤）
- Python 3（开发用，飞牛设备自带 3.11；应用本身零第三方依赖）

### 安装 fnpack

fnpack 是飞牛官方打包工具，支持 Windows / Linux / macOS。

**Windows：**

1. 下载 [fnpack-1.3.4-windows-amd64](https://static2.fnnas.com/fnpack/fnpack-1.3.4-windows-amd64)
2. 重命名为 `fnpack.exe`，放到项目根目录或加入系统 PATH
3. 验证：在命令行执行 `fnpack.exe --help`

**Linux / macOS：**

```bash
# 下载对应架构的二进制（以 Linux x86 为例）
curl -fsSL -o fnpack https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64
chmod +x fnpack
sudo mv fnpack /usr/local/bin/fnpack
fnpack --help
```

> macOS 首次运行如被系统拦截，到「系统设置 → 隐私与安全性」点击「仍要打开」。

### 本地打包

在项目根目录执行：

```bash
cd moogo

# 确保生命周期脚本有执行权限（Linux / macOS 需要，Windows 跳过）
chmod +x cmd/* wizard/*

# 打包（本地调试用无签名包，不能上架飞牛应用中心）
fnpack build --nosign
```

打包成功后会在项目根目录生成 `moogo.fpk`，可重命名为带版本号的文件：

```bash
# Linux / macOS
mv moogo.fpk moogo-1.3.21.fpk

# Windows PowerShell
Rename-Item moogo.fpk moogo-1.3.21.fpk
```

> 正式发布需签名打包，参考飞牛[应用签名文档](https://developer.fnnas.com/docs/quick-started/app-signing/)。

### GitHub Actions 自动打包

项目已配置 GitHub Actions（`.github/workflows/build-fpk.yml`），支持两种触发方式：

- **打 Tag 自动打包**：推送 `v1.0.1` 格式的 tag，自动打包并发布 GitHub Release
- **手动触发**：在 GitHub 仓库 → Actions → Build FPK → Run workflow

打包前会自动校验 tag 版本与 `manifest` 中的 `version` 是否一致，不一致会报错终止。

```bash
# 打 tag 触发自动打包（确保 manifest 中 version 与 tag 一致）
git tag v1.3.21
git push origin v1.3.21
```

### 安装到飞牛设备

```bash
# 传到飞牛设备
scp moogo-1.3.21.fpk fnos@<飞牛IP>:/tmp/
ssh fnos@<飞牛IP>

# 安装并启动
sudo appcenter-cli install-fpk /tmp/moogo-1.3.21.fpk
sudo appcenter-cli start moogo
```

也可以通过飞牛桌面操作：应用中心 → 右上角「手动安装」→ 选择 FPK 文件 → 设置安全密码，并按向导配置端口和安全入口。

### 持久化数据

```
/vol1/@appdata/moogo/
├── nav_items.json          # 卡片数据 + 排序策略 + 点击统计
├── access_settings.json    # 安全密码（仅存哈希）、登录签名密钥与安全入口路径
├── icons/                  # 下载的应用图标
├── app.log            # 日志
└── app.pid            # PID
```

## 系统要求

- 飞牛 fnOS ≥ 1.1.3100
- 架构：all（纯 Python，不分 x86/arm）

## 待办

接下来要完善：

1. 优化管理页的编辑界面美化
2. 优化导航页的布局

## 作者

**哈尔冰**

GitHub: [https://github.com/wbc389561407/moogo](https://github.com/wbc389561407/moogo)

## License

MIT
