# moogo 项目长期记忆

## 严重 Bug：升级后"服务异常"——卸载脚本删用户组导致应用中心崩溃（v1.2.3 ~ v1.3.5）

**现象**：在应用中心界面覆盖安装（升级）后提示服务异常；应用被停掉、新文件没装上、不重启。此后停止/启动/状态检查/卸载全部报错（`code 10000`、nil pointer），应用中心却显示 running。

**根因**：fnOS 1.2.1202 的升级流程会执行**旧版本**的 `uninstall_callback`（证据：升级窗口内 `/var/log/apps/moogo.log` 被写入）。旧脚本里的 `groupdel moogo` 把 `config/privilege` 声明的用户组删掉，应用中心随后按 groupname 查组 → `appenvs.New` / `InstallFileToDisk` 空指针崩溃。

**修复（1.3.6 起）**：`cmd/uninstall_callback` 不再 `userdel` / `groupdel`。应用用户和用户组由飞牛按 privilege 管理，脚本里一律不要增删。

**注意事项**：
- 已安装 1.3.5 及更早版本的机器，**不能直接覆盖升级**（旧脚本仍会执行）→ 必须先在界面卸载，再全新安装 1.3.6+；从 1.3.6 起覆盖升级才安全。
- 修复后若仍需恢复：`groupadd -g <原gid> moogo && usermod -aG moogo moogo` 后应用中心操作即恢复（实测有效）。
- `appcenter-cli install-fpk` 对已安装应用只提示 "is installed"，**不会升级**；`appcenter-cli uninstall` 一律被拒（要求从界面卸载）。覆盖升级和卸载只能在界面操作，命令行只适合全新安装。

## 已知 Bug：fnOS v1.2.1102 appcenter wizard/uninstall 空数组导致安装失败

**现象**：FPK 安装报错 `code 10111: runtime error: invalid memory address or nil pointer dereference, Data:(*vo.WizardData)(nil)`

**根因**：fnOS v1.2.1102 的 appcenter 后端在处理安装流程时，会解析所有 wizard 文件。当 `wizard/uninstall` 为空数组 `[]` 时，WizardData 结构体未初始化，后续访问触发空指针 panic。

**复现条件**：
- fnOS v1.2.1102（也可能影响其他版本）
- FPK 包中 `wizard/uninstall` 内容为 `[]`
- 使用 `appcenter-cli install-fpk` 或 `install-local` 安装

**不影响的情况**：
- `wizard/uninstall` 有实际向导内容（非空数组）→ 安装正常
- `wizard/install` 有内容不受影响（问题只在 uninstall）

**规避方案**：`wizard/uninstall` 必须包含至少一个向导步骤，不能写 `[]`。如果不需要卸载向导，可以放一个纯 tips 展示步骤。

## 开发规范（用户指定）
- 飞牛官方开发规范：https://developer.fnnas.com/llms.txt 与 https://developer.fnnas.com/llms-full.txt
- 改 manifest / config / wizard / cmd 脚本 / ui/config，或排查 appcenter 安装、升级、卸载异常时，先对照这两份规范。

## 开发环境

### 测试机 A — 192.168.6.92（旧版 fnOS）
- 服务器：192.168.6.92:710，用户 wbc，飞牛 fnOS v1.2.1102
- 打包工具：fnpack 1.3.4（项目根目录 fnpack.exe）
- 签名文件：developer.key / developer.crt（项目根目录）
- 打包命令：`fnpack build --key ./developer.key --cert ./developer.crt`
- `--nosign` 打包的包在该机器上也可能安装失败，始终用签名打包

### 测试机 B — 192.168.5.186（新版 fnOS）
- SSH：端口 22，账号 fnos，密码 fnos
- 系统：fnOS v1.2.1202（Debian 12 bookworm），Python 3.11.2（系统 Python 里还留有旧版 moogo 装的 Flask 3.1.3，1.3.0 起不再使用）
- **当前代码版本 1.3.24（2026-12-25，UI 优化四项：管理页深色模式、三页统一主色与字体、键盘焦点样式与可点击元素的键盘操作、小字对比度、管理页确认框改页面内弹窗、扫描与保存按钮防重复；已签名打包 `moogo-1.3.24.fpk`，提交与 tag 见当日日志，未上 NAS）**；1.3.23（2026-12-24，导航页搜索引擎改用官方图标 + 1.3.22 导航页改版，已签名打包 `moogo-1.3.23.fpk`，已提交 dfaff5d 并推送 tag v1.3.23，未上 NAS）；1.3.22 = 导航页改版（搜索框居中、时间问候语、卡片区标题与数量，此前未提交，随 1.3.23 一并提交）；历史：1.3.21（新发现的服务默认是否显示可由用户在管理页「卡片管理」顶部的「新发现的服务」开关设置，默认不显示；设置存 `nav_items.json` 顶层 `new_card_visible`，接口 `POST /api/nav/new-card-visible` 仅网关侧；已签名打包 `moogo-1.3.21.fpk`，已提交 838942c 并推送 tag v1.3.21，未上 NAS）**；1.3.20 = 安全入口路径可在管理页查看/修改（已提交 5f5c598 并推送 tag v1.3.20，未上 NAS）；1.3.19 = 新增导入浏览器书签（已提交 727c79d 并推送 tag v1.3.19，未上 NAS）；1.3.18 = 1.3.16 功能仅改版本号，已提交（59c1b95）并推送 tag v1.3.16、v1.3.18；用户真机验证过的是 1.3.12；**不要打 v1.3.17 tag**。
- 1.3.17（安全入口路径可在管理页修改/随机生成 + 防猜测限速 + 修复路径含单引号启动失败）做完后用户于 2026-12-24 要求退回，代码已 `git stash`（`stash@{0}`，7 个代码文件），测试脚本备份 `test_wsgi_local_v1317.py`（gitignore），`moogo-1.3.17.fpk` 在项目根目录。其中「管理页修改安全入口」已在 1.3.20 重新实现；防猜测限速与启动参数改文件传递仍未做。
- **安全入口路径（v1.3.20 起）**：存在 `access_settings.json` 的 `secret_path`（空串 = 关闭）；配置里没有该键时回退到向导值（`server.ENV_SECRET_PATH` → `access_store.init_from_env(raw_password, raw_secret)` → `_env_secret`），所以从旧版升级行为不变、无需启动时写文件。导航页每个请求用 `access_store.get_secret_path()`，保存即生效。`POST /api/access` 的 `secret_path` 不传 = 不修改；`password_enabled` 不传也保持原值（只改路径的请求不能把密码开关冲掉）。校验规则见 `access_store.SECRET_PATH_RE`（字母、数字和 - _ . ~，长度 1–64 位），且不能是 `login` / `logo.png` / `.` / `..`；路径变化时更换 `session_key`（已登录的密码会话也被退出，用户同意）。前端 `saveSecret()` 只在路径变化时才发送；旧版向导填的特殊字符路径不校验、原样显示。
- fnos 用户无 sudo 权限，但可用 `echo fnos | sudo -S <cmd>` 执行 sudo
- paramiko 执行 sudo 时把密码和脚本一起写入标准输入（`sudo -S -p '' bash -s`），不要用 `bash -c '...'` 包裹含引号的命令
- 远程 `pkill -f` 要写成 `[s]canner_worker.py` 这种形式，否则会匹配到自己的命令行把会话杀掉
- appcenter-cli 版本 1.0.3，路径 /usr/local/bin/appcenter-cli
- wizard/uninstall 空数组 `[]` 在 v1.2.1202 上**不会**导致安装失败（bug 已修复）
- appcenter 安装目录结构：`/vol1/@appcenter/<appname>/`（app.tgz 解压内容）
  - 持久数据：`/vol1/@appdata/<appname>/`
  - 配置：`/vol1/@appconf/<appname>/`
  - 临时：`/vol1/@apptemp/<appname>/`
  - 日志：`/var/log/apps/<appname>.log`（appcenter 日志在 `/var/log/trim_app_center/`）

## 关键修复：config/privilege run-as 必须为 root

**问题**：moogo 的 main 脚本内部通过 `su -s /bin/bash moogo -c "..."` 降权启动页面服务。如果 `config/privilege` 中 `run-as` 设为 `moogo`（或 `package`），appcenter 会以 moogo 用户身份执行 main 脚本，导致 `su` 要求密码 → `su: Authentication failure` → 启动失败（error code 10500/10330）。

**正确配置**：
```json
{
  "defaults": {
    "run-as": "root"
  },
  "username": "moogo",
  "groupname": "moogo"
}
```

**原理**：appcenter 的 `trim_app_center` 服务以 root 运行，根据 privilege 配置的 `run-as` 决定 cmd/main 的执行用户。设为 root 后 main 脚本以 root 运行，内部 `su` 降权不需要密码。

**注意**：`appcenter-cli start moogo` 可能返回 error code 10500，但应用实际已正常启动（因为 main 脚本的退出码与 appcenter 的预期不完全一致）。以 `appcenter-cli status moogo` 显示 `running` 和 `curl http://127.0.0.1:9800/` 返回 200 为准。

## 架构约定：零第三方依赖（v1.3.0 起）

- 应用**只允许使用 Python 标准库**，不得新增 pip 依赖，`cmd/main` 不做任何安装。
- 路由 / 请求 / 响应用 `app/wsgi_mini.py`（App、Request、Response）；新增视图写成 `def view(req):` 并返回 `Response` / `Response.json(...)`。
- 导航相关 API 统一在 `server.py` 的 `_register_nav_api(target, prefix, guard, extended)` 注册：公开端口只提供只读 + 排序相关接口，管理类接口仅网关侧。
- 本地回归：`python test_wsgi_local.py [安全入口]`（数据目录在系统临时目录，可带参数测试安全入口）。

## 卡片来源与书签导入（v1.3.19 起）
- 卡片 `source_type`：扫描类（系统服务/docker/飞牛应用）+ `manual`「手动创建」+ `imported`「外部导入」；`_is_user_card` 标识后两者，扫描比对/离线判定/补图标都不碰它们。
- 书签卡片 ID `bm_<sha1(url)[:12]>`，不占端口；图标文件统一 `<卡片id>.png`。导入卡片 `host`/`folder` 为展示字段，文件夹**不做分类**（用户决定）。
- 导入接口仅网关侧：`POST /api/nav/import/preview`（体=书签字节）、`/import/commit`（体=一行 JSON + 换行 + 文件字节），上限 5MB。解析在 `app/bookmark_import.py`。

## 命名约定（用户指定，2026-12-23）
- 管理页里导航页上的每个入口叫**「卡片」**，第一个标签页叫**「卡片管理」**，不要再用「导航标签 / 标签」称呼（易与浏览器标签页混淆）。代码里的 `nav` 命名（路由、`nav_items.json`）保持不变。

## 管理页前端约定（admin_page.html，2026-12-23 起）
- 请求统一走 `readJSON` / `fetchJSON` / `sendJSON`；改卡片字段用 `setItemFields(id, patch)`。**后端写接口失败是 HTTP 200 + `{"ok": false}`，必须检查响应体的 `ok`**。
- 行内 `onclick` / `onchange` 不要拼接用户输入（名称、备注等），一律放 `data-*` 属性再读取；只允许拼服务端生成的 `item.id`。
- 后台批量接口（后端一次处理多个 id）尚未做，用户决定暂缓；做时必须放在 `_register_nav_api` 的 `if not extended: return` 之后，防止公开端口暴露写接口。

## 打包约定
- **每次本地打包（fnpack build）前必须把版本号升一个补丁位**（如 1.3.2 → 1.3.3），除非用户明确说这次不要升。
- 版本号需同步三处：`manifest` 的 `version`、`app/server.py` 的 `APP_VERSION`（健康检查接口返回）、`README.md` 中的文件名示例。
- 打包后把 `moogo.fpk` 重命名为 `moogo-<版本>.fpk`。
- **manifest 的更新说明键名**：源码里写 `changelog`；`fnpack build` 打包后会把它改写成 `bscsoqamw` 并回写源码 manifest，属正常现象，不要手动改回去，也不要据此认为字段名写错。

## 手机飞牛 App 内打开外链：用官方 JS SDK（v1.3.11 起）
- 管理页入口是 `type: iframe`，手机 App 里运行在内嵌 WebView，`target="_blank"` 不会被响应。需要唤起系统浏览器时用 `@trimjs/web-app` 的 `sdk.openURL(url, '_blank')`（移动端调原生 `openSystemBrowser`）。
- SDK 已内置为 `app/trimapp.js`（v0.7.0，纯 ESM），网关路由 `GET /app/moogo/trimapp.js`；manifest 已声明 `micro_app=true`（SDK 必需）。版本要求 fnOS ≥ 1.2.0401、飞牛 App ≥ 1.34.0，低于则自动回退 `window.open`。
- 页面里的用法见 `admin_page.html` 的 `openNavPage`：**仅在 `isFnosMobileApp()` 为真时才 preventDefault**，普通浏览器保持原生 `<a target=_blank>`；读 `sdk.isWeb` 前必须先 await `sdk.initPromise`（构造时默认 true）。
- 验证此类页面行为用 CDP 实时驱动（Node 22 自带 WebSocket + 无头 Edge `--remote-debugging-port`）；`--virtual-time-budget` 对动态 import 等真实网络请求不可靠。
