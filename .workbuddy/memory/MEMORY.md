# moogo 项目长期记忆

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

## 开发环境

### 测试机 A — 192.168.6.92（旧版 fnOS）
- 服务器：192.168.6.92:710，用户 wbc，飞牛 fnOS v1.2.1102
- 打包工具：fnpack 1.3.4（项目根目录 fnpack.exe）
- 签名文件：developer.key / developer.crt（项目根目录）
- 打包命令：`fnpack build --key ./developer.key --cert ./developer.crt`
- `--nosign` 打包的包在该机器上也可能安装失败，始终用签名打包

### 测试机 B — 192.168.5.186（新版 fnOS）
- SSH：端口 22，账号 fnos，密码 fnos
- 系统：fnOS v1.2.1202（Debian 12 bookworm），Python 3.11.2，Flask 3.1.3
- fnos 用户无 sudo 权限，但可用 `echo fnos | sudo -S <cmd>` 执行 sudo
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
