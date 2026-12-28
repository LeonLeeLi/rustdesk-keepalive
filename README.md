# RustDesk Keepalive

在 Linux 桌面切换网络、开关虚拟网卡（TUN）或更换代理节点后，RustDesk 有时仍显示离线。这个用户级 systemd 定时器会在网络稳定、被控端空闲时，触发 RustDesk 重新注册。

## 适用环境

- Linux、systemd 用户会话、统一控制组（cgroup v2）、Python 3.11 或更高版本，以及 iproute2 提供的 `ip` 和 `ss`。仅使用 Python 标准库。
- 已启用的 `rustdesk.service` 能在被控进程退出后自动将其拉起。脚本只处理当前用户在该服务下运行的 `/usr/lib/rustdesk/rustdesk --server`，通过 `/tmp/RustDesk-<UID>/ipc.pid` 定位进程。
- 已在 RustDesk 1.5.5、KDE Plasma 和 Throne 环境验证进程拉起。其他安装方式的路径和服务行为可能不同。仅运行 AppImage 或 Flatpak 的环境不适用。

## 安装与更新

先在本机终端执行只读检查。确认输出包含「服务端身份校验通过」后，再运行安装脚本。请使用普通桌面用户，无需 sudo。

```sh
git clone https://github.com/LeonLeeLi/rustdesk-keepalive.git
cd rustdesk-keepalive
python3 rustdesk_keepalive.py --check
```

```sh
sh install.sh
systemctl --user list-timers rustdesk-keepalive.timer
```

安装会覆盖同名脚本和两个用户级单元。更新时在仓库内运行 `git pull --ff-only` 和 `sh install.sh`。默认安装位置为 `~/.local/lib/rustdesk-keepalive/` 和 `~/.config/systemd/user/`。

## 触发与保护

1. 每次检查结束约 10 秒后再次采样，比较网卡、地址、路由、策略规则、KDE 系统代理以及 Throne 保存的节点和路由设置。首次采样只建立基线。
2. 检测到变化后至少等待 15 秒，期间再次变化会重新计时。通常在最后一次切换后约 20～30 秒触发。两次采样之间完成且恢复原状的切换可能被遗漏。
3. 即使网络配置不变，最近 120 秒内出现至少 3 条匹配的注册失败日志，跨度达到 15 秒且其后未见成功记录，也会触发恢复。
4. 检测到连接管理器或被控进程有已建立的连接时延后操作。进程身份不符、服务已主动停止或进程不存在时跳过。两次恢复至少间隔 90 秒。

**恢复会向被控进程发送 `SIGTERM`，由原有系统服务拉起新进程。** 会话检测可能漏判，也可能因长连接而推迟恢复。首次测试请在本机操作，避免把正在测试的远控连接当作唯一访问方式。

脚本不直接查询 RustDesk 在线状态。网络配置发生变化时，即使仍在线也可能刷新。只读检查能验证进程身份和采样情况，实际连通性请从另一台设备确认。脚本不会更改代理、路由或 RustDesk 配置，网络与代理采样结果仅以摘要形式保存在用户运行目录中。

## 诊断与停用

```sh
python3 ~/.local/lib/rustdesk-keepalive/rustdesk_keepalive.py --check
systemctl --user status rustdesk-keepalive.timer
journalctl --user -u rustdesk-keepalive.service -n 30 --no-pager
```

单次检查结束后 `rustdesk-keepalive.service` 显示 `inactive` 属于正常现象，定时器应显示 `active (waiting)`。若身份校验失败，先检查 `systemctl status rustdesk.service` 和被控进程的安装路径。

停用保活并保留 RustDesk 原有服务：

```sh
systemctl --user disable --now rustdesk-keepalive.timer
```

## 开发验证

```sh
python3 -m unittest discover -s tests -v
systemd-analyze --user verify systemd/rustdesk-keepalive.service systemd/rustdesk-keepalive.timer
```
