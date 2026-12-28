#!/bin/sh
set -eu
cd "$(dirname "$0")"

if [ "$(id -u)" -eq 0 ]; then
    echo '请用运行 RustDesk 的普通桌面用户执行安装。' >&2
    exit 1
fi

/usr/bin/python3 -c 'import tomllib, os, signal; os.pidfd_open; signal.pidfd_send_signal'
for cmd in /usr/bin/ip /usr/bin/ss; do
    if [ ! -x "$cmd" ]; then
        echo "缺少 $cmd，请安装 iproute2。" >&2
        exit 1
    fi
done

lib="$HOME/.local/lib/rustdesk-keepalive"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$lib" "$units"
cp rustdesk_keepalive.py "$lib/"
cp systemd/rustdesk-keepalive.service systemd/rustdesk-keepalive.timer "$units/"
systemctl --user daemon-reload
systemctl --user enable rustdesk-keepalive.timer
systemctl --user restart rustdesk-keepalive.timer
/usr/bin/python3 "$lib/rustdesk_keepalive.py" --check
