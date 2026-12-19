#!/bin/sh
# minishare 下载 / 视频流提速（Linux，root）
#
#   sh tune-network.sh            应用：BBR + fq、扩大收发缓冲、自适应 PMTU、
#                                 并撤掉旧版默认写进防火墙的 MSS=1220 钳制
#   sh tune-network.sh status     看当前生效的拥塞控制 / 队列 / 缓冲
#   sh tune-network.sh revert     恢复应用前备份的 sysctl 值，移除持久化配置
#
# 为什么是这些项：
#   * 大文件下载、视频缓冲是服务端往访客发大量数据。默认 cubic 把丢包当拥塞，
#     跨境 / 晚高峰链路只要丢 1% 吞吐就掉一大截；BBR 按带宽和 RTT 建模，丢包
#     不再直接砍窗口。fq 给 BBR 做 pacing，避免突发把中间队列打满。
#   * 手机端看视频会停停读读，tcp_slow_start_after_idle=0 让空闲后的连接
#     不从慢启动重来，重新缓冲起播更快。
#   * tcp_mtu_probing=1 在内核里自动探测 PMTU 黑洞，替代全局钳小 MSS。
#   * 32MB 缓冲上限给高延迟长肥管道留足窗口（普通网页连接仍按内核自动调节）。
set -eu

ETC="${MINISHARE_ETC:-/etc}"
SYSCTL_CONF="$ETC/sysctl.d/99-minishare-net.conf"
MODS_LOAD="$ETC/modules-load.d/minishare-net.conf"
MODULES_FILE="$ETC/modules"
BACKUP="$ETC/minishare-net-backup.conf"

say() { printf '%s\n' "$*"; }

[ "$(uname -s)" = "Linux" ] || { say "这个脚本只用于 Linux 服务器（当前：$(uname -s)）。"; exit 1; }
[ "$(id -u)" = "0" ] || { say "请用 root 运行：sudo sh $0 ${1:-apply}"; exit 1; }

# 旧版 minishare / enable-https.sh 可能写过的 MSS 钳制端口：
# Caddy 的 443、80，后端 SHARE_PORT，以及 NAT 模式记录的公网端口。
legacy_ports() {
  {
    echo 443
    echo 80
    for f in "$ETC/systemd/system/minishare.service" "$ETC/init.d/minishare"; do
      [ -f "$f" ] || continue
      sed -n 's/^[[:space:]]*\(export[[:space:]]*\)\{0,1\}\(Environment=\)\{0,1\}SHARE_PORT=["'\'']*\([0-9][0-9]*\).*/\3/p' "$f" | head -n 1
    done
    [ -f "$ETC/minishare-nat-port" ] && head -n 1 "$ETC/minishare-nat-port"
  } | grep -E '^[0-9]+$' | sort -u
}

# 删除旧版脚本按默认值加的精确规则（只删 set-mss 1220 的那条，不碰别的防火墙规则）
remove_legacy_mss() {
  removed=0
  for fw in iptables ip6tables; do
    command -v "$fw" >/dev/null 2>&1 || continue
    for port in $(legacy_ports); do
      for dir in out in; do
        if [ "$dir" = out ]; then
          set -- OUTPUT -p tcp --sport "$port"
        else
          set -- INPUT -p tcp --dport "$port"
        fi
        n=0
        while "$fw" -t mangle -C "$@" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220 2>/dev/null; do
          "$fw" -t mangle -D "$@" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220 2>/dev/null || break
          removed=$((removed + 1))
          n=$((n + 1))
          [ "$n" -ge 32 ] && break
        done
      done
    done
  done
  say "已移除旧版 MSS=1220 钳制规则：$removed 条"
}

case "${1:-apply}" in
  status)
    say "拥塞控制算法: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?')  (可用: $(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo '?'))"
    say "默认队列:     $(sysctl -n net.core.default_qdisc 2>/dev/null || echo '?')"
    say "PMTU 探测:    tcp_mtu_probing=$(sysctl -n net.ipv4.tcp_mtu_probing 2>/dev/null || echo '?')"
    say "发送缓冲上限: wmem_max=$(sysctl -n net.core.wmem_max 2>/dev/null || echo '?')  tcp_wmem=$(sysctl -n net.ipv4.tcp_wmem 2>/dev/null || echo '?')"
    say "接收缓冲上限: rmem_max=$(sysctl -n net.core.rmem_max 2>/dev/null || echo '?')  tcp_rmem=$(sysctl -n net.ipv4.tcp_rmem 2>/dev/null || echo '?')"
    if command -v tc >/dev/null 2>&1; then
      iface=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}' || true)
      [ -n "$iface" ] && say "出口网卡 $iface: $(tc qdisc show dev "$iface" 2>/dev/null | head -n 1)"
    fi
    exit 0
    ;;
  revert)
    if [ -f "$BACKUP" ]; then
      # 备份文件就是合法的 sysctl 配置文件；逐行恢复旧值
      while IFS= read -r line; do
        case "$line" in ''|\#*) continue ;; esac
        key=${line%%=*}; val=${line#*=}
        key=$(printf '%s' "$key" | tr -d ' '); val=$(printf '%s' "$val" | sed 's/^ *//')
        [ -n "$key" ] && [ -n "$val" ] && [ "$val" != "-" ] && sysctl -w "$key=$val" >/dev/null 2>&1 || true
      done < "$BACKUP"
      say "已按 $BACKUP 恢复应用前的 sysctl 值。"
    else
      say "没有找到备份 $BACKUP，未改动当前值。"
    fi
    rm -f "$SYSCTL_CONF" "$MODS_LOAD"
    say "已删除持久化配置；新开连接按当前值工作。"
    exit 0
    ;;
  apply) ;;
  *) say "用法: sh $0 [apply|status|revert]"; exit 2 ;;
esac

# ---- 1. 备份当前值（只在第一次备份，重复运行不覆盖原始值） ----
mkdir -p "$ETC/sysctl.d"
if [ ! -f "$BACKUP" ]; then
  : > "$BACKUP"
  for k in net.core.default_qdisc net.ipv4.tcp_congestion_control \
           net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem \
           net.ipv4.tcp_mtu_probing net.ipv4.tcp_slow_start_after_idle \
           net.core.somaxconn net.ipv4.tcp_max_syn_backlog; do
    v=$(sysctl -n "$k" 2>/dev/null || true)
    printf '%s = %s\n' "$k" "${v:--}" >> "$BACKUP"
  done
  say "已备份原值到 $BACKUP"
fi

# ---- 2. 加载模块，确认内核支持 BBR ----
command -v modprobe >/dev/null 2>&1 && { modprobe tcp_bbr 2>/dev/null || true; modprobe sch_fq 2>/dev/null || true; }
avail=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
use_bbr=0
case " $avail " in *" bbr "*) use_bbr=1 ;; esac

# ---- 3. 写持久化配置 ----
{
  say "# minishare 网络提速（由 tune-network.sh 生成；sh tune-network.sh revert 可撤销）"
  if [ "$use_bbr" = 1 ]; then
    say "net.core.default_qdisc = fq"
    say "net.ipv4.tcp_congestion_control = bbr"
  fi
  cat <<'EOF'
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 262144 33554432
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 4096
EOF
} > "$SYSCTL_CONF"

if [ "$use_bbr" = 1 ]; then
  mkdir -p "$ETC/modules-load.d"
  printf 'tcp_bbr\nsch_fq\n' > "$MODS_LOAD"
  # Alpine 的 OpenRC 读 /etc/modules（没有 modules-load.d 时开机不加载模块）。
  # 两处都写不冲突，内核不会重复加载同一个模块。
  if [ -f "$MODULES_FILE" ]; then
    grep -qx 'tcp_bbr' "$MODULES_FILE" || printf 'tcp_bbr\n' >> "$MODULES_FILE"
    grep -qx 'sch_fq' "$MODULES_FILE" || printf 'sch_fq\n' >> "$MODULES_FILE"
  fi
fi

# ---- 4. 立即生效：逐个写，个别键老内核不支持时不让整次调优失败 ----
apply_key() {
  sysctl -w "$1=$2" >/dev/null 2>&1 || say "  [跳过] 内核不接受 $1"
}
if [ "$use_bbr" = 1 ]; then
  apply_key net.core.default_qdisc fq
  apply_key net.ipv4.tcp_congestion_control bbr
  say "拥塞控制: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?')"
else
  say "内核没有可用的 bbr 模块（可用算法：${avail:-未知}），跳过拥塞控制切换；其余缓冲 / PMTU 设置照常应用。"
  say "  Debian/Ubuntu 可 apt-get install -y linux-modules-extra-\$(uname -r) 后重跑；Alpine 可 apk add linux-virt 或换带 bbr 的内核。"
fi
apply_key net.core.rmem_max 33554432
apply_key net.core.wmem_max 33554432
apply_key net.ipv4.tcp_rmem "4096 131072 33554432"
apply_key net.ipv4.tcp_wmem "4096 262144 33554432"
apply_key net.ipv4.tcp_mtu_probing 1
apply_key net.ipv4.tcp_slow_start_after_idle 0
apply_key net.core.somaxconn 4096
apply_key net.ipv4.tcp_max_syn_backlog 4096

# ---- 5. 给 BBR 换上 fq 队列（当前网卡立即生效；重启后由 default_qdisc 自动生效）----
if [ "$use_bbr" = 1 ]; then
  if command -v tc >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
    iface=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}' || true)
    if [ -n "$iface" ]; then
      if tc qdisc replace dev "$iface" root fq 2>/dev/null; then
        say "出口网卡 $iface 已切到 fq。"
      else
        say "tc 切换 fq 未成功（$iface）；BBR 仍可用内核自带 pacing，不影响生效。"
      fi
    fi
  else
    say "没装 tc（iproute2 包）：BBR 仍会生效，装了之后重跑本脚本可补上 fq。"
  fi
fi

# ---- 6. 撤掉旧版默认的 MSS=1220 钳制 ----
remove_legacy_mss

say ""
say "完成。新建立的连接立刻用新参数；浏览器里已开着的播放 / 下载连接要刷新页面或重连才会切换。"
say "用 sh $0 status 查看当前值，sh $0 revert 可撤销。"
