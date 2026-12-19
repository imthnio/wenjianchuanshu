#!/bin/sh
# minishare 一键开启 HTTPS
# 两种模式：
#   普通 VPS：Caddy 监听 80/443，自动申请 Let's Encrypt 证书（不用 Cloudflare）
#   NAT 机器（80/443 从外网连不进来）：跟随第一步，Caddy 直接复用安装时的端口，
#            证书走 Cloudflare DNS 验证申请（需要一个 Cloudflare API 令牌）
# 用法：sh enable-https.sh，按提示回答几个问题
set -eu

echo "==================================="
echo " minishare 一键开启 HTTPS"
echo "==================================="
echo ""

# ---- 必须是 root ----
if [ "$(id -u)" != "0" ]; then
  echo "请用 root 运行：先执行 sudo -i，再粘贴命令。"
  exit 1
fi

# 查域名解析到的 IP：精简版 Alpine 默认没有 getent（它在 musl-utils 包里，
# 小鸡模板一般不装），getent 不可用就换 python3（装 minishare 时必装了 python3）
dns_ip() { # 用法: dns_ip 域名 4|6
  _di_domain="$1" _di_ver="$2"
  if command -v getent >/dev/null 2>&1; then
    if [ "$_di_ver" = "6" ]; then
      getent hosts "$_di_domain" 2>/dev/null | awk '$1 ~ /:/ {print $1; exit}'
    else
      getent hosts "$_di_domain" 2>/dev/null | awk '$1 ~ /^[0-9.]+$/ {print $1; exit}'
    fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$_di_domain" "$_di_ver" 2>/dev/null <<'EOF'
import socket, sys
fam = socket.AF_INET6 if sys.argv[2] == "6" else socket.AF_INET
try:
    for a in socket.getaddrinfo(sys.argv[1], None, fam, socket.SOCK_STREAM):
        print(a[4][0])
        break
except Exception:
    pass
EOF
  fi
}

# 可选：把公网端口的 TCP MSS 钳小（只有显式设置 SHARE_MSS 才启用，默认不钳）。
# Python 只钳自己 listen 的套接字。换成 Caddy 之后，访客连的是 Caddy，
# 大包被 PMTU 黑洞丢掉时，上传会一直停在某个百分比。默认钳到 1220 会让
# 所有访客的连接都只发 1220 字节的段，白白损失吞吐，所以改成按需开启：
# 只有链路确实有 PMTU 黑洞时才用 SHARE_MSS=1220 运行本脚本。规则已存在就跳过。
clamp_public_mss() {
  _mss="${SHARE_MSS:-0}"
  if [ "$_mss" = "0" ] || [ -z "$_mss" ]; then
    return 0
  fi
  for _fw in iptables ip6tables; do
    if ! command -v "$_fw" >/dev/null 2>&1; then
      continue
    fi
    for _p in "$@"; do
      "$_fw" -t mangle -C OUTPUT -p tcp --sport "$_p" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$_mss" 2>/dev/null \
        || "$_fw" -t mangle -A OUTPUT -p tcp --sport "$_p" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$_mss" 2>/dev/null \
        || true
      "$_fw" -t mangle -C INPUT -p tcp --dport "$_p" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$_mss" 2>/dev/null \
        || "$_fw" -t mangle -A INPUT -p tcp --dport "$_p" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$_mss" 2>/dev/null \
        || true
    done
  done
  return 0
}

# ---- 问 1：域名 ----
echo "提示：建议用子域名，例如 file.example.com；"
echo "主域名（如 example.com）留着以后做别的用，子域名可以建很多个、每个服务一个。"
echo "（先去域名服务商把这个子域名的 A 记录指到这台 VPS，IPv6 则用 AAAA 记录，灰色云/仅 DNS）"
echo ""
DOMAIN=""
while [ -z "$DOMAIN" ]; do
  printf "你的域名是什么？（例如：file.example.com）\n> "
  read -r DOMAIN || { echo ""; echo "输入已取消。"; exit 1; }
  DOMAIN="$(printf '%s' "$DOMAIN" | tr -d '[:space:]' | tr 'A-Z' 'a-z')"
  DOMAIN="${DOMAIN#https://}"
  DOMAIN="${DOMAIN#http://}"
  DOMAIN="${DOMAIN%%/*}"
  DOMAIN="${DOMAIN%.}"
  case "$DOMAIN" in
    ''|*[!a-z0-9.-]*|-*|*-|*..*|.*|*.)
      echo "域名格式无效，请只填域名本身（例如：file.example.com，不要带端口或路径）。"
      DOMAIN=""
      ;;
    *.*) ;;
    *)
      echo "域名格式无效，请输入完整域名（例如：file.example.com）。"
      DOMAIN=""
      ;;
  esac
done
echo "域名：$DOMAIN"
echo ""

# ---- 确认 minishare 已安装，并找出它的端口和监听地址 ----
SRV_FILE=""
if [ -f /etc/systemd/system/minishare.service ]; then
  SRV_FILE="/etc/systemd/system/minishare.service"
elif [ -f /etc/init.d/minishare ]; then
  SRV_FILE="/etc/init.d/minishare"
fi
if [ -z "$SRV_FILE" ]; then
  echo "没检测到 minishare，请先装好 minishare 再来开 HTTPS。"
  exit 1
fi
PORT="$(grep -o 'SHARE_PORT=[^ ]*' "$SRV_FILE" 2>/dev/null | head -n 1 | cut -d= -f2 | tr -d '"' || true)"
case "$PORT" in ''|*[!0-9]*)
  # 之前这里静默 fallback 到 18080：服务文件损坏/被手工改坏时，
  # 脚本会拿着错误的端口继续配 Caddy、生成错误的访问地址。
  # 读不到就直接报错，别猜。
  echo "读不到 minishare 的端口配置（$SRV_FILE 里没有 SHARE_PORT），请先重装 minishare 再运行。"
  exit 1 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "minishare 的端口配置无效（${PORT}），请先重装 minishare 再运行。"
  exit 1
fi
echo "检测到 minishare 端口：${PORT}（HTTPS 会跟随这个端口）"
echo ""

# ---- 问 2：IPv4 还是 IPv6（默认跟随 minishare 的监听地址） ----
SRV_HOST="$(grep -o 'SHARE_HOST=[^ ]*' "$SRV_FILE" 2>/dev/null | head -n 1 | cut -d= -f2 | tr -d '"' || true)"
DETECTED_VER=4
case "$SRV_HOST" in *:*) DETECTED_VER=6 ;; esac
IPVER="${IPVER:-$DETECTED_VER}"
if [ -t 0 ] && [ -z "${NONINTERACTIVE:-}" ]; then
  printf "域名解析用 IPv4 还是 IPv6？（跟装 minishare 时保持一致）[%s]：" "$DETECTED_VER"
  read -r ans || ans=""
  case "$ans" in
    6) IPVER=6 ;;
    4) IPVER=4 ;;
  esac
  echo ""
fi

# ---- 问 3：是不是 NAT 机器 ----
# 自动检测：本机出口 IP 和公网 IP 不一致，多半是 NAT
NAT_DETECTED=0
if [ "$IPVER" = "4" ]; then
  PUBIP_EARLY="$(curl -4 -s --max-time 10 ifconfig.me 2>/dev/null || curl -4 -s --max-time 10 api.ipify.org 2>/dev/null || true)"
  SRCIP="$(ip route get 1.1.1.1 2>/dev/null | grep -o 'src [0-9.]*' | head -n 1 | awk '{print $2}' || true)"
  if [ -z "$SRCIP" ] && command -v python3 >/dev/null 2>&1; then
    # 精简系统可能没装 iproute2（没有 ip 命令），用 python 拿本机出口 IP
    SRCIP="$(python3 - 2>/dev/null <<'EOF'
import socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("1.1.1.1", 80))
    print(s.getsockname()[0])
except Exception:
    pass
EOF
)"
  fi
  if [ -n "$PUBIP_EARLY" ] && [ -n "${SRCIP:-}" ] && [ "$PUBIP_EARLY" != "$SRCIP" ]; then
    NAT_DETECTED=1
  fi
fi
NAT=0
if [ -t 0 ] && [ -z "${NONINTERACTIVE:-}" ]; then
  if [ "$NAT_DETECTED" = "1" ]; then
    echo "检测到这台机器是 NAT（内网 IP 出网），80/443 可能从外网连不进来。"
    printf "用 NAT 模式开启 HTTPS 吗？（Caddy 直接用端口 %s，证书走 Cloudflare DNS 申请）[Y/n]：" "$PORT"
    read -r ans || ans=""
    case "$ans" in n|N) NAT=0 ;; *) NAT=1 ;; esac
  else
    printf "这是 NAT 机器吗？（80/443 从外网连不进来那种；是就输入 y）[y/N]："
    read -r ans || ans=""
    case "$ans" in y|Y) NAT=1 ;; *) NAT=0 ;; esac
  fi
  echo ""
fi
if [ "$NAT" = "1" ] && [ "$IPVER" = "6" ]; then
  echo "NAT 模式目前只支持 IPv4，请用 IPv4 重装 minishare 后再试。"
  exit 1
fi
ORIG_PORT="$PORT"
if [ "$NAT" = "1" ] && [ -f /etc/minishare-nat-port ]; then
  # 只有 minishare 当前仍被收在 127.0.0.1（即之前跑过本脚本的 NAT 模式），
  # 才沿用上次保存的 HTTPS 公开端口；若监听地址不是 127.0.0.1，
  # 说明用户后来重装/改了端口，用服务文件里的新端口（文末会更新保存文件）。
  case "${SRV_HOST:-}" in
    127.0.0.1)
      PORT="$(cat /etc/minishare-nat-port)"
      case "$PORT" in ''|*[!0-9]*) echo "保存的 HTTPS 端口无效。"; exit 1 ;; esac
      if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then exit 1; fi
      ;;
  esac
fi
if [ "$NAT" = "1" ]; then
  echo "使用 NAT 模式：https://$DOMAIN:$PORT"
else
  echo "使用普通模式：https://${DOMAIN}（80/443）"
fi
echo ""

# ---- [1] 检查域名解析 ----
echo "[1] 检查域名解析…"
if [ "$IPVER" = "6" ]; then
  PUBIP="$(curl -6 -s --max-time 10 ifconfig.me 2>/dev/null || curl -6 -s --max-time 10 api.ipify.org 2>/dev/null || true)"
  DNSIP="$(dns_ip "$DOMAIN" 6)"
  REC="AAAA"
else
  PUBIP="$(curl -4 -s --max-time 10 ifconfig.me 2>/dev/null || curl -4 -s --max-time 10 api.ipify.org 2>/dev/null || true)"
  DNSIP="$(dns_ip "$DOMAIN" 4)"
  REC="A"
fi
if [ -z "$DNSIP" ]; then
  echo "域名 $DOMAIN 解析不到任何 IP。"
  echo "先去域名服务商把它的 $REC 记录指到这台 VPS，等生效后再运行。"
  exit 1
fi
if [ -n "$PUBIP" ] && [ "$DNSIP" != "$PUBIP" ]; then
  if [ "$NAT" = "1" ]; then
    # NAT 机器出口 IP 和入站 IP 经常不是同一个，而证书走 DNS 验证、
    # 根本不依赖 IP 一致：只警告不阻断，文末的 https 实际访问验证会兜底。
    echo "注意：域名解析到 ${DNSIP}，本机出口 IP 是 ${PUBIP}，两者不一致。"
    echo "NAT 模式证书走 DNS 验证，不依赖 IP 一致，继续。"
  else
    echo "域名现在解析到 ${DNSIP}，但本机公网 IP 是 ${PUBIP}，对不上。"
    echo "证书申请会失败。请先把 $REC 记录改成 ${PUBIP}，等生效后再运行。"
    exit 1
  fi
fi
echo "域名解析正常（$DOMAIN -> ${DNSIP}）。"
echo ""

if [ "$NAT" = "1" ]; then

# ================= NAT 模式 =================
# Caddy 复用安装时的端口 PORT（minishare 收进 127.0.0.1），
# 证书用 certbot + Cloudflare DNS 验证申请，自动续期。

# ---- [2] Cloudflare API 令牌 ----
echo "[2] 准备 Cloudflare API 令牌…"
TOKEN_FILE="/root/.secrets-cloudflare.ini"
if grep -qs "dns_cloudflare_api_token" "$TOKEN_FILE" 2>/dev/null; then
  echo "找到已有的 Cloudflare 令牌：$TOKEN_FILE"
else
  echo "NAT 模式要用 Cloudflare DNS 自动验证域名，需要一个 API 令牌（只用来验证 DNS，不碰别的）。"
  echo "创建步骤："
  echo "  1) 打开 dash.cloudflare.com 登录"
  echo "  2) 右上角头像 → 我的个人资料 → 左侧 API 令牌 → 创建令牌"
  echo "  3) 选“编辑区域 DNS”模板，区域资源里选你的域名所在的区域"
  echo "  4) 继续 → 创建，把生成的令牌复制出来（只显示一次）"
  printf "把令牌粘贴到这里：\n> "
  read -r CFTOKEN || CFTOKEN=""
  CFTOKEN="$(printf '%s' "$CFTOKEN" | tr -d '[:space:]')"
  if [ -z "$CFTOKEN" ]; then echo "令牌不能为空。"; exit 1; fi
  printf 'dns_cloudflare_api_token = %s\n' "$CFTOKEN" > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  echo "令牌已保存到 $TOKEN_FILE"
fi
echo ""

# ---- [3] 安装 certbot ----
echo "[3] 安装 certbot…"
if ! command -v certbot >/dev/null 2>&1 || ! certbot plugins 2>/dev/null | grep -qi "dns-cloudflare"; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update && apt-get install -y certbot python3-certbot-dns-cloudflare
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache certbot certbot-dns-cloudflare
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y certbot python3-certbot-dns-cloudflare
  elif command -v yum >/dev/null 2>&1; then
    yum install -y certbot python3-certbot-dns-cloudflare
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm certbot certbot-dns-cloudflare
  else
    echo "找不到包管理器，请手动安装 certbot 和 dns-cloudflare 插件后重试。"
    exit 1
  fi
fi
if ! certbot plugins 2>/dev/null | grep -qi "dns-cloudflare"; then
  echo "没装上 certbot 的 dns-cloudflare 插件，请手动安装后重试。"
  exit 1
fi
echo "certbot 就绪。"
echo ""

# ---- [4] 申请证书（Cloudflare DNS 验证） ----
echo "[4] 申请证书（Cloudflare DNS 验证）…"
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  RELOAD_HOOK="systemctl reload caddy 2>/dev/null || systemctl restart caddy 2>/dev/null || true"
else
  RELOAD_HOOK="rc-service caddy restart 2>/dev/null || true"
fi
certbot certonly --non-interactive --agree-tos --register-unsafely-without-email \
  --dns-cloudflare --dns-cloudflare-credentials "$TOKEN_FILE" \
  --dns-cloudflare-propagation-seconds 20 \
  -d "$DOMAIN" \
  --deploy-hook "$RELOAD_HOOK"
CERTDIR="/etc/letsencrypt/live/$DOMAIN"
echo "证书就绪：$CERTDIR"
echo ""

# ---- [5] 安装 Caddy（官方二进制，单文件，先装好再动 minishare） ----
echo "[5] 安装 Caddy…"
if ! command -v caddy >/dev/null 2>&1; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "正在安装 curl..."
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update && apt-get install -y curl
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache curl
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y curl
    elif command -v yum >/dev/null 2>&1; then
      yum install -y curl
    elif command -v pacman >/dev/null 2>&1; then
      pacman -Sy --noconfirm curl
    fi
  fi
  command -v curl >/dev/null 2>&1 || { echo "装不上 curl，请手动安装后重试。"; exit 1; }
  command -v tar >/dev/null 2>&1 || { echo "需要 tar，请先安装 tar 再运行。"; exit 1; }
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) CARCH="amd64" ;;
    aarch64|arm64) CARCH="arm64" ;;
    armv7l) CARCH="armv7" ;;
    *) echo "不支持的架构：$ARCH"; exit 1 ;;
  esac
  TAG="$(curl -fsSL --max-time 20 https://api.github.com/repos/caddyserver/caddy/releases/latest 2>/dev/null | grep -o '"tag_name": *"[^"]*"' | head -n 1 | cut -d'"' -f4 || true)"
  if [ -z "$TAG" ]; then
    echo "获取 Caddy 最新版本失败（网络可能连不上 github），稍后再试。"
    exit 1
  fi
  VER="$(printf '%s' "$TAG" | sed 's/^v//')"
  URL="https://github.com/caddyserver/caddy/releases/download/${TAG}/caddy_${VER}_linux_${CARCH}.tar.gz"
  echo "下载 $URL …"
  TMPD="$(mktemp -d)"
  # 下载/解压中途失败（set -e 直接退出）时也清掉临时目录，不留垃圾
  trap 'rm -rf "$TMPD"' EXIT
  curl -fsSL --max-time 120 -o "$TMPD/caddy.tar.gz" "$URL"
  tar -xzf "$TMPD/caddy.tar.gz" -C "$TMPD" caddy
  install -m 0755 "$TMPD/caddy" /usr/local/bin/caddy
  rm -rf "$TMPD"
  trap - EXIT
fi
echo "Caddy 就绪：$(caddy version)"
echo ""

# Caddy wildcard bind and Python loopback bind cannot share one TCP port.
BACKEND_PORT="$(python3 - <<'PYPORT'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PYPORT
)"
ORIG_HOST="${SRV_HOST:-0.0.0.0}"
BACKUP_DIR="$(mktemp -d)"
cp "$SRV_FILE" "$BACKUP_DIR/minishare-service"
mkdir -p /etc/caddy
if [ -f /etc/caddy/Caddyfile ]; then cp /etc/caddy/Caddyfile "$BACKUP_DIR/Caddyfile"; fi
rollback_https() {
  result=$?
  trap - EXIT
  if [ "$result" -ne 0 ]; then
    echo "HTTPS 启动失败，恢复原 minishare 配置（$ORIG_HOST:${ORIG_PORT}）。"
    if [ -d /run/systemd/system ]; then
      systemctl stop caddy || true
    else
      rc-service caddy stop || true
    fi
    cp "$BACKUP_DIR/minishare-service" "$SRV_FILE"
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload
      systemctl restart minishare || true
    else
      rc-service minishare restart || true
    fi
    # 恢复 Caddy 本体的旧状态：Caddyfile 和 caddy 服务单元都是本脚本
    # 覆盖/新建的。要么恢复旧的，要么把新建的清理掉——否则会留下一个
    # 开机自启、但 Caddyfile 对不上（甚至没有 Caddyfile）的 caddy，
    # 下次开机就进 Restart=on-failure 的 5 秒重启死循环。
    if [ -f "$BACKUP_DIR/Caddyfile" ]; then
      cp "$BACKUP_DIR/Caddyfile" /etc/caddy/Caddyfile
    else
      rm -f /etc/caddy/Caddyfile
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
      if [ -f "$BACKUP_DIR/caddy.service" ]; then
        cp "$BACKUP_DIR/caddy.service" /etc/systemd/system/caddy.service
      else
        systemctl disable caddy >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/caddy.service
      fi
      systemctl daemon-reload
      if [ -f "$BACKUP_DIR/Caddyfile" ] || [ -f "$BACKUP_DIR/caddy.service" ]; then
        systemctl restart caddy || true
      fi
    elif command -v rc-service >/dev/null 2>&1; then
      if [ -f "$BACKUP_DIR/caddy.initd" ]; then
        cp "$BACKUP_DIR/caddy.initd" /etc/init.d/caddy
      else
        rc-update del caddy default >/dev/null 2>&1 || true
        rm -f /etc/init.d/caddy
      fi
      if [ -f "$BACKUP_DIR/Caddyfile" ] || [ -f "$BACKUP_DIR/caddy.initd" ]; then
        rc-service caddy restart || true
      fi
    fi
  fi
  rm -rf "$BACKUP_DIR"
  exit "$result"
}
trap rollback_https EXIT

# ---- [6] 写 Caddy 配置 ----
echo "[6] Caddy 监听 ${PORT}，Python 后端使用独立本地端口 ${BACKEND_PORT}…"
cat > /etc/caddy/Caddyfile <<EOF
https://$DOMAIN:$PORT {
	tls $CERTDIR/fullchain.pem $CERTDIR/privkey.pem
	encode zstd gzip
	reverse_proxy 127.0.0.1:$BACKEND_PORT {
		flush_interval -1
		transport http {
			read_buffer 64KiB
			write_buffer 64KiB
		}
	}
}
EOF

# ---- [7] 把 minishare 收进内网，使用不同端口 ----
case "$SRV_FILE" in
  *.service)
    sed -i -e 's/^Environment=SHARE_HOST=.*/Environment=SHARE_HOST=127.0.0.1/' \
      -e "s/^Environment=SHARE_PORT=.*/Environment=SHARE_PORT=$BACKEND_PORT/" "$SRV_FILE"
    systemctl daemon-reload
    systemctl restart minishare
    ;;
  *)
    sed -i -e 's/^export SHARE_HOST=.*/export SHARE_HOST="127.0.0.1"/' \
      -e "s/^export SHARE_PORT=.*/export SHARE_PORT=\"$BACKEND_PORT\"/" "$SRV_FILE"
    rc-service minishare restart
    ;;
esac
# sed 没匹配上（比如服务文件被手工改过格式）：minishare 还在旧端口上，
# Caddy 却去连 BACKEND_PORT，HTTPS 打不开。直接报错，EXIT trap 会回滚，
# 别留一个"看着成功了、实际不通"的状态。
if ! grep -q "SHARE_PORT=[\"']*${BACKEND_PORT}[\"']*" "$SRV_FILE" || \
   ! grep -q 'SHARE_HOST=\(127.0.0.1\|"127.0.0.1"\)' "$SRV_FILE"; then
  echo "改写 minishare 服务文件失败（没找到 SHARE_HOST/SHARE_PORT 行），已回滚。"
  exit 1
fi

# ---- [8] 设置开机自启并启动（启动失败则回滚 minishare，不让站点变砖） ----
echo "[8] 设置开机自启…"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if [ -f /etc/systemd/system/caddy.service ]; then
    # 别把用户原来自己的 caddy 服务单元搞丢（回滚时要恢复）
    cp /etc/systemd/system/caddy.service "$BACKUP_DIR/caddy.service"
  fi
  cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy Web Server (minishare HTTPS)
After=network-online.target minishare.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable caddy >/dev/null 2>&1 || true
  # 不能裸写 systemctl restart caddy：失败时 set -e 会直接退出脚本，
  # 后面 [5b] 的"是否真在跑"检查和日志打印就永远跑不到了。
  # 这里故意 || true，把"起没起来"的判断和报错统一交给 [5b]。
  systemctl restart caddy || true
elif command -v rc-update >/dev/null 2>&1; then
  if [ -f /etc/init.d/caddy ]; then
    # 同上：备份用户原来的 caddy 启动脚本
    cp /etc/init.d/caddy "$BACKUP_DIR/caddy.initd"
    # 先用旧启动脚本停掉旧 caddy：新脚本换成 supervise-daemon 后找不到旧进程，
    # 旧 caddy 会一直占着端口，新的起不来。
    rc-service caddy stop >/dev/null 2>&1 || true
  fi
  # supervise-daemon：caddy 意外退出 5 秒后自动拉起（等同 systemd 版的 Restart=on-failure）
  cat > /etc/init.d/caddy <<'EOF'
#!/sbin/openrc-run
name="caddy"
description="Caddy Web Server (minishare HTTPS)"
command="/usr/local/bin/caddy"
command_args="run --config /etc/caddy/Caddyfile --adapter caddyfile"
supervisor=supervise-daemon
respawn_delay=5
respawn_max=0
output_log="/var/log/caddy.log"
error_log="/var/log/caddy.log"
depend() {
	use net
	after minishare
}
EOF
  chmod +x /etc/init.d/caddy
  rc-update add caddy default >/dev/null
  # 同上：restart/start 都失败也别让 set -e 直接掐死脚本，交给 [8b] 统一报错+回滚
  rc-service caddy restart || rc-service caddy start || true
else
  echo "没检测到 systemd 或 OpenRC，请手动后台运行："
  echo "  nohup /usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/var/log/caddy.log 2>&1 &"
fi

# ---- [8b] 确认 Caddy 真的在跑，否则回滚 minishare ----
CADDY_OK=0
CADDY_MANAGED=1
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  sleep 3
  if systemctl is-active --quiet caddy; then CADDY_OK=1; fi
elif command -v rc-service >/dev/null 2>&1; then
  sleep 3
  if rc-service caddy status >/dev/null 2>&1; then CADDY_OK=1; fi
else
  CADDY_MANAGED=0
fi
if [ "$CADDY_MANAGED" = "1" ] && [ "$CADDY_OK" != "1" ]; then
  echo "Caddy 没能启动，日志如下；即将自动恢复原配置。"
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    journalctl -u caddy -n 30 --no-pager || true
  else
    tail -n 30 /var/log/caddy.log /var/log/messages 2>/dev/null || true
  fi
  exit 1
fi
if [ "$CADDY_MANAGED" != "1" ]; then
  echo "缺少受支持的服务管理器，HTTPS 未完成。"
  exit 1
fi
printf '%s\n' "$PORT" > /etc/minishare-nat-port
trap - EXIT
rm -rf "$BACKUP_DIR"
echo "Caddy 运行中。"
echo ""

# ---- [9] 放行防火墙 ----
echo "[9] 放行 $PORT 端口…"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$PORT"/tcp >/dev/null
  echo "ufw 已放行 ${PORT}。"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
  firewall-cmd --permanent --add-port="$PORT"/tcp >/dev/null
  firewall-cmd --reload >/dev/null
  echo "firewalld 已放行 ${PORT}。"
elif command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport "$PORT" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "$PORT" -j ACCEPT
  echo "iptables 已放行 ${PORT}。"
else
  echo "没检测到防火墙工具：如果外网打不开，去云服务商安全组放行 TCP ${PORT}。"
fi
clamp_public_mss "$PORT" || true
echo ""

# ---- certbot 自动续期 ----
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  echo "证书每 90 天由 certbot 自动续期（Cloudflare DNS 验证），不用管。"
else
  if command -v crontab >/dev/null 2>&1 && ! crontab -l 2>/dev/null | grep -q "certbot renew"; then
    (crontab -l 2>/dev/null || true; echo "17 3 * * * certbot renew -q") | crontab -
    echo "已添加每天自动续期任务。"
  fi
  # OpenRC 系统上 cron 守护进程默认可能没进开机启动，任务加了也白加；尽量把它拉起来
  _CRON_OK=""
  if command -v rc-update >/dev/null 2>&1; then
    for _cs in crond dcron cron; do
      if [ -f "/etc/init.d/$_cs" ]; then
        rc-update add "$_cs" default >/dev/null 2>&1
        if rc-service "$_cs" start >/dev/null 2>&1; then _CRON_OK="yes"; fi
        break
      fi
    done
  fi
  if [ -z "$_CRON_OK" ]; then
    echo "提醒：这台机器上没找到运行中的 cron 服务，证书到期不会自动续期。"
    echo "Alpine 上可执行 apk add --no-cache dcron 后重新运行本脚本。"
  fi
fi
echo ""

# ---- 收尾：验证 ----
echo "验证 https://$DOMAIN:$PORT/ …"
OK=""
i=1
while [ "$i" -le 12 ]; do
  sleep 5
  if curl -fsSL --max-time 10 "https://$DOMAIN:$PORT/" >/dev/null 2>&1; then OK="yes"; break; fi
  i=$((i + 1))
done

echo ""
echo "==================================="
if [ -n "$OK" ]; then
  echo "HTTPS 开启成功！"
  echo "以后就用这个地址：https://$DOMAIN:$PORT"
  echo "（minishare 已收进内网，Caddy 在 $PORT 上提供 HTTPS）"
else
  echo "Caddy 已启动，但 https://$DOMAIN:$PORT 暂时打不开。"
  echo "排查三步："
  echo "1) 域名 A 记录是否已生效（ping 一下 $DOMAIN 看 IP 对不对）"
  echo "2) 服务商有没有把 TCP 端口 $PORT 转发到这台机器"
  echo "3) 看日志：journalctl -u caddy -n 50  （OpenRC 看 /var/log/messages）"
fi
echo "==================================="

else

# ================= 普通模式 =================
# Caddy 监听 80/443，自动申请 Let's Encrypt 证书。

# ---- [2] 检查 80/443 是否被占用 ----
echo "[2] 检查 80/443 端口…"
# ss 在精简系统上可能没有（iproute2 没装），用 busybox 自带的 netstat 兜底；
# 两个都没有就跳过检查（后面 Caddy 起不来会有明确报错）
if command -v ss >/dev/null 2>&1; then
  _LISTEN="$(ss -ltn 2>/dev/null)"
elif command -v netstat >/dev/null 2>&1; then
  _LISTEN="$(netstat -ltn 2>/dev/null)"
else
  _LISTEN=""
fi
for p in 80 443; do
  if [ -n "$_LISTEN" ] && printf '%s\n' "$_LISTEN" | grep -q ":$p "; then
    if [ "$PORT" = "$p" ]; then
      # 占着端口的正是 minishare 自己：让用户停掉它没有意义，
      # 必须重装换个端口（Caddy 要独占 80/443）。
      echo "minishare 自己就装在端口 $p 上，而 HTTPS 需要 Caddy 独占 80 和 443。"
      echo "请先重装 minishare 换个端口（比如 18080），再重新运行本脚本。"
    else
      echo "端口 $p 已被占用。HTTPS 需要 80 和 443，请先停掉占用它们的程序（如 nginx / apache），再重新运行。"
    fi
    exit 1
  fi
done
echo "80/443 端口空闲."
echo ""

# ---- [3] 安装 Caddy（官方二进制，单文件） ----
echo "[3] 安装 Caddy…"
if ! command -v caddy >/dev/null 2>&1; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "正在安装 curl..."
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update && apt-get install -y curl
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache curl
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y curl
    elif command -v yum >/dev/null 2>&1; then
      yum install -y curl
    elif command -v pacman >/dev/null 2>&1; then
      pacman -Sy --noconfirm curl
    fi
  fi
  command -v curl >/dev/null 2>&1 || { echo "装不上 curl，请手动安装后重试。"; exit 1; }
  command -v tar >/dev/null 2>&1 || { echo "需要 tar，请先安装 tar 再运行。"; exit 1; }
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) CARCH="amd64" ;;
    aarch64|arm64) CARCH="arm64" ;;
    armv7l) CARCH="armv7" ;;
    *) echo "不支持的架构：$ARCH"; exit 1 ;;
  esac
  TAG="$(curl -fsSL --max-time 20 https://api.github.com/repos/caddyserver/caddy/releases/latest 2>/dev/null | grep -o '"tag_name": *"[^"]*"' | head -n 1 | cut -d'"' -f4 || true)"
  if [ -z "$TAG" ]; then
    echo "获取 Caddy 最新版本失败（网络可能连不上 github），稍后再试。"
    exit 1
  fi
  VER="$(printf '%s' "$TAG" | sed 's/^v//')"
  URL="https://github.com/caddyserver/caddy/releases/download/${TAG}/caddy_${VER}_linux_${CARCH}.tar.gz"
  echo "下载 $URL …"
  TMPD="$(mktemp -d)"
  # 下载/解压中途失败（set -e 直接退出）时也清掉临时目录，不留垃圾
  trap 'rm -rf "$TMPD"' EXIT
  curl -fsSL --max-time 120 -o "$TMPD/caddy.tar.gz" "$URL"
  tar -xzf "$TMPD/caddy.tar.gz" -C "$TMPD" caddy
  install -m 0755 "$TMPD/caddy" /usr/local/bin/caddy
  rm -rf "$TMPD"
  trap - EXIT
fi
echo "Caddy 就绪：$(caddy version)"
echo ""

# ---- [4] 写 Caddy 配置 ----
echo "[4] 配置反向代理…"
case "$SRV_HOST" in
  ::) UPSTREAM="[::1]:$PORT" ;;
  *:*) UPSTREAM="[$SRV_HOST]:$PORT" ;;
  0.0.0.0|'') UPSTREAM="127.0.0.1:$PORT" ;;
  *) UPSTREAM="$SRV_HOST:$PORT" ;;
esac
mkdir -p /etc/caddy
if [ -f /etc/caddy/Caddyfile ]; then
  # 别直接覆盖：这台机器可能已经有别的 Caddy 配置（比如之前跑过 NAT 模式），
  # 先备份，出问题还能找回来。
  # 注意：每次运行都要重新备份当前文件，不能只在 .bak 不存在时备。
  # 否则第二次运行失败时，恢复的是第一次运行前的古老配置，而不是上次
  # 成功运行的配置——会把正在用的 HTTPS 搞挂（实测确认）。
  cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak
  echo "已备份原有 Caddyfile 到 /etc/caddy/Caddyfile.bak"
fi
cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
	encode zstd gzip
	reverse_proxy $UPSTREAM {
		flush_interval -1
		transport http {
			read_buffer 64KiB
			write_buffer 64KiB
		}
	}
}
EOF
echo "配置已写入 /etc/caddy/Caddyfile"
echo ""

# ---- [5] 设置开机自启并启动 ----
echo "[5] 设置开机自启…"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if [ -f /etc/systemd/system/caddy.service ]; then
    # 别把用户原来自己的 caddy 服务单元搞丢（[5b] 失败时要恢复）。
    # 同 Caddyfile：每次运行都重新备份，否则第二次失败会恢复过时的单元。
    cp /etc/systemd/system/caddy.service /etc/caddy/caddy.service.bak
  fi
  cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy Web Server (minishare HTTPS)
After=network-online.target minishare.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable caddy >/dev/null 2>&1 || true
  # 不能裸写 systemctl restart caddy：失败时 set -e 会直接退出脚本，
  # 后面 [5b] 的"是否真在跑"检查和日志打印就永远跑不到了。
  # 这里故意 || true，把"起没起来"的判断和报错统一交给 [5b]。
  systemctl restart caddy || true
elif command -v rc-update >/dev/null 2>&1; then
  if [ -f /etc/init.d/caddy ]; then
    # 同上：每次运行都重新备份，防第二次失败恢复过时文件
    cp /etc/init.d/caddy /etc/caddy/caddy.service.bak
    # 先用旧启动脚本停掉旧 caddy：切换到 supervise-daemon 后找不到旧进程，
    # 旧 caddy 会一直占着端口，新的起不来。
    rc-service caddy stop >/dev/null 2>&1 || true
  fi
  # supervise-daemon：caddy 意外退出 5 秒后自动拉起（等同 systemd 版的 Restart=on-failure）
  cat > /etc/init.d/caddy <<'EOF'
#!/sbin/openrc-run
name="caddy"
description="Caddy Web Server (minishare HTTPS)"
command="/usr/local/bin/caddy"
command_args="run --config /etc/caddy/Caddyfile --adapter caddyfile"
supervisor=supervise-daemon
respawn_delay=5
respawn_max=0
output_log="/var/log/caddy.log"
error_log="/var/log/caddy.log"
depend() {
	use net
	after minishare
}
EOF
  chmod +x /etc/init.d/caddy
  rc-update add caddy default >/dev/null
  # 同上：restart/start 都失败也别让 set -e 直接掐死脚本，交给 [5b] 统一报错
  rc-service caddy restart || rc-service caddy start || true
else
  echo "没检测到 systemd 或 OpenRC，请手动后台运行："
  echo "  nohup /usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/var/log/caddy.log 2>&1 &"
fi

# ---- [5b] 确认 Caddy 真的在跑（镜像 NAT 模式的 [8b] 检查） ----
# 之前这里没有检查：systemctl restart caddy 一旦失败，set -e 会让脚本直接
# 退出，用户只看到一行 systemd 报错，拿不到最后的"成功/失败"总结和排查指引。
# （minishare 本体没被动过，HTTP 还能用，不会变砖，只是 HTTPS 没开上。）
CADDY_OK=0
CADDY_CHECKABLE=1
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  sleep 3
  if systemctl is-active --quiet caddy; then CADDY_OK=1; fi
elif command -v rc-update >/dev/null 2>&1; then
  sleep 3
  if rc-service caddy status >/dev/null 2>&1; then CADDY_OK=1; fi
else
  CADDY_CHECKABLE=0
fi
if [ "$CADDY_CHECKABLE" = "1" ] && [ "$CADDY_OK" != "1" ]; then
  echo "Caddy 没能启动起来，HTTPS 未完成。先看日志再重跑："
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    journalctl -u caddy -n 30 --no-pager || true
  else
    tail -n 30 /var/log/caddy.log /var/log/messages 2>/dev/null || true
  fi
  if [ -f /etc/caddy/Caddyfile.bak ]; then
    # [4] 已经把 Caddyfile 覆盖了：如果这台机器之前 Caddy 跑的是别的配置
    #（比如之前成功跑过的 NAT 模式），现在配置已坏、Caddy 是停的，原来
    # 的 HTTPS 反而被这次失败的运行搞挂了。把备份恢复回去并尽量重启，
    # 让原来的配置先恢复可用，再排查这次失败的原因。
    echo "正在恢复之前的 Caddy 配置…"
    cp /etc/caddy/Caddyfile.bak /etc/caddy/Caddyfile
    if [ -f /etc/caddy/caddy.service.bak ]; then
      # [5] 覆盖了 caddy 的服务单元：有备份就恢复回来
      if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        cp /etc/caddy/caddy.service.bak /etc/systemd/system/caddy.service
        systemctl daemon-reload >/dev/null 2>&1 || true
      elif command -v rc-update >/dev/null 2>&1; then
        rc-service caddy stop >/dev/null 2>&1 || true
        cp /etc/caddy/caddy.service.bak /etc/init.d/caddy
        chmod +x /etc/init.d/caddy
      fi
    fi
    RESTORED=0
    # 注意：不能写成 `systemctl restart ... && RESTORED=1` 裸放在分支末尾：
    # set -e 下它是分支的最后一条命令，失败会导致整个 if 非零、脚本直接退出。
    # 用 if 包起来，条件位置不受 set -e 影响。
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      if systemctl restart caddy >/dev/null 2>&1; then RESTORED=1; fi
    elif command -v rc-service >/dev/null 2>&1; then
      if rc-service caddy restart >/dev/null 2>&1 || rc-service caddy start >/dev/null 2>&1; then RESTORED=1; fi
    fi
    if [ "$RESTORED" = "1" ]; then
      echo "已恢复之前的 Caddy 配置（/etc/caddy/Caddyfile.bak），Caddy 已重启。"
    else
      # 之前吞掉了重启失败（|| true），用户会误以为"已恢复=可用"，
      # 实际上 Caddy 还停着、原来的 HTTPS 也是断的：必须明确说出来。
      echo "已恢复之前的 Caddy 配置，但 Caddy 重启失败，它现在是停的。"
      echo "请手动执行：systemctl start caddy  （OpenRC：rc-service caddy start）"
      echo "再看日志排查：journalctl -u caddy -n 50"
    fi
  fi
  exit 1
fi
echo ""

# ---- [6] 放行防火墙 80/443 ----
echo "[6] 放行 80/443 端口…"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  echo "ufw 已放行 80/443。"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -q running; then
  firewall-cmd --permanent --add-service=http >/dev/null
  firewall-cmd --permanent --add-service=https >/dev/null
  firewall-cmd --reload >/dev/null
  echo "firewalld 已放行 80/443。"
else
  FW=iptables
  [ "$IPVER" = "6" ] && FW=ip6tables
  if command -v "$FW" >/dev/null 2>&1; then
    for HTTP_PORT in 80 443; do
      "$FW" -C INPUT -p tcp --dport "$HTTP_PORT" -j ACCEPT 2>/dev/null || "$FW" -I INPUT -p tcp --dport "$HTTP_PORT" -j ACCEPT
    done
    echo "$FW 已临时放行 80/443，请确认规则持久化。"
  else
    echo "请检查主机防火墙和服务商安全组，放行 TCP 80/443。"
  fi
fi
clamp_public_mss 80 443 || true
echo ""

# ---- 收尾：等证书并验证 ----
echo "等待证书申请（最多约 1 分钟）…"
OK=""
i=1
while [ "$i" -le 12 ]; do
  sleep 5
  if curl -fsSL --max-time 10 "https://$DOMAIN/" >/dev/null 2>&1; then OK="yes"; break; fi
  i=$((i + 1))
done

echo ""
echo "==================================="
if [ -n "$OK" ]; then
  echo "HTTPS 开启成功！"
  echo "以后就用这个地址：https://$DOMAIN"
else
  echo "Caddy 已启动，但 https://$DOMAIN 暂时打不开。"
  echo "排查三步："
  echo "1) 域名 A 记录是否已生效（ping 一下 $DOMAIN 看 IP 对不对）"
  echo "2) 云服务商安全组是否放行了 TCP 80/443"
  echo "3) 看日志：journalctl -u caddy -n 50  （OpenRC 看 /var/log/messages）"
fi
echo "证书由 Caddy 自动申请、自动续期，不用管。"
echo "==================================="

fi
