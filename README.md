# minishare —— 极简网页文件传送

自己服务器上的"网页版 U 盘"：发文件给别人，或者收别人发来的文件。

## 一键安装 / 修复（SSH 粘贴就行）

   ```sh
   sh -c 'command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || { if command -v apk >/dev/null 2>&1; then apk add --no-cache curl ca-certificates; elif command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y curl ca-certificates; elif command -v dnf >/dev/null 2>&1; then dnf install -y curl ca-certificates; elif command -v yum >/dev/null 2>&1; then yum install -y curl ca-certificates; elif command -v pacman >/dev/null 2>&1; then pacman -Sy --noconfirm curl ca-certificates; fi; }; ok=; for u in "https://raw.githubusercontent.com/imthnio/wenjianchuanshu/main/install.sh?cb=$(date +%s)" "https://cdn.jsdelivr.net/gh/imthnio/wenjianchuanshu@main/install.sh"; do if command -v curl >/dev/null 2>&1; then curl -fSL --connect-timeout 20 --max-time 180 --retry 2 -o /tmp/minishare-install.sh "$u" 2>/dev/null; else wget -q -T 180 -O /tmp/minishare-install.sh "$u" 2>/dev/null; fi; if [ -f /tmp/minishare-install.sh ] && head -c 11 /tmp/minishare-install.sh 2>/dev/null | grep -q "^#!/bin/sh"; then ok=1; break; fi; done; if [ -n "$ok" ]; then sh /tmp/minishare-install.sh; else echo "下载失败：连不上 GitHub 和镜像站，请检查服务器网络后重试。"; exit 1; fi'
   ```

## 开启 HTTPS（可选）

需要一个已经解析到这台 VPS 的域名（A 记录指过来，灰色云/仅 DNS）。SSH 用 root 登录后粘贴：

```sh
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then if command -v apk >/dev/null 2>&1; then apk add --no-cache curl; elif command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y curl; fi; fi; (curl -fSL --connect-timeout 20 --max-time 180 --retry 2 -o /tmp/minishare-https.sh https://raw.githubusercontent.com/imthnio/wenjianchuanshu/main/enable-https.sh || curl -fSL --connect-timeout 20 --max-time 180 --retry 2 -o /tmp/minishare-https.sh https://cdn.jsdelivr.net/gh/imthnio/wenjianchuanshu@main/enable-https.sh || wget -q -T 180 -O /tmp/minishare-https.sh https://raw.githubusercontent.com/imthnio/wenjianchuanshu/main/enable-https.sh || wget -q -T 180 -O /tmp/minishare-https.sh https://cdn.jsdelivr.net/gh/imthnio/wenjianchuanshu@main/enable-https.sh) && sh /tmp/minishare-https.sh
```

## 和「存视频」一起用

同一台 VPS 上还装了 [存视频（vps-ytdlp）](https://github.com/imthnio/vps-ytdlp) 时，存视频的任务上会多一个「上传到文件传输」按钮：选一个发送分享，下好的视频直接放进去，不用先下到电脑再传上来。不用做任何设置，两边自己认得对方。

（技术细节：minishare 1.7.0 起启动时在数据目录生成 `ext-key`，只有 root 能读。同机程序带着它调用 `GET /api/ext/shares` 和 `POST /api/ext/upload`。）

## 下载慢 / 在线看视频一直缓冲

大文件下载和视频起播慢，是服务端发数据的路径被三处限制拖住了，已经一起修掉：

1. **TCP MSS 不再默认钳到 1220。** 以前为了绕开 PMTU 黑洞，所有连接（包括经 Caddy 的 HTTPS）都只发 1220 字节的段，包数多出约 20%，丢包链路上单连接吞吐按 MSS 成比例下降。现在 `SHARE_MSS` 默认 `0`，按链路真实 MTU 发送；PMTU 黑洞交给内核的 `net.ipv4.tcp_mtu_probing=1` 自适应探测。只有线路确实需要强制小 MSS 时才设 `SHARE_MSS=1220`。
2. **发文件改走零拷贝。** `_stream_file` 用 `socket.sendfile()`（Linux 上是 `sendfile(2)`），文件页缓存直接进套接字队列，Range 请求只送 `[start, start+length)` 这一段。少掉每 64KB 一次的读、拷贝和 `sendall`。
3. **Caddy 反代模板去掉缓冲、开启压缩。** `enable-https.sh` 生成的配置带 `flush_interval -1`、`read_buffer 64KiB`、`write_buffer 64KiB` 和 `encode zstd gzip`：视频首字节立刻下发，57KB 的分享页压缩到约 18KB。已经开过 HTTPS 的机器重跑一遍 `enable-https.sh`（保留数据修复）即可更新 Caddyfile。

最后在 VPS 主机上跑一次网络调优（root）：启用 BBR + fq、把收发缓冲上限提到 32MB、打开 PMTU 探测、关闭空闲后重新慢启动，并删掉旧版写进 iptables 的 `MSS=1220` 规则。

```sh
sh tune-network.sh apply     # 应用；新连接立即生效
sh tune-network.sh status    # 看当前拥塞控制 / 队列 / 缓冲
sh tune-network.sh revert    # 需要时恢复应用前的 sysctl
```

装完 / 更新后这样验证（把地址换成你的域名）：

```sh
curl -skI --http2 -H 'Range: bytes=0-1048575' https://文件域名/s/<分享ID>/v/<文件ID> | grep -iE 'HTTP/|content-range|content-length|cache-control'
curl -sk --http2 -o /dev/null -H 'Accept-Encoding: gzip, zstd' -w '压缩后 %{size_download} 字节\n' https://文件域名/s/<分享ID>
curl -sk --http2 -o /dev/null -w 'ttfb=%{time_starttransfer}s  平均=%{speed_download} B/s\n' https://文件域名/s/<分享ID>/v/<文件ID>
```
