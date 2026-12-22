#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
minishare —— 极简文件分享 / 接收服务

* 单文件，纯 Python 标准库，零第三方依赖
* Debian / Ubuntu / Alpine 等任何有 Python3 的系统都能直接跑
* 两个核心功能：
*   1. 发送：管理员上传文件 -> 得到分享链接 -> 对方浏览器打开直接下载
*   2. 接收：管理员创建一个接收链接 -> 对方打开链接上传 -> 文件落到服务器

启动：  python3 fileshare.py
环境变量：
  SHARE_HOST        监听地址，默认 127.0.0.1
  SHARE_PORT        监听端口，默认 8080
  SHARE_DATA        数据目录，默认 ./data
  SHARE_MAX_UPLOAD  单次上传上限(字节)，默认 10GB
  SHARE_MSS         TCP MSS 上限，默认 0（不限制，走内核 PMTU 探测）；只有链路
                    存在 PMTU 黑洞、大包被静默丢弃时才设成 1220 左右
"""
import os
import sys
import errno
import re
import json
import time
import hmac
import html
import contextlib
import ipaddress
import socket
import mimetypes
import hashlib
import secrets
import shutil
import sqlite3
import subprocess
import threading
import tempfile
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote, unquote
from email.utils import formatdate, parsedate_to_datetime

# ---------------- 配置 ----------------
VERSION = "1.7.0"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("SHARE_DATA", os.path.join(BASE_DIR, "data"))
FILES_DIR = os.path.join(DATA_DIR, "files")
DB_PATH = os.path.join(DATA_DIR, "share.db")
HOST = os.environ.get("SHARE_HOST", "127.0.0.1")
PORT = int(os.environ.get("SHARE_PORT", "8080"))
MAX_UPLOAD = int(os.environ.get("SHARE_MAX_UPLOAD", str(10 * 1024 ** 3)))
SESSION_DAYS = 30
CHUNK = 65536
# TCP MSS 上限。以前默认钳到 1220 来防 PMTU 黑洞，代价是所有访客（包括
# 经 Caddy 的 HTTPS 流量）都只发 1220 字节的段：包数多出约 20%，在丢包
# 链路上单连接吞吐按 MSS 成比例下降，大文件下载和视频起播都被拖慢。
# 现在默认不钳（0），让内核按链路真实 MTU 走；PMTU 黑洞由
#   sysctl net.ipv4.tcp_mtu_probing=1
# 自适应处理（见 tune-network.sh）。只有确实需要强制钳小时才设 SHARE_MSS。
MSS = int(os.environ.get("SHARE_MSS", "0"))

# Cloudflare 公布的网段（2026-09-24）。只用来判断连上来的是不是 Cloudflare。
# 是的话，登录限流按访客自己的 IP 算，避免所有人挤在同一个 Cloudflare 地址上。
# 直接访问本机端口的人不在这些网段里，伪造的转发头会被忽略。
_CF_CIDRS = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)
_CF_NETS = None
_DNS_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$",
    re.I)
_NOISE_TLDS = {
    "py", "sh", "service", "conf", "yml", "yaml", "log", "txt",
    "sock", "pid", "local", "internal", "invalid", "localhost",
}

def cloudflare_networks():
    global _CF_NETS
    if _CF_NETS is None:
        nets = []
        for item in _CF_CIDRS:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue
        _CF_NETS = tuple(nets)
    return _CF_NETS

def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False

def trusted_proxy(peer):
    """本机反代或 Cloudflare 的接入地址。其他来源带来的转发头不可信。"""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return any(addr in net for net in cloudflare_networks())

def _in_cloudflare(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in net for net in cloudflare_networks())

def client_rate_key(peer, cf_connecting_ip, forwarded_for=None):
    """登录限流用的 IP。直连用对端地址；可信反代转来的请求用访客自己的 IP。

    本机的 Caddy 会把访客自己带的 CF-Connecting-IP 原样转过来：之前只要对端
    是本机就采信这个头，访客每次换一个值就能绕过登录限流。现在先看反代写的
    X-Forwarded-For 最后一跳（反代自己看到的对端，访客伪造不了）：只有那一跳
    是 Cloudflare 时才采信 CF-Connecting-IP。没有 X-Forwarded-For 的本机反代
    （例如 cloudflared）保持原来的行为。"""
    if not trusted_proxy(peer):
        return peer
    cf = (cf_connecting_ip or "").split(",")[0].strip()
    hop = (forwarded_for or "").split(",")[-1].strip()
    if _is_ip(hop):
        if _in_cloudflare(hop) and _is_ip(cf):
            return cf
        return hop
    if _is_ip(cf):
        return cf
    return peer

def _is_dns_name(host):
    host = (host or "").strip().lower().rstrip(".")
    if not _DNS_NAME.match(host):
        return False
    return host.rsplit(".", 1)[-1] not in _NOISE_TLDS

def normalize_public_base(value):
    """只接受 https://域名 或 https://域名:端口。域名来自现有配置或这次访问，不写死。"""
    raw = (value or "").strip().strip('"').strip("'")
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlparse(raw)
    except ValueError:
        return ""
    if parts.scheme != "https" or parts.username or parts.password:
        return ""
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        return ""
    host = (parts.hostname or "").lower().rstrip(".")
    if not _is_dns_name(host):
        return ""
    try:
        port = parts.port
    except ValueError:
        return ""
    if port in (None, 443):
        return "https://" + host
    if not 1 <= port <= 65535:
        return ""
    return "https://%s:%d" % (host, port)

def public_link(path, base):
    if not path.startswith("/"):
        path = "/" + path
    base = normalize_public_base(base)
    if not base:
        return path
    return base + path

def _read_caddyfile():
    # enable-https.sh 会把用户填的域名写进这份文件。没有就不猜。
    path = os.environ.get("MINISHARE_CADDYFILE", "/etc/caddy/Caddyfile")
    try:
        if not path or not os.path.isfile(path) or os.path.getsize(path) > 200_000:
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(200_000)
    except OSError:
        return ""

def _caddy_sites(text):
    sites = []
    current = None
    depth = 0
    buf = []
    for line in text.splitlines():
        stripped = line.strip()
        if current is None:
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(r"^(\S+)\s*\{(.*)$", stripped)
            if not match:
                continue
            current = match.group(1)
            rest = match.group(2)
            buf = [rest]
            depth = 1 + rest.count("{") - rest.count("}")
            if depth <= 0:
                sites.append((current, "\n".join(buf)))
                current = None
                depth = 0
            continue
        buf.append(stripped)
        depth += stripped.count("{") - stripped.count("}")
        if depth <= 0:
            sites.append((current, "\n".join(buf)))
            current = None
            depth = 0
    return sites

def caddy_public_base(listen_port):
    """沿用 enable-https.sh 已经写好的域名。没有这份配置就返回空。"""
    text = _read_caddyfile()
    if not text:
        return ""
    sites = _caddy_sites(text)
    if not sites:
        return ""
    port = str(listen_port or "").strip()
    matched = []
    for addr, body in sites:
        if port and re.search(r"(?<!\d)" + re.escape(port) + r"(?!\d)", body):
            matched.append(addr)
    if not matched and len(sites) == 1:
        matched = [sites[0][0]]
    if len(matched) != 1:
        return ""
    return normalize_public_base(matched[0])

def resolve_link_base(peer, host, headers, listen_port):
    """分享链接的 https 根地址。

    原来的自动识别保留着：这次访问如果已经是 https，就用地址栏里的域名。
    访问本身看不出域名时，再沿用 Caddyfile 里已经配好的域名。
    两边都没有就返回空，页面继续用 location.origin。
    """
    forced = normalize_public_base(os.environ.get("SHARE_PUBLIC_BASE", ""))
    if forced:
        return forced
    headers = headers or {}
    if trusted_proxy(peer):
        visitor = headers.get("CF-Visitor") or ""
        proto = (headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        https = bool(re.search(r'"scheme"\s*:\s*"https"', visitor, re.I)) or proto == "https"
        if https:
            found = normalize_public_base("https://" + (host or "").strip())
            if found:
                return found
    return caddy_public_base(listen_port)

# ---------------- 数据库 ----------------
@contextlib.contextmanager
def db():
    # sqlite3.Connection 自带的 with 只负责提交/回滚，不会关闭连接。
    # 调用方都写成 `with db() as c:`；之前每个请求结束都靠 GC 回收连接，
    # 异常栈持有局部变量时连接迟迟不关（测试里出现上千条 unclosed
    # database 警告），并发高时会累积文件描述符。退出上下文时统一关闭。
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    except BaseException:
        try:
            c.rollback()
        except sqlite3.Error:
            pass
        raise
    finally:
        c.close()

def setup_token_path():
    return os.path.join(DATA_DIR, "setup-token")

def _restrict_data_perms():
    # 数据库里有管理员能查看的明文密码：数据库和文件目录只给运行服务的账号读写。
    # 之前是 644/755，同机其他账号能直接读走所有密码和文件。数据目录本身不动
    # （SHARE_DATA 可能指向用户自己的目录）。
    for path, mode in ((FILES_DIR, 0o700), (DB_PATH, 0o600)):
        try:
            os.chmod(path, mode)
        except OSError:
            pass

def init_db():
    os.makedirs(FILES_DIR, exist_ok=True)
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
        c.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pw TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
            created INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS sessions(
            token TEXT PRIMARY KEY, user_id INTEGER,
            created INTEGER, expires INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS shares(
            id TEXT PRIMARY KEY, type TEXT, title TEXT,
            created INTEGER, expires INTEGER, owner_id INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS files(
            id INTEGER PRIMARY KEY AUTOINCREMENT, share_id TEXT,
            filename TEXT, stored TEXT, size INTEGER, created INTEGER,
            owner_id INTEGER)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_files_share ON files(share_id)")
        # 在线记事本：share_token 非空表示已开启分享（/n/<token>），ver 防止多个页面互相覆盖
        c.execute("""CREATE TABLE IF NOT EXISTS notes(
            id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER,
            title TEXT, content TEXT NOT NULL DEFAULT '',
            created INTEGER, updated INTEGER, ver INTEGER NOT NULL DEFAULT 1,
            share_token TEXT UNIQUE, share_pw TEXT)""")
        # 兼容老版本数据库：补上新增的列
        for table, col, typ in (("sessions", "user_id", "INTEGER"),
                                ("shares", "owner_id", "INTEGER"),
                                ("users", "remark", "TEXT"),
                                ("users", "pw_plain", "TEXT"),
                                ("files", "owner_id", "INTEGER"),
                                ("files", "pinned", "INTEGER NOT NULL DEFAULT 0"),
                                ("files", "sort_order", "INTEGER"),
                                ("shares", "pw", "TEXT"),
                                ("shares", "nodl", "INTEGER NOT NULL DEFAULT 0")):
            cols = [r["name"] for r in c.execute(f"PRAGMA table_info({table})")]
            if col not in cols:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
        _migrate_to_multiuser(c)
        # Keep file ownership after a share is deleted. Old orphan files have no
        # reliable owner and remain accessible to administrators only.
        c.execute("""UPDATE files SET owner_id=(
            SELECT owner_id FROM shares WHERE shares.id=files.share_id)
            WHERE owner_id IS NULL AND EXISTS (
                SELECT 1 FROM shares WHERE shares.id=files.share_id)""")
    _restrict_data_perms()
    if has_users():
        try:
            os.unlink(setup_token_path())
        except FileNotFoundError:
            pass
    else:
        _ensure_setup_token()

def _ensure_setup_token():
    # Public installs listen on 0.0.0.0 before the owner opens /setup. Only
    # someone with access to the server should be able to claim the first admin.
    if os.path.exists(setup_token_path()):
        return
    token = secrets.token_hex(32)
    fd, tmp = tempfile.mkstemp(prefix=".setup-", dir=DATA_DIR)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as out:
            out.write(token + "\n")
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(tmp, setup_token_path())
        except FileExistsError:
            pass  # Another startup already created the token.
    finally:
        os.unlink(tmp)

def create_initial_admin(pw, setup_code):
    if len(pw) < 4:
        raise ValueError("密码至少 4 位")
    try:
        with open(setup_token_path(), encoding="ascii") as f:
            expected = f.read().strip()
    except FileNotFoundError:
        raise ValueError("初始化码不可用，请检查服务器 data/setup-token 文件")
    if len(setup_code) != 64 or not hmac.compare_digest(setup_code, expected):
        raise ValueError("初始化码错误")
    with db() as c:
        # The outer /setup check is only for routing. Serialize the actual
        # first-admin creation so two simultaneous requests cannot both win.
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return None
        now = int(time.time())
        cur = c.execute("INSERT INTO users(pw,pw_plain,is_admin,created) VALUES(?,?,?,?)",
                        (hash_pw(pw), pw, 1, now))
        admin = {"id": cur.lastrowid, "is_admin": True}
    try:
        os.unlink(setup_token_path())
    except FileNotFoundError:
        pass
    return admin

def _migrate_to_multiuser(c):
    # 老版本只有 meta.pw 一个密码：转成 users 表的第一条管理员记录，
    # 老分享全部归到管理员名下；旧会话没有 user_id，一律作废重登。
    if c.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0:
        return
    old = c.execute("SELECT v FROM meta WHERE k='pw'").fetchone()
    if not old:
        return  # 全新安装：/setup 会创建管理员账号
    now = int(time.time())
    c.execute("INSERT INTO users(pw,is_admin,created) VALUES(?,?,?)",
              (old["v"], 1, now))
    admin_id = c.execute("SELECT id FROM users WHERE is_admin=1").fetchone()["id"]
    c.execute("UPDATE shares SET owner_id=? WHERE owner_id IS NULL", (admin_id,))
    c.execute("DELETE FROM sessions")
    c.execute("DELETE FROM meta WHERE k='pw'")

def meta_get(k):
    with db() as c:
        r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r["v"] if r else None

def meta_set(k, v):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)", (k, v))

# ---------------- 密码与会话 ----------------
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 200_000)
    return salt.hex() + "$" + h.hex()

def check_pw(pw, stored):
    try:
        salt_hex, _ = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        # 数据库里的哈希损坏（没有 $ 分隔、或 salt 不是合法 hex）：
        # 之前 bytes.fromhex 在 try 外面，直接抛 ValueError，
        # /login 会 500；损坏的哈希只能判为密码不对。
        return False
    return hmac.compare_digest(hash_pw(pw, salt), stored)

# ---------------- 多用户：密码即账号 ----------------
# 没有用户名，登录只输密码：不同的密码对应不同的账号。
# 账号只能由管理员添加，没有注册入口。

def has_users():
    with db() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0

def list_users():
    with db() as c:
        return c.execute(
            "SELECT id, is_admin, created, remark FROM users ORDER BY id").fetchall()

def create_user(pw, is_admin=False, remark=""):
    # 密码即账号身份：密码不能与现有任何账号重复，否则登录时无法区分。
    # remark 是管理员给账号的备注名（比如给了谁），仅展示用。
    # pw_plain 存明文：管理员要点"眼睛"查看用户密码（用户改密码时同步更新）。
    if len(pw) < 4:
        raise ValueError("密码至少 4 位")
    remark = (remark or "").strip()[:50]
    with db() as c:
        # 查重和写入放在同一个写事务里：两个并发请求用同一个密码建号时，
        # 之前都能通过查重，结果两个账号同密码，登录只能进其中一个。
        c.execute("BEGIN IMMEDIATE")
        for r in c.execute("SELECT pw FROM users"):
            if check_pw(pw, r["pw"]):
                raise ValueError("这个密码已经被别的账号用了，换一个")
        now = int(time.time())
        cur = c.execute("INSERT INTO users(pw,pw_plain,is_admin,created,remark) VALUES(?,?,?,?,?)",
                        (hash_pw(pw), pw, 1 if is_admin else 0, now, remark))
        return {"id": cur.lastrowid, "is_admin": bool(is_admin)}

def get_user_pw(uid):
    # 取账号的明文密码（仅管理员调用；老版本迁移来的账号明文未知时返回 None）。
    with db() as c:
        r = c.execute("SELECT pw_plain FROM users WHERE id=?", (uid,)).fetchone()
        return r["pw_plain"] if r else None

def set_user_remark(uid, remark):
    # 管理员给账号改备注名：只展示用，不影响登录（登录只认密码）。
    with db() as c:
        c.execute("UPDATE users SET remark=? WHERE id=?",
                  ((remark or "").strip()[:50], uid))

def find_user_by_pw(pw):
    with db() as c:
        for r in c.execute("SELECT id, pw, is_admin FROM users"):
            if check_pw(pw, r["pw"]):
                return {"id": r["id"], "is_admin": bool(r["is_admin"])}
    return None

def get_user(uid):
    with db() as c:
        r = c.execute("SELECT id, is_admin FROM users WHERE id=?", (uid,)).fetchone()
        return {"id": r["id"], "is_admin": bool(r["is_admin"])} if r else None

def set_user_pw(uid, pw):
    if len(pw) < 4:
        raise ValueError("密码至少 4 位")
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        for r in c.execute("SELECT id, pw FROM users WHERE id!=?", (uid,)):
            if check_pw(pw, r["pw"]):
                raise ValueError("这个密码已经被别的账号用了，换一个")
        # 同步更新明文：管理员点"眼睛"看到的永远是当前密码
        c.execute("UPDATE users SET pw=?, pw_plain=? WHERE id=?",
                  (hash_pw(pw), pw, uid))

def delete_user(uid):
    # 删账号：踢掉他的所有会话；他的分享链接失效（文件按现有规则保留，
    # 在"全部文件"里显示为"链接已删"，管理员可手动清理）。
    # 笔记同理：关闭分享，内容保留给管理员处理。
    with db() as c:
        for r in c.execute("SELECT id FROM shares WHERE owner_id=?", (uid,)).fetchall():
            c.execute("DELETE FROM shares WHERE id=?", (r["id"],))
        c.execute("UPDATE notes SET share_token=NULL, share_pw=NULL WHERE owner_id=?", (uid,))
        c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        c.execute("DELETE FROM users WHERE id=?", (uid,))

def can_manage_share(user, share):
    # 管理员可操作任何分享；普通用户只能操作自己的
    return user["is_admin"] or share["owner_id"] == user["id"]

def new_session(user_id):
    tok = secrets.token_urlsafe(32)
    now = int(time.time())
    with db() as c:
        c.execute("INSERT INTO sessions(token,user_id,created,expires)"
                  " VALUES(?,?,?,?)",
                  (tok, user_id, now, now + SESSION_DAYS * 86400))
    return tok

def session_user(tok):
    # 会话对应的账号，不存在/过期返回 None
    if not tok:
        return None
    with db() as c:
        r = c.execute(
            "SELECT u.id, u.is_admin FROM sessions s"
            " JOIN users u ON s.user_id=u.id"
            " WHERE s.token=? AND s.expires>?", (tok, time.time())).fetchone()
    return {"id": r["id"], "is_admin": bool(r["is_admin"])} if r else None

def drop_session(tok):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (tok,))

def new_share_id():
    with db() as c:
        for _ in range(20):
            sid = secrets.token_urlsafe(6)[:8]
            if not c.execute("SELECT 1 FROM shares WHERE id=?", (sid,)).fetchone():
                return sid
    raise RuntimeError("cannot generate share id")

# ---------------- 分享记录 ----------------
def get_share(sid):
    with db() as c:
        return c.execute("SELECT * FROM shares WHERE id=?", (sid,)).fetchone()

def share_files(sid):
    with db() as c:
        return c.execute("SELECT * FROM files WHERE share_id=? ORDER BY "
                         "pinned DESC, sort_order IS NOT NULL, sort_order, id DESC", (sid,)).fetchall()

def arrange_share_file(sid, fid, action, user):
    if action not in ("up", "down", "pin", "unpin"):
        raise ValueError("排序操作无效")
    with db() as c:
        # Serialize read/modify/write, including permission and expiry checks.
        c.execute("BEGIN IMMEDIATE")
        share = c.execute("SELECT * FROM shares WHERE id=?", (sid,)).fetchone()
        if not share or share["type"] != "send" or is_expired(share):
            raise LookupError("分享不存在或已过期")
        if not can_manage_share(user, share):
            raise PermissionError("只能修改自己的分享")
        rows = c.execute("SELECT * FROM files WHERE share_id=? ORDER BY "
                         "pinned DESC, sort_order IS NOT NULL, sort_order, id DESC", (sid,)).fetchall()
        target = next((r for r in rows if r["id"] == fid), None)
        if target is None:
            raise LookupError("文件不存在")
        pinned = target["pinned"]
        group = [r["id"] for r in rows if r["pinned"] == pinned]
        if action in ("pin", "unpin"):
            desired = int(action == "pin")
            if desired == pinned:
                return
            pinned = desired
            group = [r["id"] for r in rows if r["pinned"] == pinned] + [fid]
            c.execute("UPDATE files SET pinned=? WHERE id=? AND share_id=?",
                      (pinned, fid, sid))
        else:
            pos = group.index(fid)
            other = pos + (-1 if action == "up" else 1)
            if not 0 <= other < len(group):
                return
            group[pos], group[other] = group[other], group[pos]
        c.executemany("UPDATE files SET sort_order=? WHERE id=? AND share_id=?",
                      [(pos, file_id, sid) for pos, file_id in enumerate(group)])

def is_expired(share):
    return share["expires"] and share["expires"] < time.time()

# ---------------- 分享密码 ----------------
# 发送分享可以加 4 位提取密码（数字或字母，不区分大小写，统一存小写）。
# 存明文：分享者要在控制台看到密码好转告别人。访客输对后发一个只对
# /s/<id> 有效的 cookie，值是 HMAC(密钥, 分享id+密码)：改密码或删密码后
# 旧 cookie 自动失效。
def normalize_share_pw(pw):
    pw = (pw or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9]{4}", pw):
        raise ValueError("密码必须是 4 位数字或字母")
    return pw.lower()

# ---------------- 下载开关 ----------------
# 发送分享可以关闭下载：访客打开分享页看不到任何下载按钮，/s/<id>/f/<fid>
# 直接 403；在线查看只保留浏览器能内联显示的格式，不会退回成附件下载。
# 分享者本人和管理员不受影响。
def share_nodl(share):
    return bool(dict(share).get("nodl"))

def set_share_nodl(sid, nodl):
    with db() as c:
        c.execute("UPDATE shares SET nodl=? WHERE id=?", (1 if nodl else 0, sid))

def set_share_pw(sid, pw):
    with db() as c:
        c.execute("UPDATE shares SET pw=? WHERE id=?", (pw or None, sid))

def _share_pw_key():
    # 先只读：每次访问加密分享（视频拖动会连发很多请求）都写库会和其他写事务抢锁。
    # 第一次没有密钥时才写，INSERT OR IGNORE 保证并发时也只有一个密钥。
    key = meta_get("share_pw_key")
    if key:
        return key
    with db() as c:
        c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('share_pw_key',?)",
                  (secrets.token_hex(32),))
    return meta_get("share_pw_key")

def share_unlock_token(sid, pw):
    return hmac.new(_share_pw_key().encode(), f"{sid}:{pw}".encode(),
                    hashlib.sha256).hexdigest()[:32]

def delete_share(sid):
    # 只删除分享链接：文件保留在"全部文件"里，由用户手动删除。
    # 过期自动清理也走这里：链接失效，文件同样保留。
    with db() as c:
        c.execute("DELETE FROM shares WHERE id=?", (sid,))

def delete_share_with_files(sid):
    """删除分享链接，并连同只属于这个分享的文件一起删除（磁盘 + 记录）。
    文件从此不再出现在控制台的“全部文件”里；同一份数据被硬链接到别的
    分享的，那些分享里的目录项各自独立，不受影响。"""
    removed = 0
    with db() as c:
        # 和删除文件、修改分享串行，避免验证之后文件又被别的请求加进来。
        c.execute("BEGIN IMMEDIATE")
        rows = c.execute("SELECT id, stored FROM files WHERE share_id=?", (sid,)).fetchall()
        for r in rows:
            try:
                os.unlink(os.path.join(FILES_DIR, r["stored"]))
            except OSError:
                pass
            c.execute("DELETE FROM files WHERE id=?", (r["id"],))
            removed += 1
        c.execute("DELETE FROM shares WHERE id=?", (sid,))
    return removed

def all_files(user):
    # 已过期的分享（每小时会被清理线程删掉）在删掉之前也不显示，
    # 否则控制台"全部文件"里会躺着打不开链接的幽灵文件。
    now = int(time.time())
    with db() as c:
        where = "" if user["is_admin"] else " AND f.owner_id=?"
        args = (now,) if user["is_admin"] else (now, user["id"])
        return c.execute(
            "SELECT f.id,f.share_id,f.filename,f.size,f.created,s.type,s.title,f.owner_id"
            " FROM files f LEFT JOIN shares s ON f.share_id=s.id"
            " WHERE (s.id IS NULL OR s.expires=0 OR s.expires>?)" + where +
            " ORDER BY f.id DESC", args).fetchall()

def delete_files(ids):
    removed = 0
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        for fid in ids:
            r = c.execute("SELECT stored FROM files WHERE id=?", (fid,)).fetchone()
            if r:
                try:
                    os.unlink(os.path.join(FILES_DIR, r["stored"]))
                except OSError:
                    pass
                c.execute("DELETE FROM files WHERE id=?", (fid,))
                removed += 1
    return removed

def split_filename(fn):
    # 改名时扩展名（格式）固定不变，只能改前面的部分
    return os.path.splitext(fn)

def rename_file(fid, stem, user, sid=None):
    """改文件名，扩展名保持原样。sid 非空时只改这个分享里的文件（分享页），
    否则按"全部文件"的权限：管理员可改任何文件，普通用户只能改自己的。"""
    # 和上传时的 _clean_filename 一样去掉控制字符和双向文本控制符
    stem = re.sub("[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", stem or "").strip()
    if not stem:
        raise ValueError("文件名不能为空")
    if "/" in stem or "\\" in stem:
        raise ValueError("文件名不能包含 / 或 \\")
    with db() as c:
        # 和删除、排序串行：校验之后文件不会被别人删掉或挪走
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT f.filename, f.share_id, f.owner_id, s.type AS stype,"
                        " s.expires, s.owner_id AS sowner"
                        " FROM files f LEFT JOIN shares s ON s.id=f.share_id"
                        " WHERE f.id=?", (fid,)).fetchone()
        # 已过期（还没被清理）的分享里的文件在"全部文件"里也不显示，同样不许改
        if not row or (row["stype"] is not None and row["expires"] and
                       row["expires"] <= time.time()):
            raise LookupError("文件不存在")
        if sid is not None:
            if row["share_id"] != sid or row["stype"] != "send":
                raise LookupError("文件不存在")
            if not can_manage_share(user, {"owner_id": row["sowner"]}):
                raise PermissionError("只能修改自己的分享")
        elif not user["is_admin"] and row["owner_id"] != user["id"]:
            raise PermissionError("只能修改自己的文件")
        ext = split_filename(row["filename"])[1]
        new = stem + ext
        # 新名字的扩展名必须和原来一致：原来没有扩展名时，不允许靠 "a.exe" 加出一个格式
        if split_filename(new)[1] != ext or new in (".", ".."):
            raise ValueError("不能修改文件格式（扩展名）")
        if len(new) > 200:
            raise ValueError("文件名太长（最多 200 个字符）")
        c.execute("UPDATE files SET filename=? WHERE id=?", (new, fid))
    return new

def add_existing_files(sid, ids, user):
    """把可见的已有文件加入发送分享，原文件及原分享保持独立。"""
    if not ids or len(ids) > 200 or len(set(ids)) != len(ids):
        raise ValueError("请选择 1 至 200 个不同的文件")
    created = []
    try:
        with db() as c:
            # 和删除文件、修改分享串行，避免验证之后原文件就被删掉。
            c.execute("BEGIN IMMEDIATE")
            share = c.execute("SELECT * FROM shares WHERE id=?", (sid,)).fetchone()
            if (not share or share["type"] != "send" or
                    (share["expires"] and share["expires"] <= time.time())):
                raise ValueError("发送分享不存在或已过期")
            if not can_manage_share(user, share):
                raise PermissionError("只能操作自己的分享")
            for fid in ids:
                row = c.execute("SELECT f.*, s.expires FROM files f"
                                " LEFT JOIN shares s ON s.id=f.share_id"
                                " WHERE f.id=?", (fid,)).fetchone()
                if (not row or (not user["is_admin"] and
                                row["owner_id"] != user["id"]) or
                        (row["expires"] and row["expires"] <= time.time())):
                    raise ValueError("所选文件不存在或不可访问")
                if row["share_id"] == sid:
                    raise ValueError("所选文件已在这个分享里")
                source = os.path.join(FILES_DIR, row["stored"])
                stored = secrets.token_hex(24)
                dest = os.path.join(FILES_DIR, stored)
                # 同目录硬链接不重复占用文件数据；两条目录项可分别删除。
                os.link(source, dest)
                created.append(dest)
                c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                          " VALUES(?,?,?,?,?,?)",
                          (sid, row["filename"], stored, row["size"],
                           int(time.time()), share["owner_id"]))
    except Exception:
        # 数据库回滚后移除刚建的硬链接，不留下磁盘孤儿。
        for path in created:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    return len(created)

# ---------------- 给同一台服务器上的其他程序用的接口 ----------------
# 比如 ytdlp-web（存视频）：下好的视频点「上传到文件传输」，直接进某个发送分享。
# 鉴权用一把随机密钥，存在数据目录的 ext-key 文件里（0600，只有 root 能读）。
# 同机程序自己去读这个文件，不用人工复制粘贴；能读到它的人本来就是 root。
# 请求头带 Authorization: Bearer <密钥>。
def ext_key_path():
    return os.path.join(DATA_DIR, "ext-key")

def ext_key():
    """读密钥，没有就生成一把。返回字符串，失败返回 None（接口就当没开）。"""
    path = ext_key_path()
    try:
        with open(path, encoding="ascii") as f:
            key = f.read().strip()
        if re.fullmatch(r"[0-9a-f]{64}", key):
            return key
    except FileNotFoundError:
        pass
    except OSError:
        return None
    key = secrets.token_hex(32)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".ext-key-", dir=DATA_DIR)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as out:
                out.write(key + "\n")
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        tmp = None
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return None
    return key

def ext_list_shares():
    """所有没过期的发送分享（不分账号，等同管理员看到的列表），新的在前。"""
    now = int(time.time())
    with db() as c:
        rows = c.execute(
            "SELECT s.id, s.title, s.created, s.expires, u.remark,"
            " COUNT(f.id) AS n, COALESCE(SUM(f.size),0) AS bytes"
            " FROM shares s LEFT JOIN files f ON f.share_id=s.id"
            " LEFT JOIN users u ON u.id=s.owner_id"
            " WHERE s.type='send' AND (s.expires=0 OR s.expires IS NULL OR s.expires>?)"
            " GROUP BY s.id ORDER BY s.created DESC, s.id", (now,)).fetchall()
    return [{"id": r["id"], "title": r["title"] or "", "files": r["n"],
             "size": hsize(r["bytes"]), "owner": r["remark"] or "",
             "expires": r["expires"] or 0} for r in rows]

# ---------------- 在线记事本 ----------------
# 登录后在控制台新建笔记，在 /note/<id> 编辑（自动保存）。开启分享后得到
# /n/<token> 只读链接，可加 6 位数字密码；访客和作者都能下载成 txt。
# 关闭分享会清掉 token 和密码，再次开启是一个新链接，旧链接立即失效。
NOTE_MAX_CHARS = 200_000
# 表单是 urlencoded：一个字最多编码成 12 个字符（4 字节 UTF-8 × %XX）
NOTE_FORM_MAX = NOTE_MAX_CHARS * 12 + 64 * 1024

class NoteConflict(Exception):
    pass

def can_manage_note(user, note):
    # 管理员可操作任何笔记；普通用户只能操作自己的
    return user["is_admin"] or note["owner_id"] == user["id"]

def get_note(nid):
    with db() as c:
        return c.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()

def note_by_token(token):
    with db() as c:
        return c.execute("SELECT * FROM notes WHERE share_token=?", (token,)).fetchone()

def list_notes(user):
    # 列表不带正文，只取字数
    where = "" if user["is_admin"] else " WHERE owner_id=?"
    args = () if user["is_admin"] else (user["id"],)
    with db() as c:
        return c.execute("SELECT id, owner_id, title, length(content) AS chars, created, updated,"
                         " share_token, share_pw FROM notes" + where +
                         " ORDER BY updated DESC, id DESC", args).fetchall()

def _clean_note_title(title):
    title = re.sub("[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", title or "").strip()
    return title[:100]

def create_note(user, title=""):
    now = int(time.time())
    with db() as c:
        cur = c.execute("INSERT INTO notes(owner_id,title,content,created,updated)"
                        " VALUES(?,?,?,?,?)", (user["id"], _clean_note_title(title), "", now, now))
        return cur.lastrowid

def _managed_note(c, nid, user):
    note = c.execute("SELECT * FROM notes WHERE id=?", (nid,)).fetchone()
    if not note:
        raise LookupError("笔记不存在")
    if not can_manage_note(user, note):
        raise PermissionError("只能操作自己的笔记")
    return note

def save_note(nid, user, title, content, ver):
    """保存标题和正文。ver 是页面打开时的版本号：别的页面先保存过就拒绝，
    避免两个标签页互相覆盖。返回新的 (版本号, 更新时间)。"""
    content = (content or "").replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    if len(content) > NOTE_MAX_CHARS:
        raise ValueError("笔记太长（最多 %d 字）" % NOTE_MAX_CHARS)
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        note = _managed_note(c, nid, user)
        if note["ver"] != ver:
            raise NoteConflict("这篇笔记已在别的页面修改过，请先复制你的内容，再刷新页面")
        now = int(time.time())
        c.execute("UPDATE notes SET title=?, content=?, updated=?, ver=ver+1 WHERE id=?",
                  (_clean_note_title(title), content, now, nid))
        return ver + 1, now

def delete_note(nid, user):
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        _managed_note(c, nid, user)
        c.execute("DELETE FROM notes WHERE id=?", (nid,))

def set_note_share(nid, user, on):
    """开启分享返回 token（已开启的保持原链接）；关闭分享返回 None。"""
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        note = _managed_note(c, nid, user)
        if not on:
            c.execute("UPDATE notes SET share_token=NULL, share_pw=NULL WHERE id=?", (nid,))
            return None
        if note["share_token"]:
            return note["share_token"]
        for _ in range(20):
            token = secrets.token_urlsafe(9)
            if not c.execute("SELECT 1 FROM notes WHERE share_token=?", (token,)).fetchone():
                c.execute("UPDATE notes SET share_token=? WHERE id=?", (token, nid))
                return token
    raise RuntimeError("cannot generate note token")

def set_note_share_pw(nid, user, pw):
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        note = _managed_note(c, nid, user)
        if not note["share_token"]:
            raise ValueError("请先开启分享")
        c.execute("UPDATE notes SET share_pw=? WHERE id=?", (pw or None, nid))

def normalize_note_pw(pw):
    # 笔记分享密码：6 位数字（文件分享仍是 4 位数字或字母）
    pw = (pw or "").strip()
    if not re.fullmatch(r"[0-9]{6}", pw):
        raise ValueError("密码必须是 6 位数字")
    return pw

def note_unlock_token(token, pw):
    # 和发送分享共用密钥，加前缀区分，两边的 cookie 不能互用
    return share_unlock_token("note:" + token, pw)

def note_txt_name(title):
    # 下载文件名：去掉 Windows / macOS 不允许的字符，没有标题就叫"笔记"
    name = re.sub(r'[\\/:*?"<>|]', "_", _clean_note_title(title)).strip(" .")
    return (name[:80] or "笔记") + ".txt"

def note_txt_bytes(content):
    # 带 BOM：老版 Windows 记事本才能认出 UTF-8，不会把中文显示成乱码
    return b"\xef\xbb\xbf" + (content or "").encode("utf-8")

def cleanup_expired():
    now = int(time.time())
    with db() as c:
        rows = c.execute("SELECT id FROM shares WHERE expires>0 AND expires<?", (now,)).fetchall()
    for r in rows:
        delete_share(r["id"])
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires<?", (now,))

def cleanup_loop():
    while True:
        time.sleep(3600)
        try:
            cleanup_expired()
        except Exception:
            pass


# ---------------- 流式 multipart 解析 ----------------
class UploadTooLarge(Exception):
    pass

class BadUpload(Exception):
    pass

# multipart 解析的前置快速拒绝只拦"明显超大"的请求体：信封本身
# （boundary/头，几百字节）不计入文件大小，精确的账在流式写文件时
# 按实际文件字节数扣（见 parse_multipart 里的 charge）。这样"页面上
# 显示的最大可上传"与"实际能传"严格一致：正好卡着上限的文件不会
# 因为信封多出几百字节就被 413。
_PRECHECK_SLACK = 1024 * 1024

# 单次上传请求里最多带多少个文件 part：每个文件 part 都会在磁盘上
# 建一个临时文件再写 DB，不设上限的话，攻击者可以用 10GB 的请求体塞
# 下几千万个空文件 part（每个只占一百多字节），把磁盘 inode 和
# SQLite 拖死。正常人一次传 200 个文件绰绰有余。
MAX_FILES_PER_REQUEST = 200

# 单次上传请求里最多带多少个纯字段 part：字段 part 不走文件额度的
# charge（只有文件字节才扣 budget），也不落盘，直接进内存 dict。
# 不限数量的话，攻击者可以用 10GB 请求体塞几千万个碎字段 part
#（每个几十字节），fields dict 的内存直接爆炸——文件 part 有
# MAX_FILES_PER_REQUEST 兜底，这里之前漏了。正常表单字段从不超过两位数。
MAX_FIELDS_PER_REQUEST = 100

# 接收链接无需登录。只限制字段数量和单个字段 1MB 时，一个请求仍可
# 累积约 100MB 的 fields dict，足以让低内存 VPS 的进程被 OOM 杀掉。
# 实际表单字段只是 title/expiry 等短文本，限制单项和累计大小。
MAX_FIELD_BYTES = 64 * 1024
MAX_FIELDS_TOTAL_BYTES = 256 * 1024
MAX_PART_NAME_BYTES = 256

# ---------------- 分片上传 ----------------
# 大文件一次 POST 传完，经过 Cloudflare / Caddy 时很容易因为
# “单个请求耗时太长”被中间环节掐掉。浏览器这边如果用 fetch 传，
# 既看不到片内进度，请求挂死也不会超时，进度条就一直停着。
# 切成 1MB：慢速网络也能在常见的 100 秒代理超时前传完一片；
# 某一片卡住只中断并重传这一片。
CHUNK_SIZE = 1 * 1024 * 1024  # 每片 1MB
CHUNK_TTL = 2 * 3600  # 分片会话 2 小时没传完就清理临时文件

# 服务端同时存在的分片上传会话上限：每个会话占一个内存条目 + 磁盘上一个
# 临时文件。kind=upload 走接收链接，免登录、链接是公开分享的，不限数量
# 会被拿来刷爆内存和 inode（会话 2 小时才过期，刷的速度远快于过期速度）。
# 正常人同时传几十个文件顶天了，1000 是留足余量的上限。
MAX_CHUNK_SESSIONS = 1000

# 分片上传的前端通用函数：分享页“添加文件”、接收页“上传”、控制台
# “发送文件”三个上传入口共用。用 XHR 而不是 fetch：fetch 没有上传进度，
# 连接挂死时 Promise 也不会结束，进度条就停在那里。某一片 30 秒没有
# 新字节就中断这条连接并退避重试；服务端认同一片的重传，不会把文件写坏。
CHUNK_JS = r"""
function escapeHtml(s){return String(s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
var CHUNK_SIZE=@@CHUNK@@;
// params: {sid, kind:'add'|'upload'}；ui: {prog, pct, stat}
// 成功 resolve()，失败 reject(Error)，错误信息可直接展示给用户。
function chunkUpload(params, files, ui){
  return new Promise(function(resolve, reject){
    var STALL_MS=30000, HARD_MS=600000, MAX_TRIES=4;
    var total=0, i, doneBytes=0, shown=0, stopped=false;
    for(i=0;i<files.length;i++) total+=files[i].size;
    function fmt(n){
      if(typeof fmtSize==='function') return fmtSize(n);
      if(n<1024) return n+' B';
      if(n<1048576) return (n/1024).toFixed(1)+' KB';
      return (n/1048576).toFixed(1)+' MB';
    }
    function paint(extra){
      var n=doneBytes+(extra||0);
      if(n<0) n=0;
      if(total>0 && n>total) n=total;
      if(n>shown) shown=n;
      var p=total>0?Math.floor(shown*100/total):0;
      if(p>99) p=99;
      if(ui.prog) ui.prog.value=p;
      if(ui.pct) ui.pct.textContent=p+'%';
    }
    function stop(err){
      if(stopped) return;
      stopped=true;
      reject(err instanceof Error?err:new Error(String(err||'上传失败')));
    }
    function retryable(status, j){
      // 网络中断、代理超时、服务端明确说可以重试的才重传。
      // 权限、文件过大、磁盘满、分片作废重传也没用。
      if(status===0||status===408||status===429) return true;
      if(status===502||status===503||status===504||status>=520) return true;
      var msg=(j&&j.error)||'';
      return msg.indexOf('请重试')>=0;
    }
    // allow500：建会话和传片失败可以整片重来。完成入库的 500 不重试，
    // 避免服务端已经收齐后再被重放。
    function post(url, body, asForm, onBytes, allow500){
      return new Promise(function(res, rej){
        var tries=0;
        function send(){
          if(stopped) return;
          tries++;
          var xhr=new XMLHttpRequest();
          var settled=false, last=Date.now(), started=last;
          var timer=setInterval(function(){
            if(settled||stopped) return;
            var now=Date.now();
            if(now-last>=STALL_MS) failTry(new Error('网络卡住，正在重试'));
            else if(now-started>=HARD_MS) failTry(new Error('这一片耗时太长，正在重试'));
          },1000);
          function cleanup(){
            clearInterval(timer);
            try{xhr.onabort=null; xhr.abort();}catch(e){}
          }
          function failTry(err){
            if(settled||stopped) return;
            settled=true;
            cleanup();
            if(tries<MAX_TRIES){
              if(ui.stat) ui.stat.textContent=(err.message||'正在重试')+'（'+tries+'/'+MAX_TRIES+'）…';
              setTimeout(send, 800*tries*tries);
            }else{
              rej(new Error((err.message||'上传失败')+'（已重试多次仍失败）'));
            }
          }
          function succeed(j){
            if(settled||stopped) return;
            settled=true;
            clearInterval(timer);
            res(j);
          }
          xhr.open('POST', url);
          if(asForm) xhr.setRequestHeader('Content-Type','application/x-www-form-urlencoded');
          xhr.upload.onprogress=function(e){
            last=Date.now();
            if(onBytes&&e.lengthComputable) onBytes(e.loaded);
          };
          xhr.upload.onload=function(){last=Date.now();};
          xhr.onprogress=function(){last=Date.now();};
          xhr.onload=function(){
            if(settled||stopped) return;
            last=Date.now();
            var j=null;
            try{j=JSON.parse(xhr.responseText);}catch(e){}
            if(j&&j.ok){succeed(j); return;}
            var msg=(j&&j.error)||('请求失败('+(xhr.status||0)+')');
            if(retryable(xhr.status, j)||(allow500&&xhr.status===500)) failTry(new Error(msg));
            else{settled=true; clearInterval(timer); rej(new Error(msg));}
          };
          xhr.onerror=function(){failTry(new Error('网络错误'));};
          xhr.ontimeout=function(){failTry(new Error('上传超时'));};
          try{xhr.send(body==null?'':body);}
          catch(e){failTry(new Error('网络错误'));}
        }
        send();
      });
    }
    function upFile(fi){
      if(stopped) return;
      if(fi>=files.length){paint(0); resolve(); return;}
      var f=files[fi];
      var nchunks=Math.max(1, Math.ceil(f.size/CHUNK_SIZE));
      if(ui.stat) ui.stat.innerHTML='正在上传 <b>'+escapeHtml(f.name)+'</b>（'+(fi+1)+'/'+files.length+'）…';
      post('/api/chunk_init',
        'sid='+encodeURIComponent(params.sid)+'&kind='+params.kind+
        '&name='+encodeURIComponent(f.name)+'&size='+f.size+'&chunks='+nchunks,
        true, null, true).then(function(j){
        if(stopped) return;
        var up=j.up;
        function upChunk(c){
          if(stopped) return;
          if(c>=nchunks){
            post('/api/chunk_done','up='+encodeURIComponent(up), true, null, false).then(function(){
              if(stopped) return;
              upFile(fi+1);
            }).catch(stop);
            return;
          }
          var blob=f.slice(c*CHUNK_SIZE,(c+1)*CHUNK_SIZE);
          function note(loaded){
            paint(loaded||0);
            if(ui.stat) ui.stat.innerHTML='正在上传 <b>'+escapeHtml(f.name)+'</b>（'+(fi+1)+'/'+files.length
              +'）'+fmt(doneBytes+(loaded||0))+' / '+fmt(total);
          }
          note(0);
          post('/api/chunk?up='+encodeURIComponent(up)+'&i='+c, blob, false, note, true).then(function(){
            if(stopped) return;
            doneBytes+=blob.size;
            paint(0);
            upChunk(c+1);
          }).catch(stop);
        }
        upChunk(0);
      }).catch(stop);
    }
    paint(0);
    upFile(0);
  });
}
""".replace("@@CHUNK@@", str(CHUNK_SIZE))

# urlencoded 表单最多解析多少个字段：1MB 的 body 全是 a0=1&a1=1… 这种
# 碎字段时，parse_qs 会造出十几万个 dict 条目（几十 MB 临时内存）。
# 我们的表单字段从不超过两位数，2000 是留足余量的上限。
# max_num_fields 参数是 Python 3.10.7+ 才有的，老版本没有就退回不限。
_MAX_FORM_FIELDS = 2000

def _fix_header_encoding(v):
    """HTTP 头是按 latin1 解码的；如果里面实际是 UTF-8 字节（如中文文件名），还原它。"""
    try:
        return v.encode("latin1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return v

def _split_params(disp):
    """按分号切 Content-Disposition 的参数，但双引号里的分号不算分隔符。
    直接 disp.split(";") 会把 filename="a;b.txt" 从中间切断，文件名被截成 "\"a"。"""
    parts, cur, quoted, esc = [], [], False, False
    for ch in disp:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\" and quoted:
            cur.append(ch)
            esc = True
        elif ch == '"':
            quoted = not quoted
            cur.append(ch)
        elif ch == ";" and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts

def _disp_param(disp, key):
    """从 Content-Disposition 头取参数，支持 filename*=UTF-8''... 形式（按 RFC 6266 优先于 filename=）"""
    kl = key.lower()
    plain = None
    for part in _split_params(disp):
        p = part.strip()
        pl = p.lower()
        if pl.startswith(kl + "*="):
            v = p.split("=", 1)[1].strip()
            if "''" in v:
                enc, _, val = v.partition("''")
                try:
                    return unquote(val, encoding=enc or "utf-8", errors="replace")
                except (LookupError, ValueError):
                    # 编码名是客户端随便填的（如 filename*=GARBAGE''...）：
                    # unquote 对未知编码抛 LookupError。回退到 utf-8 解码，
                    # 畸形输入按普通文件名处理，不应 500。
                    return unquote(val, encoding="utf-8", errors="replace")
            return v.strip('"')
        if plain is None and pl.startswith(kl + "="):
            v = p.split("=", 1)[1].strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            plain = _fix_header_encoding(v)
    return plain

def _clean_filename(fn):
    # 去掉控制字符：恶意文件名里的 CR/LF 会污染下载响应头（响应拆分攻击）
    fn = re.sub(r"[\x00-\x1f\x7f]", "", fn)
    # 去掉双向文本控制符（RLO 等）：接收链接是匿名上传，"发票\u202egnp.exe"
    # 在页面上会显示成"发票exe.png"，把可执行文件伪装成图片骗人下载。
    fn = re.sub("[\u202a-\u202e\u2066-\u2069]", "", fn)
    fn = os.path.basename(fn.replace("\\", "/")).strip()
    if fn in ("", ".", ".."):
        fn = "unnamed"
    if len(fn) > 200:
        # 超长文件名截断时保留扩展名：之前直接截前 200 个字，扩展名被切掉，
        # 下载下来打不开、也不能在线预览。
        root, ext = os.path.splitext(fn)
        fn = root[:200 - len(ext)] + ext if 0 < len(ext) <= 20 else fn[:200]
    return fn

def parse_multipart(rfile, content_length, boundary, max_bytes):
    """流式解析 multipart/form-data。
    文件 part 直接写入 FILES_DIR 下的随机文件名，不进内存。
    返回 (fields: dict, files: list[dict{name,filename,stored,size}])。
    出错时已落盘的临时文件会被清理。
    """
    try:
        total = int(content_length)
    except (TypeError, ValueError):
        raise BadUpload("bad content length")
    if total <= 0:
        raise BadUpload("bad content length")
    if total > max_bytes + _PRECHECK_SLACK:
        # 明显超大的直接拒掉，不必读完整个请求体
        raise UploadTooLarge()
    bnd = b"--" + boundary
    delim = b"\r\n" + bnd
    buf = bytearray()
    remaining = total
    fields, files = {}, []
    n_files = 0
    n_fields = 0
    fields_bytes = 0
    created_paths = []
    budget = max_bytes  # 实际文件字节的剩余额度（信封开销不计入）
    def charge(n):
        nonlocal budget
        budget -= n
        if budget < 0:
            raise UploadTooLarge()

    def fill(need=1):
        nonlocal remaining
        while remaining > 0 and len(buf) < need:
            data = rfile.read(min(CHUNK, remaining))
            if not data:
                break
            remaining -= len(data)
            buf.extend(data)
        return len(buf) >= need

    def drain():
        nonlocal remaining
        while remaining > 0:
            data = rfile.read(min(CHUNK, remaining))
            if not data:
                break
            remaining -= len(data)

    def read_headers():
        nonlocal remaining
        headers = {}
        while True:
            while True:
                eol = bytes(buf).find(b"\r\n")
                if eol != -1:
                    break
                if len(buf) > 65536:
                    raise BadUpload("header too long")
                # 注意：fill(4) 只保证"缓冲区至少有 4 字节"；当已有字节但
                # 找不到换行时它什么都不读，直接原地空转，曾导致真死循环。
                # 这里每轮必须真的多读一块；读完还没有就是报文被截断。
                if remaining == 0:
                    raise BadUpload("truncated headers")
                data = rfile.read(min(CHUNK, remaining))
                if not data:
                    raise BadUpload("truncated headers")
                remaining -= len(data)
                buf.extend(data)
            line = bytes(buf[:eol])
            del buf[:eol + 2]
            if not line:
                return headers
            k, _, v = line.decode("latin1").partition(":")
            headers[k.strip().lower()] = v.strip()

    def read_data_file(path):
        """流式写文件。返回 (size, ended)。消费 delimiter 及其后 2 字节。"""
        out = open(path, "wb")
        size = 0
        keep = len(delim) + 4
        try:
            while True:
                i = bytes(buf).find(delim)
                if i != -1:
                    if not fill(i + len(delim) + 2):
                        raise BadUpload("truncated data")
                    b = bytes(buf)
                    i = b.find(delim)
                    out.write(b[:i])
                    size += i
                    charge(i)
                    ended = b[i + len(delim):i + len(delim) + 2] == b"--"
                    del buf[:i + len(delim) + 2]
                    out.close()
                    return size, ended
                if len(buf) > keep:
                    n = len(buf) - keep
                    out.write(buf[:-keep])
                    size += n
                    charge(n)
                    del buf[:-keep]
                if not fill(keep + 1):
                    # 请求体已到末尾。结尾分界符后面只有 "--" 两个字节（没有
                    # CRLF），整段只有 len(delim)+2 字节，比 keep+1 少：数据
                    # 为空、且刚好读在 64KB 块边界上时，buf 里其实已经是完整
                    # 结尾。只要 buf 里找得到分界符就回到循环开头按完整分界符
                    # 处理；找不到（或不够 "--" 两个字节）才是真的被截断。
                    if bytes(buf).find(delim) == -1:
                        raise BadUpload("truncated data")
                    continue
        except BaseException:
            try:
                out.close()
            except Exception:
                pass
            try:
                os.unlink(path)
            except OSError:
                pass
            raise

    def read_data_mem(limit):
        """字段 part 读入内存（有上限）。返回 (bytes, ended)。"""
        data = bytearray()
        keep = len(delim) + 4
        while True:
            i = bytes(buf).find(delim)
            if i != -1:
                if not fill(i + len(delim) + 2):
                    raise BadUpload("truncated data")
                b = bytes(buf)
                i = b.find(delim)
                data.extend(b[:i])
                ended = b[i + len(delim):i + len(delim) + 2] == b"--"
                del buf[:i + len(delim) + 2]
                if len(data) > limit:
                    raise BadUpload("field too large")
                return bytes(data), ended
            if len(buf) > keep:
                data.extend(buf[:-keep])
                del buf[:-keep]
                if len(data) > limit:
                    raise BadUpload("field too large")
            if not fill(keep + 1):
                # 同 read_data_file：空字段恰好落在读块边界上时，结尾分界符
                # 已经在 buf 里，只是比 keep+1 短，不能当成截断。
                if bytes(buf).find(delim) == -1:
                    raise BadUpload("truncated data")
                continue

    try:
        # 跳过 preamble，定位第一个 boundary
        while True:
            i = bytes(buf).find(bnd)
            if i != -1:
                del buf[:i]
                break
            if len(buf) > 1024 * 1024:
                raise BadUpload("preamble too long")
            # 同 read_headers：fill(len(bnd)+2) 在已有足够字节但没命中时
            # 不会再读，直接原地空转，曾导致真死循环。每轮必须真的多读一块。
            if remaining == 0:
                raise BadUpload("no boundary")
            data = rfile.read(min(CHUNK, remaining))
            if not data:
                raise BadUpload("no boundary")
            remaining -= len(data)
            buf.extend(data)
        # 消费第一个 boundary 行
        if not fill(len(bnd) + 2):
            raise BadUpload("truncated")
        if bytes(buf[len(bnd):len(bnd) + 2]) == b"--":
            drain()
            return fields, files
        del buf[:len(bnd) + 2]
        # 主循环：headers -> data -> ...
        while True:
            headers = read_headers()
            disp = headers.get("content-disposition", "")
            name = _disp_param(disp, "name") or ""
            name_bytes = len(name.encode("utf-8"))
            if name_bytes > MAX_PART_NAME_BYTES:
                raise BadUpload("part name too long")
            filename = _disp_param(disp, "filename")
            if filename:
                n_files += 1
                if n_files > MAX_FILES_PER_REQUEST:
                    # 已落盘的临时文件由外层 except BaseException 清理
                    raise BadUpload("too many files")
                filename = _clean_filename(filename)
                stored = secrets.token_hex(16)
                path = os.path.join(FILES_DIR, stored)
                created_paths.append(path)
                size, ended = read_data_file(path)
                files.append({"name": name, "filename": filename,
                              "stored": stored, "size": size})
            else:
                n_fields += 1
                if n_fields > MAX_FIELDS_PER_REQUEST:
                    # 已落盘的临时文件由外层 except BaseException 清理；
                    # 这里先计数再读：超限直接拒掉，不必把这个 part 读完
                    raise BadUpload("too many fields")
                if fields_bytes + name_bytes > MAX_FIELDS_TOTAL_BYTES:
                    raise BadUpload("fields too large")
                data, ended = read_data_mem(min(
                    MAX_FIELD_BYTES,
                    MAX_FIELDS_TOTAL_BYTES - fields_bytes - name_bytes))
                fields_bytes += name_bytes + len(data)
                fields[name] = data.decode("utf-8", "replace")
            if ended:
                break
        drain()
        return fields, files
    except BaseException:
        for p in created_paths:
            try:
                os.unlink(p)
            except OSError:
                pass
        try:
            drain()
        except Exception:
            pass
        raise

# ---------------- 页面模板 ----------------
# 设计：浅色为主，系统深色模式时自动切换；所有样式内联在页面里，
# 不依赖任何 CDN，裸 VPS 断网也能正常显示。
CSS = """
/* ===== 设计 tokens：与 lucianlabs.dev/uxui-prompt 一致的暖纸色 / 圆角面板体系 ===== */
:root{
  color-scheme:light;
  --page:#E7E5E0;--panel:#F7F6F3;--card:rgba(22,21,27,.045);--field:rgba(255,255,255,.78);
  --ink:#16151B;--ink-2:rgba(22,21,27,.66);--ink-3:rgba(22,21,27,.46);
  --line:rgba(22,21,27,.08);--line-2:rgba(22,21,27,.17);
  --pill:rgba(22,21,27,.055);--pill-h:rgba(22,21,27,.09);
  --on:#16151B;--on-ink:#F7F6F3;
  --accent:#6A57F2;--accent-soft:rgba(106,87,242,.12);--accent-ink:#5743DE;
  --mint:#119C72;--ok-soft:rgba(17,156,114,.12);
  --warn:#B25E0E;--warn-soft:rgba(214,115,30,.13);
  --danger:#D23A55;--danger-soft:rgba(217,58,85,.1);--danger-line:rgba(217,58,85,.28);
  --grad:linear-gradient(115deg,#7B61FF,#3D8BFF 55%,#1FB89A);
  --shadow:0 18px 50px -24px rgba(40,30,80,.22);--r:20px;--r-sm:12px;--ease:cubic-bezier(.22,1,.36,1);
  /* 兼容旧变量名与内联样式 */
  --bg:var(--page);--text:var(--ink);--muted:var(--ink-2);--border:var(--line-2);--hover:var(--pill);
  --ok:var(--mint);--warn:var(--warn);--bad:var(--danger);--accent-text:var(--accent-ink);--accent-h:#5743DE;
  --ux-page:var(--page);--ux-surface:var(--panel);--ux-surface-2:#EFEDE8;--ux-surface-3:#E3E0DA;
  --ux-ink:var(--ink);--ux-ink-2:var(--ink-2);--ux-ink-3:var(--ink-3);--ux-line:var(--line);--ux-line-2:var(--line-2);
  --ux-accent:var(--accent);--ux-accent-soft:var(--accent-soft);--ux-accent-ink:#fff;
  --ux-mint:#119C72;--ux-warn:#D6731E;--ux-danger:#D93A55;--ux-grad:var(--grad);
  --ux-shadow:rgba(40,30,80,.14);--ux-shadow-strong:rgba(40,30,80,.3);
  --ux-ease:var(--ease);--ux-spring:cubic-bezier(.34,1.45,.64,1);
  --ux-glass:rgba(255,255,255,.58);--ux-glass-line:rgba(255,255,255,.85);
  --drop:rgba(40,30,80,.18);
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;
  --page:#000;--panel:#0F0F10;--card:rgba(255,255,255,.05);--field:rgba(255,255,255,.04);
  --ink:#F4F0E8;--ink-2:rgba(244,240,232,.68);--ink-3:rgba(244,240,232,.44);
  --line:rgba(255,255,255,.08);--line-2:rgba(255,255,255,.17);
  --pill:rgba(255,255,255,.06);--pill-h:rgba(255,255,255,.1);
  --on:#F4F0E8;--on-ink:#0B0C12;
  --accent:#B7A4FF;--accent-soft:rgba(183,164,255,.15);--accent-ink:#C9BCFF;
  --mint:#7EE8C0;--ok-soft:rgba(126,232,192,.12);--warn:#FFB26B;--warn-soft:rgba(255,178,107,.12);
  --danger:#FF7D8C;--danger-soft:rgba(255,125,140,.12);--danger-line:rgba(255,125,140,.3);
  --grad:linear-gradient(115deg,#B7A4FF,#7DB4FF 55%,#A5F2D3);--shadow:0 22px 60px -24px rgba(0,0,0,.8);
  --accent-h:#C9BCFF;--ux-surface-2:#161618;--ux-surface-3:#232327;--ux-mint:#7EE8C0;--ux-warn:#FFB26B;--ux-danger:#FF7D8C;--drop:rgba(0,0,0,.55)}}
:root[data-theme="dark"]{color-scheme:dark;
  --page:#000;--panel:#0F0F10;--card:rgba(255,255,255,.05);--field:rgba(255,255,255,.04);
  --ink:#F4F0E8;--ink-2:rgba(244,240,232,.68);--ink-3:rgba(244,240,232,.44);
  --line:rgba(255,255,255,.08);--line-2:rgba(255,255,255,.17);
  --pill:rgba(255,255,255,.06);--pill-h:rgba(255,255,255,.1);
  --on:#F4F0E8;--on-ink:#0B0C12;
  --accent:#B7A4FF;--accent-soft:rgba(183,164,255,.15);--accent-ink:#C9BCFF;
  --mint:#7EE8C0;--ok-soft:rgba(126,232,192,.12);--warn:#FFB26B;--warn-soft:rgba(255,178,107,.12);
  --danger:#FF7D8C;--danger-soft:rgba(255,125,140,.12);--danger-line:rgba(255,125,140,.3);
  --grad:linear-gradient(115deg,#B7A4FF,#7DB4FF 55%,#A5F2D3);--shadow:0 22px 60px -24px rgba(0,0,0,.8);
  --accent-h:#C9BCFF;--ux-surface-2:#161618;--ux-surface-3:#232327;--ux-mint:#7EE8C0;--ux-warn:#FFB26B;--ux-danger:#FF7D8C;--drop:rgba(0,0,0,.55)}
:root[data-theme="light"]{color-scheme:light}

/* ===== 基础 ===== */
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;min-height:100vh;background:var(--page);color:var(--ink);letter-spacing:-.01em;
  font:14.5px/1.6 "Pretendard Variable",Pretendard,-apple-system,BlinkMacSystemFont,"PingFang SC","HarmonyOS Sans SC","Source Han Sans SC","Noto Sans SC","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
::selection{background:var(--on);color:var(--on-ink)}
.wrap{margin:0 auto;padding:20px 16px 96px}
.wrap-sm{max-width:none;padding:0;min-height:100vh;background:radial-gradient(900px 420px at 15% -10%,rgba(123,97,255,.13),transparent 60%),radial-gradient(800px 420px at 100% 110%,rgba(31,184,154,.13),transparent 55%)}
.wrap-md{max-width:none;padding:16px 16px 72px}
.wrap-lg{max-width:none;padding:0}
.page-note .wrap-lg{max-width:none;padding:16px 16px 72px}
.page-read .wrap-md{max-width:none}
h1{font-size:23px;line-height:1.25;margin:0 0 6px;letter-spacing:-.035em;font-weight:760}
h2{font-size:17px;margin:0 0 4px;display:flex;align-items:center;gap:7px;letter-spacing:-.025em;font-weight:720;line-height:1.35}
h3{font-size:14.5px;margin:0 0 10px;letter-spacing:-.015em;font-weight:680}
p{margin:0 0 10px}
a{color:var(--accent-ink);text-decoration:none}
a:hover{text-decoration:underline}
.muted{color:var(--ink-2);font-size:12.5px;line-height:1.65}
small.muted{font-size:11.5px}
[hidden]{display:none!important}
.grad{background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent;padding-right:.04em;white-space:nowrap}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
button:focus-visible,.btn:focus-visible{outline-offset:3px}
input:focus-visible,select:focus-visible,textarea:focus-visible{outline:none}

/* ===== 卡片与代码片段 ===== */
.card{background:var(--card);border:0;border-radius:var(--r);padding:22px;margin-bottom:14px;box-shadow:none}
.card-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.card-head p{margin:0}
.card-head>.muted{font-size:12px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,330px),1fr));gap:14px;align-items:start}
.grid2>.card{margin-bottom:0}
.stack{display:flex;flex-direction:column;gap:14px;margin-bottom:14px}
.stack>.card{margin-bottom:0}
.linkbox{position:relative;overflow:hidden;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--field);color:var(--ink-2);
  border:1px solid var(--line);border-radius:12px;padding:9px 12px;word-break:break-all;margin:8px 0;transition:box-shadow .45s var(--ease),border-color .3s}
.err,.ok{border-radius:12px;padding:10px 12px;margin:8px 0;font-size:12.5px;line-height:1.6;border:1px solid}
.err{background:var(--danger-soft);border-color:var(--danger-line);color:var(--danger)}
.ok{background:var(--ok-soft);border-color:color-mix(in srgb,var(--mint) 30%,transparent);color:var(--mint)}
span.err,span.ok{display:inline-block}
.foot{text-align:center;color:var(--ink-3);font-size:11.5px;line-height:1.7;margin:10px 0 0}
.note{background:var(--accent-soft);color:var(--ink);border-radius:14px;padding:11px 14px;font-size:12.5px;margin-top:14px;line-height:1.7}

/* ===== 输入与按钮（墨黑胶囊主按钮 + 柔和胶囊次按钮） ===== */
label.fld{display:block;font-size:12.5px;font-weight:650;color:var(--ink);margin:12px 0 4px}
input,select,textarea{font:inherit;font-size:14px;color:var(--ink);background:var(--field);border:1px solid var(--line);
  border-radius:14px;padding:10px 13px;width:100%;margin:6px 0;min-height:44px;outline:none;transition:border-color .16s,box-shadow .16s,background-color .16s}
input::placeholder,textarea::placeholder{color:var(--ink-3)}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 4px var(--accent-soft);background:var(--panel)}
select{-webkit-appearance:none;appearance:none;padding-right:40px;cursor:pointer;background-repeat:no-repeat;background-position:right 14px center;background-size:14px;
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%238E8A97' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E")}
input[type=checkbox]{width:18px;height:18px;min-height:0;margin:0;accent-color:var(--ink);flex:none;cursor:pointer}
button,.btn{font:inherit;font-size:13px;font-weight:650;letter-spacing:-.005em;display:inline-flex;align-items:center;justify-content:center;gap:6px;
  min-height:40px;padding:0 17px;border-radius:999px;border:0;background:var(--on);color:var(--on-ink);line-height:1;
  cursor:pointer;text-decoration:none;white-space:nowrap;margin:0;vertical-align:middle;
  box-shadow:0 10px 22px -14px rgba(0,0,0,.5);
  transition:background-color .16s,color .16s,border-color .16s,transform .2s var(--ease),opacity .16s,box-shadow .2s;
  -webkit-tap-highlight-color:transparent}
button:hover,.btn:hover{background:var(--on);opacity:.9;text-decoration:none;transform:translateY(-1px)}
button:active,.btn:active{transform:translateY(0) scale(.98)}
button:disabled{opacity:.45;cursor:not-allowed;transform:none;box-shadow:none}
.btn.primary,button.primary{background:var(--on);color:var(--on-ink);font-weight:700}
button.ghost,.btn.ghost{background:var(--pill);color:var(--ink);box-shadow:none}
button.ghost:hover,.btn.ghost:hover{background:var(--pill-h);color:var(--ink);opacity:1}
button.danger,.btn.danger{background:var(--pill);color:var(--danger);box-shadow:none}
button.danger:hover,.btn.danger:hover{background:var(--danger-soft);color:var(--danger);opacity:1}
button.sm,.btn.sm{min-height:32px;padding:0 12px;font-size:11.5px;font-weight:650}
button.icon-only{padding:0;width:40px}
button.sm.icon-only{width:32px;min-height:32px}
.btn-view{min-height:38px;padding:0 17px;font-size:12.5px;font-weight:680;background:var(--on);color:var(--on-ink);box-shadow:0 10px 22px -14px rgba(0,0,0,.5)}
.btn-view:hover{background:var(--on);opacity:.9}
.ic{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:none}
.sm .ic{width:14px;height:14px}
a.btnlink{display:inline-flex;text-decoration:none}
a.btnlink>button{pointer-events:none}
form>button,button.block,.btn.block{width:100%;min-height:46px;margin-top:10px;font-size:14px}
.row{display:flex;gap:8px;flex-wrap:wrap}
.row>*{flex:1 1 140px}
.acts{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;flex:none;align-items:center}
.badge{display:inline-flex;align-items:center;gap:3px;font-size:11px;font-weight:700;line-height:1;padding:4px 8px;border-radius:999px;
  background:var(--accent-soft);color:var(--accent-ink);margin-right:5px;vertical-align:1px;white-space:nowrap;letter-spacing:0}
.badge.recv{background:var(--ok-soft);color:var(--mint)}
.badge.pin{background:var(--warn-soft);color:var(--warn)}
.chip{display:inline-flex;align-items:center;gap:4px;font-size:12px;font-weight:550;color:var(--ink-2);background:var(--pill);border:0;border-radius:999px;padding:4px 11px;line-height:1.5}
.chip b{color:var(--ink);font-weight:650}
.chips{display:flex;gap:6px;flex-wrap:wrap}
progress{-webkit-appearance:none;appearance:none;width:100%;height:6px;border:0;border-radius:999px;background:var(--pill);overflow:hidden;vertical-align:middle}
progress::-webkit-progress-bar{background:var(--pill);border-radius:999px}
progress::-webkit-progress-value{background:var(--grad);border-radius:999px;transition:width .2s}
progress::-moz-progress-bar{background:var(--grad);border-radius:999px}
.prog{display:flex;align-items:center;gap:10px;margin:12px 0 4px}
.prog .muted{min-width:3em;text-align:right;font-variant-numeric:tabular-nums}
details{border:0;background:var(--field);border-radius:14px;padding:0 14px;margin-top:12px;box-shadow:inset 0 0 0 1px var(--line)}
details>summary{cursor:pointer;padding:12px 0;font-weight:650;font-size:13px;list-style:none;display:flex;align-items:center;gap:8px}
details>summary::-webkit-details-marker{display:none}
details>summary::before{content:"+";width:20px;height:20px;border-radius:50%;background:var(--pill);color:var(--ink-2);display:grid;place-items:center;font-size:13px;font-weight:600;line-height:1;transition:transform .28s var(--ease)}
details[open]>summary::before{transform:rotate(45deg)}
details[open]{padding-bottom:14px}

/* ===== 登录 / 初始设置 / 提示页 ===== */
.auth{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 16px}
.auth>.card{width:100%;max-width:420px;margin:0;background:var(--panel);border-radius:24px;padding:30px 28px 26px;box-shadow:var(--shadow)}
.auth .brand{justify-content:flex-start;margin-bottom:20px}
.auth h1{text-align:left;font-size:25px;margin:0 0 6px}
.auth .sub{text-align:left;color:var(--ink-2);font-size:12.5px;line-height:1.7;margin:0 0 16px}
.auth form{margin-top:10px}
.auth .card.empty{padding:36px 28px 32px}
.auth .empty h1{font-size:22px;margin-bottom:6px}
.auth .empty .muted{margin:0}
.brand{display:flex;align-items:center;gap:10px;font-size:16px;font-weight:760;margin:0;color:var(--ink);letter-spacing:-.03em}
.brand .logo,.logo{width:32px;height:32px;border-radius:10px;background:var(--grad);color:#fff;display:grid;place-items:center;font-size:16px;flex:none;box-shadow:0 8px 18px -10px rgba(80,60,200,.65)}
.auth .sub a{color:var(--ink)}

/* ===== 控制台：左侧导航 + 整页工作区 ===== */
.shell{display:flex;align-items:flex-start;gap:8px;padding:16px;min-height:100vh}
.side{position:sticky;top:16px;flex:none;width:224px;height:calc(100vh - 32px);height:calc(100dvh - 32px);display:flex;flex-direction:column;padding:20px 16px 16px;border-radius:var(--r);background:var(--panel)}
.side-top{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:0 4px}
.side-top .brand{align-items:center;gap:10px;text-decoration:none}
.brand-w{display:flex;flex-direction:column;min-width:0;line-height:1.14}
.brand-w b{font-size:16px;font-weight:760;letter-spacing:-.03em}
.brand-w i{font-style:normal;font-size:11px;font-weight:550;color:var(--ink-3);letter-spacing:0;white-space:nowrap}
.side-scroll{flex:1;min-height:0;overflow-y:auto;scrollbar-width:none;margin:22px -8px 0;padding:0 8px}
.side-scroll::-webkit-scrollbar{display:none}
.side-h{margin:16px 8px 5px;font-size:11px;font-weight:600;color:var(--ink-3);letter-spacing:.02em}
.side-h:first-child{margin-top:0}
.nav{display:flex;flex-direction:column;gap:2px}
.nav-i{display:flex;align-items:center;gap:9px;min-height:34px;padding:5px 9px;border-radius:10px;font-size:13px;font-weight:550;color:var(--ink-2);text-decoration:none;transition:background-color .16s,color .16s}
.nav-i:hover,.nav-i.is-on{background:var(--pill);color:var(--ink);text-decoration:none}
.nav-i .ni{width:18px;text-align:center;font-size:13px;flex:none;line-height:1}
.nav-i .n{margin-left:auto;font-size:10.5px;font-weight:650;font-variant-numeric:tabular-nums;color:var(--ink-2);background:var(--panel);padding:1px 7px;border-radius:999px;line-height:1.55}
.side-note{margin:12px 8px 0;font-size:11px;line-height:1.75;color:var(--ink-3)}
.side-foot{flex:none;padding-top:14px}
.diskfoot{display:flex;flex-direction:column;align-items:flex-start;gap:8px;padding:11px 12px;border-radius:14px;background:var(--pill);color:var(--ink-2);font-size:10.5px;font-weight:600;line-height:1.5;letter-spacing:-.02em;font-variant-numeric:tabular-nums;white-space:nowrap}
.diskbar{width:100%;height:6px;border-radius:999px;background:var(--line-2);overflow:hidden}
.diskbar i{display:block;height:100%;background:var(--grad);border-radius:999px}

.main{flex:1;min-width:0;min-height:calc(100vh - 32px);padding:26px 28px 42px;border-radius:var(--r);background:var(--panel);display:flex;flex-direction:column}
.head{display:flex;align-items:flex-start;justify-content:space-between;gap:18px;margin-bottom:20px}
.head-l{min-width:0;max-width:760px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;margin:0;font-size:11.5px;font-weight:600;letter-spacing:.04em;color:var(--ink-3)}
.eyebrow:before{content:"";width:6px;height:6px;border-radius:50%;background:var(--grad)}
.head h1{margin:10px 0 0;font-size:clamp(27px,2.5vw,36px);line-height:1.14;letter-spacing:-.04em;font-weight:780}
.lead{margin:11px 0 0;max-width:720px;font-size:13px;line-height:1.7;color:var(--ink-2)}
.userchip{flex:none;display:flex;align-items:center;gap:8px;padding-top:4px;flex-wrap:wrap;justify-content:flex-end}
.userchip .who{display:inline-flex;align-items:center;height:34px;padding:0 13px;border-radius:999px;background:var(--pill);font-size:12px;font-weight:650;color:var(--ink);white-space:nowrap}
.userchip .btn.ghost{background:var(--pill);min-height:34px;padding:0 13px;font-size:12px}
.userchip .btn.ghost:hover{background:var(--pill-h)}

.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:14px}
.stat{background:var(--card);border-radius:var(--r);padding:17px 20px 16px;box-shadow:none;position:relative;overflow:hidden}
.stat b{display:block;font-size:28px;line-height:1.15;font-weight:780;letter-spacing:-.04em;font-variant-numeric:tabular-nums;color:var(--ink)}
.stat span{display:block;margin-top:3px;color:var(--ink-3);font-size:11.5px;font-weight:550}
.stat:nth-child(1):after,.stat:nth-child(2):after,.stat:nth-child(3):after{content:"";position:absolute;right:16px;top:16px;width:8px;height:8px;border-radius:50%;background:var(--grad);opacity:.85}
.stat:nth-child(2):after{background:var(--accent);opacity:.65}
.stat:nth-child(3):after{background:var(--mint);opacity:.7}

/* 拖拽上传区 */
.drop{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;text-align:center;
  border:1px solid var(--line);border-radius:20px;padding:24px 14px;margin:4px 0 10px;background:var(--field);color:var(--ink-2);cursor:pointer;min-height:184px;
  transition:transform .35s var(--ease),background-color .25s,border-color .25s}
.drop-dash{position:absolute;left:1px;top:1px;width:calc(100% - 2px);height:calc(100% - 2px);overflow:visible;pointer-events:none}
.drop-dash rect{fill:none;stroke:var(--line-2);stroke-width:1.5;stroke-dasharray:7 7;transition:stroke .3s var(--ease)}
.drop:hover .drop-dash rect,.drop.over .drop-dash rect{stroke:var(--accent);animation:drop-march .9s linear infinite}
.drop.has .drop-dash rect{stroke:var(--accent)}
@keyframes drop-march{to{stroke-dashoffset:-28}}
.drop.over{transform:scale(1.015);background:var(--panel);border-color:var(--accent)}
.drop:focus-within{outline:2px solid var(--accent);outline-offset:4px}
.drop input[type=file]{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer;margin:0;min-height:0}
.drop-orb{width:52px;height:52px;border-radius:16px;display:grid;place-items:center;color:#fff;background:var(--grad);
  box-shadow:0 14px 24px -14px rgba(91,108,255,.8);transition:transform .4s var(--ease);margin-bottom:10px}
.drop-orb svg{width:25px;height:25px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.drop:hover .drop-orb{transform:translateY(-3px)}
.drop.over .drop-orb{transform:translateY(-6px) scale(1.06) rotate(-4deg)}
.drop b{color:var(--ink);font-size:14px;font-weight:700;letter-spacing:-.02em}
.drop>.muted{font-size:11.5px;color:var(--ink-3)}
.drop-files{font-size:12px;font-weight:600;color:var(--accent-ink);word-break:break-all;margin-top:4px}
.drop-files:empty{display:none}

/* 控制台里的分享 / 文件 / 笔记 / 用户行 */
.file{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:15px 0;border-top:1px solid var(--line)}
.file:first-child{border-top:0}
.file b{word-break:break-word;overflow-wrap:anywhere;font-weight:650;font-size:13.5px;letter-spacing:-.015em}
.file>div:first-child{min-width:0;flex:1}
.file.stacked{display:block}
.file.stacked>.acts{justify-content:flex-start;margin-top:10px}
.file.stacked .linkbox{max-width:640px}
.file .muted{margin-top:3px}
.edit-slot:empty{display:none}
.edit-slot{display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:8px}
.edit-slot input,.edit-slot select{flex:1 1 160px;width:auto!important;margin:0;min-height:36px;padding:6px 11px;font-size:13px;border-radius:11px}
.edit-slot button{min-height:34px;padding:0 12px;font-size:12px}
.list-tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
.list-tools input[type=search]{flex:1 1 220px;width:auto;margin:0;min-height:40px;border-radius:999px;padding:0 14px}
.ftable .fhead,.ftable .frow{display:grid;grid-template-columns:28px minmax(0,1fr) 84px 120px auto;gap:12px;align-items:center}
.ftable.nock .fhead,.ftable.nock .frow{grid-template-columns:minmax(0,1fr) 84px 120px auto}
.ftable .fhead{font-size:11px;color:var(--ink-3);font-weight:600;padding:4px 0 9px;border-bottom:1px solid var(--line)}
.ftable .frow{padding:12px 0;border-top:1px solid var(--line)}
.ftable .fhead+.frow{border-top:0}
.frow .fname b{display:block;word-break:break-word;overflow-wrap:anywhere;font-weight:650;font-size:13px;letter-spacing:-.01em}
.frow .fname .muted{font-size:11.5px}
.frow .c-size,.frow .c-time{font-size:11.5px;color:var(--ink-3);font-variant-numeric:tabular-nums}
.m-meta{display:none}
.empty{text-align:center;padding:28px 12px;color:var(--ink-3);font-size:12.5px}
.empty .big{display:grid;place-items:center;width:46px;height:46px;margin:0 auto 10px;font-size:21px;line-height:1;border-radius:14px;background:var(--pill)}
.existing-file{justify-content:flex-start;cursor:pointer;padding:9px 10px;gap:9px;border-radius:11px;font-size:12.5px;align-items:center}
.existing-file:hover{background:var(--pill)}
input.fileck{margin:0}
#existingSearch{margin-top:8px;min-height:38px;border-radius:11px}
#existingList{margin-top:4px}
#existingBtn{margin-top:8px}

/* ===== 分享页 / 接收页 / 笔记页（公开页面） ===== */
.hero{display:flex;gap:14px;align-items:flex-start}
.hero .logo{width:52px;height:52px;border-radius:16px;background:var(--grad);color:#fff;display:grid;place-items:center;font-size:23px;flex:none;box-shadow:0 14px 26px -14px rgba(91,108,255,.7)}
.hero h1{margin:2px 0 8px;font-size:clamp(22px,2.2vw,28px);line-height:1.2;word-break:break-word;overflow-wrap:anywhere;letter-spacing:-.035em}
.hero .muted{margin-bottom:8px}
.share-shell{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(0,1fr);grid-template-areas:"hero hero" "main side";gap:14px;align-items:start;width:100%}
.share-shell.alone{grid-template-columns:minmax(0,1fr);grid-template-areas:"hero" "main"}
.share-side,.share-main{display:flex;flex-direction:column;gap:14px;min-width:0}
.share-main{grid-area:main}
.share-side{grid-area:side}
.share-shell .card{margin-bottom:0}
.share-hero{grid-area:hero;padding:24px 26px 22px}
.share-hero .chips{margin-top:4px}
.share-hero.has-note{display:grid;grid-template-columns:minmax(0,.78fr) minmax(0,1.22fr);gap:14px 26px;align-items:start}
.hero-note{min-width:0}
.hero-note .note{margin-top:0}
.share-main>.card{padding:10px 22px!important}
.share-main>.foot{margin-top:0}
.share-side .card{scroll-margin-top:16px}
.share-side .drop{min-height:168px}
.sf{display:flex;align-items:center;gap:12px 14px;padding:15px 0;border-top:1px solid var(--line);flex-wrap:wrap;scroll-margin-top:16px}
.sf:first-child{border-top:0}
.sf:target{animation:flash 2s ease-out}
@keyframes flash{0%{background:var(--accent-soft)}100%{background:transparent}}
.sf-main{display:flex;align-items:center;gap:12px;flex:1 1 240px;min-width:0}
.sf-info{min-width:0;flex:1}
.sf-name{font-weight:650;font-size:13.5px;letter-spacing:-.01em;word-break:break-word;overflow-wrap:anywhere;line-height:1.45}
.sf-name .badge{margin:0 0 0 6px;vertical-align:1px}
.sf-meta{margin-top:2px;font-size:11.5px}
.sf-acts{display:flex;gap:7px;flex:none;align-items:center}
.sf-manage{flex-basis:100%;display:flex;gap:6px;flex-wrap:wrap;padding-left:58px}
.sf-manage button{min-height:30px;padding:0 10px;font-size:11px}
.ftile{width:46px;height:46px;border-radius:14px;display:flex;flex-direction:column;align-items:center;justify-content:center;flex:none;
  background:var(--pill);color:var(--ink-2);font-size:8.5px;font-weight:700;letter-spacing:.02em;line-height:1;gap:3px;text-transform:uppercase}
.ftile .ic{width:19px;height:19px}
.ftile.k-img{--c:var(--mint)}.ftile.k-vid{--c:var(--accent)}.ftile.k-aud{--c:var(--warn)}.ftile.k-pdf{--c:var(--danger)}.ftile.k-txt{--c:#2F8FE0}
.ftile[class*=k-]:not(.k-other){background:color-mix(in srgb,var(--c) 13%,var(--panel));color:color-mix(in srgb,var(--c) 82%,var(--ink))}
:root[data-theme="dark"] .ftile[class*=k-]:not(.k-other){color:var(--c)}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]) .ftile[class*=k-]:not(.k-other){color:var(--c)}}
.share-side .add-form .drop{min-height:150px;padding:18px 12px}
.share-side .drop-orb{width:44px;height:44px;border-radius:14px;margin-bottom:6px}
.share-side .drop-orb svg{width:21px;height:21px}

/* 接收链接上传页 */
.recv-shell{display:grid;grid-template-columns:minmax(0,.95fr) minmax(0,1.05fr);gap:14px;align-items:center;min-height:calc(100vh - 110px);min-height:calc(100dvh - 110px);padding-top:0}
.recv-shell>.card{margin-bottom:0}
.recv-info{padding:26px 26px 24px}
.recv-points{list-style:none;margin:20px 0 0;padding:16px 0 0;border-top:1px solid var(--line);display:flex;flex-direction:column;gap:9px}
.recv-points li{position:relative;padding-left:22px;font-size:12.5px;line-height:1.6;color:var(--ink-2)}
.recv-points li:before{content:"";position:absolute;left:0;top:4px;width:14px;height:14px;border-radius:50%;background:var(--grad);opacity:.85}
.recv-points li b{color:var(--ink);font-weight:650}
.recv-upload{padding:22px 22px 20px}
.recv-upload .drop{min-height:212px}
.recv-upload #res:empty{display:none}
.recv-upload #res{margin-top:10px}

/* 在线记事本 */
.note-grid{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(320px,.6fr);gap:14px;align-items:start}
.note-grid>.card{margin-bottom:0}
.note-side{position:sticky;top:22px}
.nt-top{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:8px}
.nt-title{font-size:24px;font-weight:760;letter-spacing:-.035em;line-height:1.3;min-height:54px;padding:8px 12px;margin:2px 0 4px;background:transparent;border-color:transparent;box-shadow:none;border-radius:14px}
.nt-title:hover{background:var(--field)}
.nt-title:focus{background:var(--field);border-color:var(--accent);box-shadow:0 0 0 4px var(--accent-soft)}
.nt-body{min-height:58vh;resize:vertical;font:13.5px/1.8 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;tab-size:4;padding:16px;border-radius:16px;margin:4px 0 0;background:var(--field)}
.nt-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-top:10px}
.nt-bar .acts{justify-content:flex-start}
.nt-stat{white-space:nowrap}
.nt-stat.err-t{color:var(--danger)}
.nt-stat.ok-t{color:var(--mint)}
.note-side h2{margin-bottom:8px}
.note-side .acts{margin-top:10px}
.nt-pre{white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;margin:0;font:13.5px/1.85 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;tab-size:4;
  background:var(--field);border:1px solid var(--line);border-radius:16px;padding:20px 22px;color:var(--ink);min-height:46vh}
.nt-pre:empty::before{content:"（空白笔记）";color:var(--ink-3)}

/* 页面底部浮动主题按钮 */
.ux-theme{position:fixed;right:16px;bottom:16px;z-index:120;width:38px;height:38px;min-height:0;padding:0;font-size:16px;line-height:1;border-radius:999px;
  background:var(--panel);color:var(--ink-2);box-shadow:inset 0 0 0 1px var(--line-2),0 12px 26px -16px rgba(0,0,0,.45)}
.ux-theme:hover{background:var(--panel);color:var(--ink);opacity:1;transform:scale(1.05)}
html.pv-lock .ux-theme{display:none}

/* ===== 复制链接按钮（Lucian #008） ===== */
.copybtn{position:relative;overflow:visible}
.cp-ic{position:relative;width:15px;height:15px;flex:none}
button:not(.sm) .cp-ic{width:18px;height:18px}
.cp-ic svg{position:absolute;inset:0;width:100%;height:100%;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round;
  transition:opacity .25s var(--ease),transform .5s var(--ux-spring)}
.cp-ok{opacity:0;transform:scale(.4) rotate(-30deg)}
.cp-ok path{stroke-width:2.6;stroke-dasharray:22;stroke-dashoffset:22;transition:stroke-dashoffset .4s var(--ease) .1s}
.copybtn.is-copied,.copybtn.is-copied:hover{background:var(--mint);color:var(--on-ink);opacity:1}
.copybtn.is-copied .cp-cp{opacity:0;transform:scale(.4) rotate(30deg)}
.copybtn.is-copied .cp-ok{opacity:1;transform:none}
.copybtn.is-copied .cp-ok path{stroke-dashoffset:0}
.cp-tip{position:absolute;right:-6px;top:-40px;padding:7px 12px;border-radius:10px;background:var(--ink);color:var(--panel);font-size:12.5px;font-weight:650;
  white-space:nowrap;pointer-events:none;opacity:0;transform:translateY(8px) scale(.8);transform-origin:80% 100%;
  transition:opacity .25s var(--ease),transform .5s var(--ux-spring);z-index:5}
.cp-tip::after{content:"";position:absolute;right:24px;bottom:-5px;width:10px;height:10px;background:inherit;border-radius:2px;transform:rotate(45deg)}
.copybtn.is-copied .cp-tip{opacity:1;transform:none}
.linkbox::after{content:"";position:absolute;inset:0;background:linear-gradient(100deg,transparent 20%,color-mix(in srgb,var(--mint) 30%,transparent) 50%,transparent 80%);
  transform:translateX(-110%);pointer-events:none}
.linkbox.is-copied::after{animation:cp-sweep .7s var(--ease)}
@keyframes cp-sweep{to{transform:translateX(110%)}}
.linkbox.is-copied{box-shadow:0 0 0 1.5px var(--mint),0 0 0 5px var(--ok-soft)}

/* ===== 叠放通知（Lucian #070） ===== */
.ux{-webkit-font-smoothing:antialiased;letter-spacing:-.01em;-webkit-tap-highlight-color:transparent;overflow-wrap:break-word}
.ux,.ux *,.ux *::before,.ux *::after{box-sizing:border-box}
.tst-zone{position:fixed;right:16px;bottom:calc(16px + env(safe-area-inset-bottom));width:min(350px,calc(100vw - 32px));height:300px;z-index:2500;pointer-events:none;outline:none;color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
.tst-t{position:absolute;left:0;right:0;bottom:0;display:flex;align-items:center;gap:12px;min-height:68px;padding:12px 12px 12px 14px;border-radius:20px;
  background:var(--panel);color:var(--ink);box-shadow:0 0 0 1px var(--line),0 16px 30px -18px rgba(0,0,0,.55);transform-origin:50% 100%;
  transform:translate(var(--dx,0px),var(--y,0px)) scale(var(--s,1));opacity:var(--o,1);transition:transform .5s var(--ux-spring),opacity .35s;
  touch-action:pan-y;user-select:none;-webkit-user-select:none;pointer-events:auto}
.tst-t.drag{transition:none}
.tst-t.enter{transform:translateY(90px) scale(.9);opacity:0}
.tst-t.leave{transform:translate(var(--dx,0px),var(--y,0px)) scale(var(--s,1));opacity:0;pointer-events:none}
.tst-t.leave.side{transform:translate(calc(var(--dir,1) * 420px),var(--y,0px)) rotate(calc(var(--dir,1) * 8deg))}
.tst-t>*{transition:opacity .25s}
.tst-t.back>*{opacity:0}
.tst-ic{width:36px;height:36px;flex:none;border-radius:12px;display:grid;place-items:center;background:color-mix(in srgb,var(--c) 15%,transparent);color:var(--c)}
.tst-ic svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round}
.tst-tx{flex:1;min-width:0}
.tst-tx b{display:block;font-size:13.5px;font-weight:720;letter-spacing:-.02em;word-break:break-word}
.tst-tx small{display:block;margin-top:2px;font-size:12px;font-weight:550;color:var(--ink-3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tst-tx small:empty{display:none}
.tst-x{width:30px;height:30px;min-height:0;flex:none;border:0;padding:0;border-radius:50%;display:grid;place-items:center;background:none;color:var(--ink-3);box-shadow:none}
.tst-x:hover{background:var(--pill);color:var(--ink);opacity:1;transform:none}
.tst-x svg{width:14px;height:14px;fill:none;stroke:currentColor;stroke-width:2.4;stroke-linecap:round}
.tst-bar{position:absolute;left:16px;right:16px;bottom:0;height:2px;border-radius:2px;background:var(--c);opacity:.5;transform-origin:0 50%;transform:scaleX(var(--left,1))}
.tst-live{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}

/* ===== 媒体预览层 ===== */
html.pv-lock,html.pv-lock body{overflow:hidden}
.pv{position:fixed;inset:0;z-index:3000;display:flex;flex-direction:column;background:#0b0d12;color:#f2f4f7;font:14px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
.pv[hidden]{display:none}
.pv-bar{display:flex;align-items:center;gap:8px;padding:10px 12px;padding-top:max(10px,env(safe-area-inset-top))}
.pv-title{flex:1;min-width:0}
.pv-name{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pv-meta{font-size:12px;color:#aab2c0}
.pv-btn,.pv-nav{background:rgba(255,255,255,.12);color:#fff;border:0;box-shadow:none}
.pv-btn:hover,.pv-nav:hover{background:rgba(255,255,255,.22);opacity:1}
.pv-body{flex:1;min-height:0;position:relative;display:flex}
.pv-stage{flex:1;min-width:0;display:flex;align-items:center;justify-content:center;padding:0 12px 12px;padding-bottom:max(12px,env(safe-area-inset-bottom));overflow:auto}
.pv-stage img,.pv-stage video{max-width:100%;max-height:100%;object-fit:contain;border-radius:6px;background:#000;display:block}
.pv-stage img{cursor:zoom-in;background:transparent}
.pv-stage.zoom{align-items:flex-start;justify-content:flex-start}
.pv-stage.zoom img{max-width:none;max-height:none;cursor:zoom-out}
.pv-stage iframe{width:100%;height:100%;border:0;border-radius:8px;background:#fff}
.pv-stage pre{align-self:stretch;width:100%;max-width:980px;margin:0 auto;overflow:auto;background:#13141a;color:#f2f4f7;padding:16px;
  border-radius:10px;font:13px/1.65 ui-monospace,SFMono-Regular,Menlo,Consolas,"PingFang SC","Microsoft YaHei",monospace;white-space:pre-wrap;word-break:break-word}
.pv-audio{background:rgba(255,255,255,.06);border-radius:16px;padding:28px 22px;text-align:center;width:min(480px,100%)}
.pv-audio .ic{width:48px;height:48px;color:#ffb27a;margin-bottom:8px}
.pv-audio audio{width:100%;margin-top:14px}
.pv-amsg{margin-top:14px;font-size:14px;color:#d0d5dd;line-height:1.6}
.pv-amsg .btn{margin:10px 4px 0}
.pv-msg{text-align:center;max-width:440px;color:#d0d5dd;line-height:1.7}
.pv-msg .btn{margin:14px 4px 0}
.pv-nav{position:absolute;top:50%;margin-top:-24px;width:48px;height:48px;min-height:0;padding:0;border-radius:50%;z-index:2}
.pv-prev{left:14px}.pv-next{right:14px}
.pv[data-kind=txt] .pv-nav,.pv[data-kind=pdf] .pv-nav{background:rgba(17,24,39,.72)}
.pv-count{position:absolute;left:50%;transform:translateX(-50%);bottom:max(14px,env(safe-area-inset-bottom));font-size:12px;color:#aab2c0;
  background:rgba(0,0,0,.45);padding:2px 10px;border-radius:99px;pointer-events:none}
.pv-count:empty{display:none}
.pv-spin{width:38px;height:38px;border:3px solid rgba(255,255,255,.2);border-top-color:#fff;border-radius:50%;animation:spin .9s linear infinite}
.pv-spin.sm{width:16px;height:16px;border-width:2px;flex:none}
.pv-vwrap{position:relative;width:100%;height:100%;min-height:0;display:flex;align-items:center;justify-content:center}
.pv-vload{position:absolute;top:10px;left:50%;transform:translateX(-50%);display:flex;align-items:center;gap:8px;background:rgba(0,0,0,.6);
  color:#fff;font-size:13px;padding:6px 12px;border-radius:99px;pointer-events:none;white-space:nowrap;z-index:1}
.pv-vload[hidden],.pv-vnote[hidden],.pv-vhint[hidden]{display:none}
.pv-vnote{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);width:min(440px,calc(100% - 24px));background:rgba(17,24,39,.94);
  color:#e4e7ec;border-radius:14px;padding:16px;text-align:center;line-height:1.6;font-size:14px;z-index:3;box-shadow:0 8px 30px rgba(0,0,0,.4)}
.pv-vnote .btn{margin:10px 4px 0}
.pv-vhint{position:absolute;top:52px;left:50%;transform:translateX(-50%);width:min(520px,calc(100% - 24px));background:rgba(0,0,0,.7);color:#fde68a;
  font-size:13px;line-height:1.5;padding:8px 12px;border-radius:10px;text-align:center;pointer-events:none;z-index:1}
@keyframes spin{to{transform:rotate(360deg)}}

/* ===== 响应式 ===== */
@media (max-width:900px){
  .share-shell,.share-shell.alone{grid-template-columns:minmax(0,1fr);grid-template-areas:"hero" "main" "side"}
  .share-shell.alone{grid-template-areas:"hero" "main"}
  .share-side{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));align-items:start;gap:14px}
  .share-hero.has-note{display:block}
  .share-hero.has-note .hero-note{margin-top:14px}
  .recv-shell{grid-template-columns:minmax(0,1fr);min-height:0;align-items:start;margin-top:8px}
  .note-grid{grid-template-columns:minmax(0,1fr)}
  .note-side{position:static}
  .nt-body{min-height:46vh}
}
@media (max-width:920px){
  .shell{flex-direction:column;padding:10px;gap:8px}
  .side{position:static;width:100%;height:auto;flex-wrap:wrap;padding:11px 12px;border-radius:18px}
  .side-top{flex:1;min-width:0}
  .side-scroll{flex:none;width:100%;max-width:100%;margin:6px 0 0;padding:0;overflow:hidden}
  .side-h,.side-note,.side-foot{display:none}
  .nav{flex-direction:row;gap:4px;width:100%;max-width:100%;overflow-x:auto;scrollbar-width:none;padding-bottom:2px}
  .nav::-webkit-scrollbar{display:none}
  .nav-i{flex:none;min-height:32px;padding:4px 10px;border-radius:999px;background:var(--pill);font-size:12px;gap:5px}
  .nav-i .n{background:var(--panel);margin-left:2px}
  .nav-i .ni{font-size:12px;width:15px}
  .main{width:100%;min-height:0;padding:22px 16px 30px;border-radius:18px}
  .head{flex-wrap:wrap;gap:12px;margin-bottom:16px}
  .head-l{max-width:none}
  .head h1{font-size:29px}
  .userchip{padding-top:0;justify-content:flex-start}
}
@media (max-width:700px){
  .wrap{padding:14px 12px 84px}
  .wrap-md{padding:12px 10px 76px}
  .page-note .wrap-lg{padding:12px 10px 76px}
  .card{padding:16px;border-radius:18px}
  h1{font-size:20px}
  .stats{gap:8px}
  .stat{padding:12px 13px;border-radius:16px}
  .stat b{font-size:21px}
  .stat span{font-size:10.5px}
  .stat:nth-child(n):after{top:12px;right:12px;width:6px;height:6px}
  .head h1{font-size:26px}
  .file{flex-wrap:wrap}
  .file>.acts{flex:1 1 100%;justify-content:flex-start}
  .file.stacked{display:block}
  .ftable .fhead{display:none}
  .ftable .frow,.ftable.nock .frow{grid-template-columns:auto minmax(0,1fr);gap:6px 10px}
  .ftable.nock .frow{grid-template-columns:minmax(0,1fr)}
  .frow .c-size,.frow .c-time{display:none}
  .m-meta{display:inline}
  .frow .acts{grid-column:1/-1;justify-content:flex-start}
  .ftable:not(.nock) .frow .acts{padding-left:28px}
  .share-main>.card{padding:10px 16px!important}
  .share-hero,.recv-info{padding:18px 16px}
  .share-hero.has-note .hero-note{margin-top:12px}
  .recv-upload{padding:16px}
  .recv-upload .drop{min-height:184px}
  .sf-manage{padding-left:0}
}
@media (max-width:560px){
  .sf-acts{flex:1 1 100%}
  .sf-acts .btn-view{flex:1 1 auto;min-height:46px;font-size:15px}
  .sf-acts .btn{min-height:46px}
  .sf-acts .btn:only-child{flex:1 1 auto}
  .pv-btn .lbl{display:none}
  .pv-btn{padding:0;width:42px}
  .pv-nav{width:40px;height:40px;margin-top:-20px}
  .pv-prev{left:6px}.pv-next{right:6px}
  .tst-zone{bottom:calc(60px + env(safe-area-inset-bottom))}
  .auth{padding:20px 12px}
  .auth>.card{padding:26px 22px 22px;border-radius:20px}
  .nt-bar .acts{width:100%}
  .nt-bar .acts button{flex:1}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{transition-duration:.001ms!important;animation-duration:.001ms!important;animation-iteration-count:1!important;scroll-behavior:auto!important}
  .drop-dash rect,.linkbox::after,.sf:target{animation:none!important}
}
"""

# 线框图标（Feather 风格），直接内联 SVG，不依赖外部字体/CDN。
_ICON_PATHS = {
    "eye": '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    "play": '<polygon points="7 4 20 12 7 20 7 4" fill="currentColor"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
    "upload": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/>',
    "x": '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
    "left": '<polyline points="15 18 9 12 15 6"/>',
    "right": '<polyline points="9 18 15 12 9 6"/>',
    "external": '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
    "copy": '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    "trash": '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
    "edit": '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/>',
    "file": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
    "image": '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/>',
    "film": '<rect x="2" y="3" width="20" height="18" rx="2"/><path d="M7 3v18M17 3v18M2 12h20M2 7.5h5M2 16.5h5M17 7.5h5M17 16.5h5"/>',
    "music": '<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>',
    "text": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="14" y2="17"/>',
    "up": '<polyline points="18 15 12 9 6 15"/>',
    "down": '<polyline points="6 9 12 15 18 9"/>',
    "pin": '<path d="M12 17v5"/><path d="M9 3h6l-1 6 4 4v2H6v-2l4-4z"/>',
    "logout": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
    "open": '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
}

def icon(name):
    return ('<svg class="ic" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
            + _ICON_PATHS[name] + "</svg>")

_FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
            "%3Crect width='64' height='64' rx='18' fill='%236A57F2'/%3E"
            "%3Cpath d='M16 22a4 4 0 0 1 4-4h9l4 5h11a4 4 0 0 1 4 4v15a4 4 0 0 1-4 4H20a4 4 0 0 1-4-4z' fill='white'/%3E%3C/svg%3E")

# 复制按钮里的两个图标：叠在一起的方块，复制成功后重画成对勾（Lucian #008）
COPY_ICON = ("<span class='cp-ic' aria-hidden='true'><svg class='cp-cp' viewBox='0 0 24 24'>"
             "<rect x='8.5' y='8.5' width='11' height='11' rx='2.5'/>"
             "<path d='M15.5 8.5V6.5a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2'/></svg>"
             "<svg class='cp-ok' viewBox='0 0 24 24'><path d='M5.5 12.5l4.2 4.2L18.5 8'/></svg></span>")

_THEME_INIT = ("<script id='ux-theme-init'>(function(){try{var t=localStorage.getItem('ux-theme');"
    "if(t)document.documentElement.setAttribute('data-theme',t)}catch(e){}})()</script>")
_THEME_TOGGLE = ("<button type='button' class='ux-theme' aria-label='切换亮色/暗色' title='切换亮色/暗色' "
    "onclick=\"var d=document.documentElement,a=d.getAttribute('data-theme');"
    "var n=(a?a==='dark':matchMedia('(prefers-color-scheme: dark)').matches)?'light':'dark';"
    "d.setAttribute('data-theme',n);try{localStorage.setItem('ux-theme',n)}catch(e){}\"><span>◐</span></button>")

def page(title, body, size="md", cls=""):
    # size: sm（登录/提示）、md（分享页/接收页）、lg（控制台）
    body_cls = f" class='{cls}'" if cls else ""
    return ("<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1,viewport-fit=cover'>"
            "<meta name='color-scheme' content='light dark'>" + _THEME_INIT +
            "<meta name='theme-color' content='#F4F2EE' media='(prefers-color-scheme: light)'>"
            "<meta name='theme-color' content='#07080D' media='(prefers-color-scheme: dark)'>"
            f"<link rel='icon' href=\"{_FAVICON}\">"
            f"<title>{html.escape(title)}</title><style>{CSS}</style></head>"
            f"<body{body_cls}><div class='wrap wrap-{size}'>{body}</div>"
            + _THEME_TOGGLE + "</body></html>").encode("utf-8")

def brand(tag="div"):
    return f"<{tag} class='brand'><span class='logo' aria-hidden='true'>🗂️</span>文件分享</{tag}>"

def hsize(n):
    n = int(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.1f}{u}" if u != "B" else f"{n}B"
        n /= 1024

def htime(ts):
    if not ts:
        return "永久"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))

def disk_usage():
    try:
        st = os.statvfs(DATA_DIR)
        total = st.f_frsize * st.f_blocks
        free = st.f_frsize * st.f_bavail
        return max(total - free, 0), total
    except OSError:
        return 0, 0

def disk_foot():
    used, total = disk_usage()
    if total <= 0:
        # statvfs 失败、磁盘大小未知：不能显示"剩余 0B"，那是误导。
        return "<div class='diskfoot'>💾 磁盘信息不可用</div>"
    free = max(total - used, 0)
    pct = min(used * 100 // total, 100) if total else 0
    return (f"<div class='diskfoot'>💾 剩余 {hsize(free)} / 已用 {hsize(used)}"
            f"<span class='diskbar'><i style='width:{pct}%'></i></span></div>")

def upload_limit():
    # 实际可上传的最大字节数：配置上限与磁盘剩余空间取小者。
    # 磁盘快满时，MAX_UPLOAD 再大也传不上去，页面上就该直接告诉对方真实数字。
    # 返回 (上限字节数, 磁盘剩余字节数)：statvfs 失败、磁盘大小未知时剩余为
    # None（未知），绝不能按"剩余 0"处理，否则一次失败的 statvfs 会让所有
    # 上传直接 413、整个上传功能被误杀。
    used, total = disk_usage()
    if total <= 0:
        return MAX_UPLOAD, None
    free = max(total - used, 0)
    return min(MAX_UPLOAD, free), free

def too_large_msg():
    # 413 时的错误文案：区分"磁盘满了"和"文件超配置上限"，
    # 否则磁盘满时用户会对着几 MB 的文件困惑"到底哪里大了"。
    # 磁盘剩余未知（statvfs 失败）时不能谎称"剩余 0B"，给通用文案。
    _, free = upload_limit()
    if free is not None and free < MAX_UPLOAD:
        return "磁盘剩余空间不足（剩余 %s），无法上传" % hsize(free)
    return "文件太大，超出上限"

def _auth_card(inner):
    return f"<div class='auth'><div class='card'>{inner}</div></div>"

def setup_page(err=""):
    e = f"<div class='err'>{html.escape(err)}</div>" if err else ""
    return page("初始设置", _auth_card(f"""{brand()}
<h1>欢迎使用</h1><p class='sub'>首次使用，请输入服务器安装时显示的初始化码，并设置管理员密码。初始化码也可在服务器的 data/setup-token 文件中查看。</p>{e}
<form method='post' action='/setup'>
<label class='fld' for='setup_code'>初始化码</label>
<input type='text' id='setup_code' name='setup_code' placeholder='64 位初始化码' required autocomplete='off' spellcheck='false'>
<label class='fld' for='pw1'>管理员密码</label>
<input type='password' id='pw1' name='pw1' placeholder='设置密码（至少 4 位）' required minlength='4' autocomplete='new-password'>
<input type='password' name='pw2' placeholder='再次输入' required minlength='4' autocomplete='new-password' aria-label='再次输入密码'>
<button>完成设置</button></form>"""), "sm")

def login_page(err=""):
    e = f"<div class='err' role='alert'>{html.escape(err)}</div>" if err else ""
    return page("登录", _auth_card(f"""{brand()}
<p class='sub'>输入密码登录控制台</p>{e}
<form method='post' action='/login'>
<input type='password' name='pw' placeholder='密码' required autofocus autocomplete='current-password' aria-label='密码'>
<button>登录</button></form>
<p class='muted' style='margin:14px 0 0;text-align:center'>没有用户名：不同的密码对应不同的账号，找管理员要你的密码。</p>"""), "sm")

# 有效期选项：值是数字表示天数（兼容老版本），带 m/h 后缀表示分钟/小时。
# 第一项以外按时长从短到长排；默认 7 天。
EXPIRY_CHOICES = (("10m", "10 分钟后过期"), ("20m", "20 分钟后过期"), ("30m", "30 分钟后过期"),
                  ("1h", "1 小时后过期"), ("2h", "2 小时后过期"), ("3h", "3 小时后过期"),
                  ("1", "1 天后过期"), ("2", "2 天后过期"), ("3", "3 天后过期"),
                  ("7", "7 天后过期"), ("30", "30 天后过期"), ("0", "永久有效"))
_EXPIRY_OPTIONS = "".join(f"<option value='{v}'{' selected' if v == '7' else ''}>{t}</option>"
                          for v, t in EXPIRY_CHOICES)

def _drop_zone(input_attrs, hint=""):
    # 整块区域都是 <input type=file>（透明覆盖），点击或把文件拖进来都能选；
    # 选中后由 UI_JS 显示文件名和总大小。
    return (f"<label class='drop'><svg class='drop-dash' aria-hidden='true'><rect width='100%' height='100%' rx='25'/></svg>"
            "<span class='drop-orb' aria-hidden='true'><svg viewBox='0 0 28 28'><path d='M8.5 20.5H7a5 5 0 0 1-.6-10 "
            "7 7 0 0 1 13.4-1.6A5.5 5.5 0 0 1 21 20.5h-1.5M14 13v10M10.5 16.5L14 13l3.5 3.5'/></svg></span>"
            f"<b>点击选择文件，或拖到这里</b>"
            f"<span class='muted'>{hint or '支持多选，大文件自动分片上传'}</span>"
            f"<span class='drop-files' aria-live='polite'></span>"
            f"<input type='file' {input_attrs} aria-label='选择文件'></label>")

def dash_page(shares, user, public_base=""):
    is_admin = user["is_admin"]
    base = normalize_public_base(public_base)
    pub_js = json.dumps(base)
    items = []
    for s in shares:
        files = share_files(s["id"])
        total = sum(f["size"] or 0 for f in files)
        typ = "发送" if s["type"] == "send" else "接收"
        cls = "" if s["type"] == "send" else "recv"
        path = f"/{'s' if s['type']=='send' else 'r'}/{s['id']}"
        link = public_link(path, base)
        # 管理员看全部分享：标出归属；普通用户只看得到自己的分享
        owner = ""
        if is_admin and s["owner_id"] is not None:
            owner = ("<span class='badge'>我的</span>" if s["owner_id"] == user["id"]
                     else f"<span class='badge recv'>用户#{s['owner_id']}</span>")
        # 提取密码只用于发送分享（接收链接是给别人上传的，不加密码）
        pw_info, pw_btns, copy_pw = "", "", ""
        # 管理员可以“删除链接和文件”：链接失效，文件也从“全部文件”里消失。
        del_files_btn = (f"<button class='danger sm' title='链接和里面的文件一起删除，文件不再出现在「全部文件」里' "
                         f"onclick=\"delShareFiles('{s['id']}')\">{icon('trash')}删除链接和文件</button>"
                         if is_admin else "")
        if s["type"] == "send":
            if s["pw"]:
                # 复制链接时一起带上提取码（密码只含数字和字母，可以直接放进 JS 字符串）
                copy_pw = f",'{s['pw']}'"
                pw_info = f" · 密码：<b>{html.escape(s['pw'])}</b>"
                pw_btns = (f"<button class='ghost sm' onclick=\"delSharePw('{s['id']}')\">{icon('x')}删除密码</button>\n"
                           f"<button class='ghost sm' onclick=\"editSharePw('{s['id']}')\">{icon('edit')}修改密码</button>\n")
            else:
                pw_info = " · 无密码"
                pw_btns = (f"<button class='ghost sm' onclick=\"editSharePw('{s['id']}')\">{icon('edit')}增加密码</button>\n"
                           "<button class='ghost sm' disabled title='还没有密码，先增加密码'>"
                           f"{icon('edit')}修改密码</button>\n")
            # 下载开关：关闭后访客打开分享页没有下载按钮，也下载不了任何文件
            if share_nodl(s):
                pw_info += " · 下载：<b>已关闭</b>"
                pw_btns += (f"<button class='ghost sm' onclick=\"setShareDl('{s['id']}',1)\">"
                            f"{icon('download')}开启下载</button>\n")
            else:
                pw_info += " · 下载：已开启"
                pw_btns += (f"<button class='ghost sm' onclick=\"setShareDl('{s['id']}',0)\">"
                            f"{icon('x')}关闭下载</button>\n")
        items.append(f"""<div class='file stacked'><div>
<span class='badge {cls}'>{typ}</span>{owner}<b id='ttl-{s['id']}'>{html.escape(s['title'] or '(无备注)')}</b>
<div class='muted'>{len(files)} 个文件 · {hsize(total)} · 到期：{htime(s['expires'])}{pw_info}</div>
<div class='edit-slot' id='ex-{s['id']}'></div><div class='edit-slot' id='pw-{s['id']}'></div>
<div class='linkbox' id='lk-{s['id']}'>{html.escape(link)}</div><div class='edit-slot' id='ti-{s['id']}'></div></div>
<div class='acts'>
<button class='ghost sm copybtn' id='cpb-{s['id']}' onclick="copyLink('{s['id']}','{path}'{copy_pw})">{COPY_ICON}复制链接</button>
<a class='btn ghost sm' href='{path}' target='_blank' rel='noopener'>{icon('external')}打开</a>
<button class='ghost sm' onclick="editTitle('{s['id']}')">{icon('edit')}改备注</button>
<button class='ghost sm' onclick="editExpiry('{s['id']}')">{icon('clock')}改过期</button>
{pw_btns}<button class='danger sm' onclick="delShare('{s['id']}')">{icon('trash')}删除链接</button>
{del_files_btn}
</div></div>""")
    frows = []
    total_size = 0
    for fr in all_files(user):
        fid, fn, fsz, fct = fr["id"], fr["filename"], fr["size"], fr["created"]
        total_size += fsz or 0
        stype, stitle, sowner = fr["type"], fr["title"], fr["owner_id"]
        if stype is None:
            # 归属的分享链接已被删除，文件仍保留在这里等待手动清理
            ftyp, fcls, fsrc = "链接已删", "recv", "分享链接已删除"
        else:
            ftyp = "发送" if stype == "send" else "接收"
            fcls = "" if stype == "send" else "recv"
            fsrc = f"{ftyp}「{html.escape(stitle or '(无备注)')}」"
        # 管理员看全部文件时标出归属；删文件的复选框和按钮只有管理员可见
        ownermk = ""
        if is_admin and sowner is not None:
            ownermk = (" <span class='badge'>我的</span>" if sowner == user["id"]
                       else f" <span class='badge recv'>用户#{sowner}</span>")
        ck = (f"<input type='checkbox' class='fileck' value='{fid}' aria-label='选择 {html.escape(fn)}'>"
              if is_admin else "")
        delbtn = (f"<button class='danger sm' onclick=\"delOneFile({fid})\">删除</button>"
                  if is_admin else "")
        dlbtn = f"<a class='btnlink' href='/dl/{fid}'><button class='ghost sm' tabindex='-1'>下载</button></a> "
        # 能在这里看到的文件都能改名：管理员看到全部，普通用户只看到自己的
        rnbtn = rename_btn(fid, fn, with_icon=False) + " "
        frows.append(f"""<div class='frow'>{"<div>" + ck + "</div>" if is_admin else ""}
<div class='fname'><b>{html.escape(fn)}</b>
<div class='muted'><span class='badge {fcls}'>{ftyp}</span>{ownermk}来自{fsrc}<span class='m-meta'> · {hsize(fsz)} · {htime(fct)}</span></div>
<div class='edit-slot' id='rn-{fid}'></div></div>
<div class='c-size'>{hsize(fsz)}</div><div class='c-time'>{htime(fct)}</div>
<div class='acts'>{dlbtn}{rnbtn}{delbtn}</div></div>""")
    nock = "" if is_admin else " nock"
    if frows:
        flist = (f"<div class='ftable{nock}' id='fileTable'><div class='fhead'>"
                 + ("<div></div>" if is_admin else "")
                 + "<div>文件名</div><div>大小</div><div>上传时间</div><div></div></div>"
                 + "".join(frows) + "</div>"
                 + "<p class='empty' id='fileNoMatch' hidden>没有匹配的文件</p>")
    else:
        flist = "<div class='empty'><span class='big'>📂</span>还没有任何文件</div>"
    lst = ("".join(items) if items else
           "<div class='empty'><span class='big'>🔗</span>还没有分享，来创建一个吧 👆</div>")
    role = "👑 管理员" if is_admin else "👤 普通用户"
    share_title = "📋 分享链接（全部用户）" if is_admin else "📋 我的分享"
    file_title = "📁 全部文件" if is_admin else "📁 我的文件"
    filehint = ("发送和接收的所有文件都在这里。删除为彻底删除，不经过回收站。"
                if is_admin else "你的文件都在这里。你没有删除文件的权限。")
    search = ("<input type='search' id='fileSearch' placeholder='搜索文件名 / 来源' aria-label='搜索文件'>"
              if frows else "")
    fileops = ("""<button class='ghost sm' onclick="toggleAllFiles()">全选 / 取消全选</button>
<button class='danger sm' onclick="delFiles()">删除选中</button>""") if is_admin and frows else ""
    tools = f"<div class='list-tools'>{search}{fileops}</div>" if (search or fileops) else ""
    users_card = ""
    # 眼睛：普通用户的明文密码直接嵌进本页（仅管理员可见），点眼睛本地即时显示，
    # 不再为每次点击发一次网络请求（之前慢就慢在这一次往返上）。
    upw_json = "{}"
    if is_admin:
        urows = []
        pw_map = {}
        with db() as c:
            for r in c.execute("SELECT id, pw_plain FROM users WHERE is_admin=0"):
                pw_map[str(r["id"])] = r["pw_plain"] or ""
        # json 转义后是合法的 JS 字面量；< 转成 \u003c 防止密码里有 </script> 跳出脚本块
        upw_json = json.dumps(pw_map, ensure_ascii=False).replace("<", "\\u003c")
        for u in list_users():
            remark = (u["remark"] or "").strip()
            rmk = (f"<span class='badge' id='rmk-{u['id']}'>{html.escape(remark)}</span> "
                   if remark else f"<span class='muted' id='rmk-{u['id']}'></span>")
            if u["is_admin"]:
                mark, who = "<span class='badge'>管理员</span>", "管理员"
                ops = ("<span class='muted'>这是你，改密码请用「修改密码」</span>"
                       if u["id"] == user["id"] else "")
            else:
                mark, who = f"<span class='badge recv'>用户#{u['id']}</span>", "普通用户"
                ops = (f"<button class='ghost sm' onclick=\"togglePw({u['id']},this)\" title='查看密码' aria-label='查看密码'>👁</button> "
                       f"<button class='ghost sm' onclick=\"editRemark({u['id']})\">改备注</button> "
                       f"<button class='ghost sm' onclick=\"resetPw({u['id']})\">重设密码</button> "
                       f"<button class='danger sm' onclick=\"userDel({u['id']})\">删除用户</button>")
            urows.append(f"""<div class='file stacked'><div>
{mark}<b>{who}</b> {rmk}
<div class='muted'>创建于 {htime(u['created'])}</div><div class='edit-slot' id='urp-{u['id']}'></div><div class='edit-slot' id='urm-{u['id']}'></div><div class='edit-slot' id='upw-{u['id']}'></div></div>
<div class='acts'>{ops}</div></div>""")
        users_card = f"""<div class='card'><div class='card-head'><div><h2>👥 用户管理</h2>
<p class='muted'>没有注册入口，账号只能由你添加。登录没有用户名：不同的密码就是不同的账号。备注名只给你自己看（比如这个账号给了谁），不影响登录。</p></div></div>
{''.join(urows)}
<form id='userAddForm' style='margin-top:12px;border-top:1px solid var(--line);padding-top:12px'>
<h3>添加用户</h3>
<div class='row'>
<input type='password' name='pw1' placeholder='新用户密码（至少4位）' required minlength='4' autocomplete='new-password' aria-label='新用户密码'>
<input type='password' name='pw2' placeholder='再次输入' required minlength='4' autocomplete='new-password' aria-label='再次输入'>
</div>
<input type='text' name='remark' placeholder='备注名（可选，如：张三）' maxlength='50' aria-label='备注名'>
<button class='ghost' style='width:100%'>添加用户</button></form><div id='userRes'></div></div>
"""
    # 在线记事本：管理员看全部用户的笔记，普通用户只看自己的
    nrows = []
    for n in list_notes(user):
        nid = n["id"]
        nowner = ""
        if is_admin and n["owner_id"] is not None:
            nowner = ("<span class='badge'>我的</span>" if n["owner_id"] == user["id"]
                      else f"<span class='badge recv'>用户#{n['owner_id']}</span>")
        nlink, ncopy, nshare = "", "", " · 未分享"
        if n["share_token"]:
            npath = f"/n/{n['share_token']}"
            # token 只含 URL 安全字符，密码只含数字和字母，可以直接放进 JS 字符串
            ncopy_pw = f",'{n['share_pw']}'" if n["share_pw"] else ""
            nshare = " · 已分享" + (f" · 密码：<b>{html.escape(n['share_pw'])}</b>"
                                    if n["share_pw"] else "")
            nlink = f"<div class='linkbox' id='lk-note.{nid}'>{html.escape(public_link(npath, base))}</div>"
            ncopy = (f"<button class='ghost sm copybtn' id='cpb-note.{nid}' "
                     f"onclick=\"copyLink('note.{nid}','{npath}'{ncopy_pw})\">{COPY_ICON}复制链接</button>\n")
        nrows.append(f"""<div class='file stacked'><div>
<span class='badge'>笔记</span>{nowner}<b>{html.escape(n['title'] or '无标题笔记')}</b>
<div class='muted'>{n['chars'] or 0} 字 · 更新于 {htime(n['updated'])}{nshare}</div>{nlink}</div>
<div class='acts'><a class='btn ghost sm' href='/note/{nid}'>{icon('edit')}编辑</a>
<a class='btn ghost sm' href='/note/{nid}/txt'>{icon('download')}下载 TXT</a>
{ncopy}<button class='danger sm' onclick="delNote({nid})">{icon('trash')}删除</button></div></div>""")
    nlist = "".join(nrows) or "<div class='empty'><span class='big'>📝</span>还没有笔记，点「新建笔记」写第一篇</div>"
    notes_card = f"""<div class='card' id='sec-notes'><div class='card-head'><div><h2>📝 在线记事本</h2>
<p class='muted'>随手记东西，停止输入后自动保存。可以生成只读分享链接，也能下载成 txt。</p></div>
<button type='button' onclick='newNote(this)'>{icon('edit')}新建笔记</button></div>
{nlist}</div>"""
    stats = (f"<div class='stats'><div class='stat'><b>{len(shares)}</b><span>有效分享</span></div>"
             f"<div class='stat'><b>{len(frows)}</b><span>文件</span></div>"
             f"<div class='stat'><b>{hsize(total_size)}</b><span>文件总大小</span></div></div>")
    return page("控制台", f"""<div class='shell'>
<aside class='side'>
  <div class='side-top'><a class='brand' href='/dash'><span class='logo' aria-hidden='true'>🗂️</span><span class='brand-w'><b>文件分享</b><i>minishare · 网页版 U 盘</i></span></a></div>
  <div class='side-scroll'>
    <div class='side-h'>工作台</div>
    <nav class='nav' aria-label='工作台'>
      <a class='nav-i is-on' href='#sec-send'><span class='ni' aria-hidden='true'>📤</span>发送与接收</a>
      <a class='nav-i' href='#sec-notes'><span class='ni' aria-hidden='true'>📝</span>在线记事本<span class='n'>{len(nrows)}</span></a>
      <a class='nav-i' href='#sec-shares'><span class='ni' aria-hidden='true'>🔗</span>分享链接<span class='n'>{len(shares)}</span></a>
      <a class='nav-i' href='#sec-files'><span class='ni' aria-hidden='true'>📁</span>全部文件<span class='n'>{len(frows)}</span></a>
      {("<a class='nav-i' href='#sec-users'><span class='ni' aria-hidden='true'>👥</span>用户管理</a>" if is_admin else "")}
    </nav>
    <div class='side-h'>说明</div>
    <p class='side-note'>发文件：上传后生成链接，对方打开即可在线查看或下载。收文件：建一个接收链接，对方打开上传，文件落到这台服务器。</p>
  </div>
  <div class='side-foot'>{disk_foot()}</div>
</aside>
<main class='main'>
  <header class='head'>
    <div class='head-l'>
      <p class='eyebrow'>VPS 文件中转站</p>
      <h1>发文件、收文件，<span class='grad'>一步到位</span>。</h1>
      <p class='lead'>上传后生成一个分享链接，对方打开就能在线查看或下载；也可以开一个接收链接，让对方把文件传到这台服务器。</p>
    </div>
    <div class='userchip'><span class='who'>{role}</span><a href='/logout' class='btn ghost sm'>{icon('logout')}退出登录</a></div>
  </header>
  {stats}
  <div class='grid2' id='sec-send' style='margin-bottom:14px'>
  <div class='card'><div class='card-head'><div><h2>📤 发送文件</h2><p class='muted'>上传后生成分享链接，对方打开即可在线查看或下载。</p></div></div>
  <form id='sendForm'>
  {_drop_zone("name='file' multiple required")}
  <input type='text' name='title' placeholder='备注（可选）' maxlength='100' aria-label='备注'>
  <select name='expiry' aria-label='有效期'>{_EXPIRY_OPTIONS}</select>
  <button id='sendBtn'>{icon('upload')}上传并生成分享链接</button>
  <div id='sendProgWrap' class='prog' style='display:none'><progress id='sendProg' value='0' max='100'></progress>
   <span id='sendPct' class='muted'>0%</span></div>
  <div id='sendStat' class='muted'></div>
  </form><div id='sendRes'></div></div>
  <div class='card'><div class='card-head'><div><h2>📥 创建接收链接</h2>
  <p class='muted'>把链接发给对方，对方打开网页上传文件，文件会存到你的服务器上。</p></div></div>
  <form id='recvForm'>
  <input type='text' name='title' placeholder='备注（可选，如：请小王传合同）' maxlength='100' aria-label='备注'>
  <select name='expiry' aria-label='有效期'>{_EXPIRY_OPTIONS}</select>
  <button>{icon('open')}生成接收链接</button></form><div id='recvRes'></div></div>
  </div>
  {notes_card}
  <div class='card' id='sec-shares'><div class='card-head'><h2>{share_title}</h2><span class='chip'>{len(shares)} 个</span></div>{lst}</div>
  <div class='card' id='sec-files'><div class='card-head'><div><h2>{file_title}</h2>
  <p class='muted'>{filehint}</p></div></div>
  {tools}
  {flist}
  <div id='fileRes'></div></div>
  <div class='grid2' id='sec-users'>{users_card}<div class='card'><h2>🔑 修改密码</h2>
  <p class='muted'>修改后，其他设备上的登录会失效。</p>
  <form id='pwForm'>
  <input type='password' name='new1' placeholder='新密码' required minlength='4' autocomplete='new-password' aria-label='新密码'>
  <input type='password' name='new2' placeholder='重复新密码' required minlength='4' autocomplete='new-password' aria-label='重复新密码'>
  <button class='ghost' style='width:100%'>修改密码</button></form><div id='pwRes'></div></div></div>
</main>
</div>
<script>
""" + CHUNK_JS + UI_JS + TOAST_JS + DASH_JS + NOTE_DASH_JS + f"""
var _UPW={upw_json};
var PUBLIC_BASE = {pub_js};
function fullLink(p){{
  // 有已识别的 https 根地址就用它；没有就保持原来的自动识别：跟地址栏走。
  if (/^https?:\\/\\//i.test(p)) return p;
  var b = PUBLIC_BASE || location.origin;
  return String(b).replace(/\\/$/, "") + p;
}}
function fillShareLinks(){{
  var boxes = document.querySelectorAll("div.linkbox[id^='lk-']"), i;
  for (i = 0; i < boxes.length; i++) boxes[i].textContent = fullLink(boxes[i].textContent.trim());
}}
fillShareLinks();
function copyText(t, box){{
  // 剪贴板 API 只在安全上下文（HTTPS / localhost）可用；默认用
  // http://IP:端口 打开时 navigator.clipboard 是 undefined，
  // 直接调用会抛 TypeError，按钮点了没任何反应。先判断再调，
  // 非安全上下文先试 execCommand，再不行明确提示手动复制，链接一直可见。
  if (box && box.dataset && box.dataset.link) t = box.dataset.link;
  else if (box && box.dataset) box.dataset.link = t;
  function done(){{
    // 链接保持可见：按钮图标重画成对勾、链接框扫过一道光、冒出"已复制"（Lucian #008）
    var nx = box.nextElementSibling;
    cpFlash(box._cpBtn || (nx && nx.classList.contains('copybtn') ? nx : null), box);
  }}
  function fail(){{
    box.innerHTML = '<span class="err">浏览器不允许自动复制，请手动复制：</span>'
      + '<div class="linkbox">' + escapeHtml(t) + '</div>';
  }}
  function legacy(){{
    var ta = document.createElement('textarea');
    ta.value = t; ta.setAttribute('readonly', '');
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    var ok = false; try {{ ok = document.execCommand('copy'); }} catch (e) {{}}
    document.body.removeChild(ta);
    if (ok) done(); else fail();
  }}
  if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(t).then(done, legacy);
  }} else {{ legacy(); }}
}}
function cpFlash(btn, box){{
  [btn, box].forEach(function(el){{
    if(!el) return;
    clearTimeout(el._cpT);
    el.classList.remove('is-copied'); void el.offsetWidth; el.classList.add('is-copied');
    el._cpT = setTimeout(function(){{ el.classList.remove('is-copied'); }}, 1800);
  }});
  if(!btn) return;
  var tip = btn.querySelector('.cp-tip');
  if(!tip){{ tip = document.createElement('span'); tip.className = 'cp-tip'; tip.setAttribute('role','status'); btn.appendChild(tip); }}
  tip.textContent = '已复制';
  setTimeout(function(){{ if(!btn.classList.contains('is-copied')) tip.textContent = ''; }}, 1900);
}}
function copyLink(id, p, pw){{
  var el = document.getElementById('lk-'+id);
  el._cpBtn = document.getElementById('cpb-'+id);
  var t = fullLink(p) + (pw ? ' 提取码: ' + pw : '');
  el.textContent = t;
  if (el.dataset) el.dataset.link = t;
  copyText(t, el);
}}
function delShare(id){{
  if(!confirm('确定删除这个分享链接吗？文件会保留，可在「全部文件」里手动删除。若想连文件一起删，请用「删除链接和文件」。')) return;
  apiPost('/api/delete','id='+encodeURIComponent(id));
}}
function delShareFiles(id){{
  if(!confirm('确定删除这个分享链接，并连同里面的文件一起删除吗？\\n文件会从「全部文件」里消失，无法恢复。')) return;
  apiPost('/api/delete','id='+encodeURIComponent(id)+'&files=1');
}}
function toggleAllFiles(){{
  var cks=document.querySelectorAll('.fileck'), all=true, i;
  for(i=0;i<cks.length;i++){{if(!cks[i].checked)all=false;}}
  for(i=0;i<cks.length;i++){{cks[i].checked=!all;}}
}}
function delOneFile(id){{delFilesByIds([id]);}}
function delFiles(){{
  var ids=[], cks=document.querySelectorAll('.fileck:checked'), i;
  for(i=0;i<cks.length;i++){{ids.push(cks[i].value);}}
  if(!ids.length){{uxToast('请先勾选要删除的文件','info');return;}}
  delFilesByIds(ids);
}}
function delFilesByIds(ids){{
  if(!confirm('确定彻底删除选中的 '+ids.length+' 个文件吗？删除后无法恢复。'))return;
  apiPost('/api/del_files','ids='+encodeURIComponent(ids.join(',')));
}}
{RENAME_JS}
function editExpiry(id){{
  var box=document.getElementById('ex-'+id);
  box.innerHTML='';
  var sel=document.createElement('select'); sel.id='exs-'+id;
  {json.dumps(EXPIRY_CHOICES, ensure_ascii=False)}.forEach(function(item){{
    var opt=document.createElement('option'); opt.value=item[0];
    opt.textContent=item[1]; sel.appendChild(opt);
  }});
  sel.value='7';
  var ok=document.createElement('button'); ok.className='ghost';
  ok.textContent='确定'; ok.onclick=function(){{saveExpiry(id);}};
  var no=document.createElement('button'); no.className='ghost';
  no.textContent='取消'; no.onclick=function(){{cancelExpiry(id);}};
  box.appendChild(sel); box.appendChild(document.createTextNode(' '));
  box.appendChild(ok); box.appendChild(document.createTextNode(' '));
  box.appendChild(no);
}}
function cancelExpiry(id){{document.getElementById('ex-'+id).innerHTML="";}}
function editTitle(id){{
  var box=document.getElementById('ti-'+id);
  box.innerHTML='';
  var cur=document.getElementById('ttl-'+id).textContent;
  if(cur=='(无备注)')cur='';
  var inp=document.createElement('input');
  inp.id='tin-'+id;inp.maxLength=100;inp.style.width='60%';inp.value=cur;
  inp.placeholder='输入备注名，留空则清除';
  var ok=document.createElement('button');ok.className='ghost';ok.textContent='确定';
  ok.onclick=function(){{saveTitle(id);}};
  var no=document.createElement('button');no.className='ghost';no.textContent='取消';
  no.onclick=function(){{cancelTitle(id);}};
  box.appendChild(inp);box.appendChild(document.createTextNode(' '));
  box.appendChild(ok);box.appendChild(document.createTextNode(' '));box.appendChild(no);
  inp.focus();
}}
function cancelTitle(id){{document.getElementById('ti-'+id).innerHTML='';}}
function saveTitle(id){{
  var v=document.getElementById('tin-'+id).value.trim();
  apiPost('/api/title','id='+encodeURIComponent(id)+'&title='+encodeURIComponent(v));
}}
function editSharePw(id){{
  var box=document.getElementById('pw-'+id);
  box.innerHTML='';
  var inp=document.createElement('input');
  inp.maxLength=4;inp.style.width='40%';inp.autocomplete='off';
  inp.setAttribute('autocapitalize','off');inp.spellcheck=false;
  inp.placeholder='4 位数字或字母';inp.setAttribute('aria-label','分享密码');
  var ok=document.createElement('button');ok.className='ghost';ok.textContent='确定';
  ok.onclick=function(){{
    var v=inp.value.trim();
    if(!/^[A-Za-z0-9]{{4}}$/.test(v)){{uxToast('密码必须是 4 位数字或字母','err','不区分大小写');inp.focus();return;}}
    apiPost('/api/share_pw','id='+encodeURIComponent(id)+'&pw='+encodeURIComponent(v));
  }};
  inp.onkeydown=function(e){{if(e.key==='Enter')ok.onclick();}};
  var no=document.createElement('button');no.className='ghost';no.textContent='取消';
  no.onclick=function(){{box.innerHTML='';}};
  box.appendChild(inp);box.appendChild(document.createTextNode(' '));
  box.appendChild(ok);box.appendChild(document.createTextNode(' '));box.appendChild(no);
  inp.focus();
}}
function setShareDl(id, on){{
  if(!on&&!confirm('确定关闭下载吗？关闭后别人打开分享页不会显示下载按钮，也无法下载任何文件（仍可在线查看）。'))return;
  apiPost('/api/share_dl','id='+encodeURIComponent(id)+'&on='+(on?1:0));
}}
function delSharePw(id){{
  if(!confirm('确定删除这个分享的密码吗？删除后任何拿到链接的人都能直接打开。'))return;
  apiPost('/api/share_pw','id='+encodeURIComponent(id)+'&pw=');
}}
function saveExpiry(id){{
  var v=document.getElementById('exs-'+id).value;
  apiPost('/api/expiry','id='+encodeURIComponent(id)+'&expiry='+encodeURIComponent(v));
}}
function bindXhr(fid, url, resId, progId, okText){{
  var f=document.getElementById(fid);
  f.addEventListener('submit', function(ev){{
    ev.preventDefault();
    var res=document.getElementById(resId), prog=document.getElementById(progId);
    res.innerHTML=''; if(prog){{prog.style.display='block';prog.value=0;}}
    var xhr=new XMLHttpRequest(); xhr.open('POST', url);
    xhr.upload.onprogress=function(e){{if(e.lengthComputable&&prog)prog.value=e.loaded/e.total*100;}};
    xhr.onload=function(){{
      if(prog)prog.style.display='none';
      try{{var j=JSON.parse(xhr.responseText);
        if(j.ok){{res.innerHTML="<div class='ok'>"+okText+"</div><div class='linkbox'>"+escapeHtml(fullLink(j.link))+"</div><button class='ghost copybtn' onclick='copyText(this.previousElementSibling.textContent,this.previousElementSibling)'>{COPY_ICON}复制链接</button>";
          setTimeout(()=>location.reload(), 1500);
        }}else{{res.innerHTML="<div class='err'>"+escapeHtml(j.error||'失败')+"</div>";}}
      }}catch(e){{res.innerHTML="<div class='err'>请求失败("+xhr.status+")</div>";}}
    }};
    xhr.onerror=function(){{if(prog)prog.style.display='none';res.innerHTML="<div class='err'>网络错误</div>";}};
    xhr.send(new FormData(f));
  }});
}}
bindXhr('recvForm','/api/receive','recvRes',null,'接收链接已生成：');
// 控制台“发送文件”走分片上传：先建分享拿 sid，再把文件一片片传上去。
// 进度按已发送的字节走；某一片 30 秒没有新数据会中断并重试，
// 不会再停在同一个百分比上不动。
document.getElementById('sendForm').addEventListener('submit', function(ev){{
  ev.preventDefault();
  var form=ev.target, res=document.getElementById('sendRes'),
      prog=document.getElementById('sendProg'), pct=document.getElementById('sendPct'),
      stat=document.getElementById('sendStat'), btn=document.getElementById('sendBtn'),
      wrap=document.getElementById('sendProgWrap');
  var files=form.querySelector("input[type=file]").files;
  if(!files.length) return;
  res.innerHTML=''; btn.disabled=true;
  wrap.style.display='flex'; prog.value=0; pct.textContent='0%';
  stat.textContent='创建分享…';
  var title=form.querySelector("input[name=title]").value,
      expiry=form.querySelector("select[name=expiry]").value,
      createdLink=null, createdId=null;
  // 传完（或中途失败）后按所选有效期从现在重新计时，见 /api/share_create
  function applyExpiry(){{
    if(!createdId) return Promise.resolve();
    return fetch('/api/expiry',{{method:'POST',
      headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
      body:'id='+encodeURIComponent(createdId)+'&expiry='+encodeURIComponent(expiry)}})
    .catch(function(){{}});
  }}
  fetch('/api/share_create',{{method:'POST',
    headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
    body:'title='+encodeURIComponent(title)+'&expiry='+encodeURIComponent(expiry)}})
  .then(function(r){{return r.json().then(function(j){{return {{s:r.status,j:j}};}});}})
  .then(function(x){{
    if(!x.j.ok) throw new Error(x.j.error||('请求失败('+x.s+')'));
    stat.textContent='准备上传…';
    createdLink=x.j.link; createdId=x.j.id;
    return chunkUpload({{sid:x.j.id, kind:'add'}}, files,
      {{prog:prog, pct:pct, stat:stat}}).then(applyExpiry).then(function(){{return x.j.link;}});
  }})
  .then(function(link){{
    prog.value=100; pct.textContent='100%';
    stat.innerHTML="<b style='color:var(--ok)'>上传完成 ✅</b>";
    res.innerHTML="<div class='ok'>上传成功，分享链接：</div><div class='linkbox'>"+escapeHtml(fullLink(link))+"</div><button class='ghost copybtn' onclick='copyText(this.previousElementSibling.textContent,this.previousElementSibling)'>{COPY_ICON}复制链接</button>";
    setTimeout(()=>location.reload(), 1500);
  }})
  .catch(function(err){{
    btn.disabled=false; stat.textContent='';
    applyExpiry();
    var html="<div class='err'>"+escapeHtml(err.message||'失败')+"</div>";
    if(createdLink){{
      html+="<div class='ok'>已上传的文件已保留，分享链接：</div><div class='linkbox'>"
        +escapeHtml(fullLink(createdLink))+"</div><button class='ghost copybtn' onclick='copyText(this.previousElementSibling.textContent,this.previousElementSibling)'>{COPY_ICON}复制链接</button>";
    }}
    res.innerHTML=html;
  }});
}});
// 表单 POST 通用封装：手动拼 application/x-www-form-urlencoded，
// 不依赖 new FormData 迭代；提交时按钮禁用并显示“处理中”，
// 任何失败（HTTP 错误、返回非 JSON、网络错误）都在页面上明确提示，
// 不会“点了没反应”。
function postForm(url, form, resId, okHtml){{
  var res=document.getElementById(resId);
  var btn=form.querySelector('button');
  var parts=[], els=form.elements, i, el;
  for(i=0;i<els.length;i++){{
    el=els[i];
    if(!el.name||el.disabled)continue;
    if((el.type=='checkbox'||el.type=='radio')&&!el.checked)continue;
    parts.push(encodeURIComponent(el.name)+'='+encodeURIComponent(el.value));
  }}
  var oldT=btn?btn.textContent:'';
  if(btn){{btn.disabled=true;btn.textContent='处理中…';}}
  res.innerHTML="<div class='muted'>处理中…</div>";
  return fetch(url,{{method:'POST',headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
    body:parts.join('&')}})
  .then(function(r){{
    // 先读文本：HTTP 错误时也尽量把服务端返回的 error 文案展示出来，
    // 而不是只显示一个干巴巴的 HTTP 状态码。
    return r.text().then(function(t){{
      var j=null;try{{j=JSON.parse(t);}}catch(e){{}}
      if(!r.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
      if(!j)throw new Error('服务器返回异常');
      return j;
    }});
  }})
  .then(function(j){{
    if(j.ok){{res.innerHTML=okHtml;}}
    else{{res.innerHTML="<div class='err'>"+escapeHtml(j.error||'失败')+"</div>";}}
    return j;
  }})
  .catch(function(e){{
    res.innerHTML="<div class='err'>请求失败："+escapeHtml(e&&e.message?e.message:'网络错误')+"</div>";
    return {{ok:false}};
  }})
  .then(function(j){{
    if(btn){{btn.disabled=false;btn.textContent=oldT;}}
    return j;
  }});
}}
// 简单 POST 通用封装（删分享/删文件/改备注/改过期/用户管理等操作）：
// 任何失败（HTTP 错误、返回非 JSON、网络错误）都弹明确提示，
// 不会“点了没反应”。成功则刷新页面。
function apiPost(url, body){{
  return fetch(url,{{method:'POST',headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
    body:body}})
  .then(function(r){{
    // 先读文本：HTTP 错误时也尽量把服务端返回的 error 文案展示出来，
    // 而不是只显示一个干巴巴的 HTTP 状态码。
    return r.text().then(function(t){{
      var j=null;try{{j=JSON.parse(t);}}catch(e){{}}
      if(!r.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
      if(!j)throw new Error('服务器返回异常');
      return j;
    }});
  }})
  .then(function(j){{
    if(j.ok){{try{{uxFlash('操作成功');}}catch(e){{}}location.reload();}}
    else{{say('操作失败：'+(j.error||'未知错误'));}}
  }})
  .catch(function(e){{
    say('请求失败：'+(e&&e.message?e.message:'网络错误')+'，请检查网络后重试');
  }});
  // 页面上有通知栈就弹通知，没有（比如单独拿出来跑）退回 alert，失败绝不静默
  function say(m){{if(typeof uxToast==='function')uxToast(m,'err');else alert(m);}}
}}
document.getElementById('pwForm').addEventListener('submit', function(ev){{
  ev.preventDefault();
  postForm('/api/chpw', this, 'pwRes', "<div class='ok'>密码已修改</div>");
}});
function userDel(id){{
  if(!confirm('确定删除这个用户吗？他的分享链接会失效，文件会保留在「全部文件」里，笔记会保留并关闭分享。'))return;
  apiPost('/api/user_del','id='+encodeURIComponent(id));
}}
function resetPw(id){{
  var box=document.getElementById('urp-'+id);
  box.innerHTML='';
  var a=document.createElement('input'); a.type='password'; a.id='rp1-'+id;
  a.placeholder='新密码'; a.minLength=4;
  var b=document.createElement('input'); b.type='password'; b.id='rp2-'+id;
  b.placeholder='再次输入'; b.minLength=4;
  var ok=document.createElement('button'); ok.className='ghost';
  ok.textContent='确定'; ok.onclick=function(){{saveResetPw(id);}};
  var no=document.createElement('button'); no.className='ghost';
  no.textContent='取消'; no.onclick=function(){{cancelResetPw(id);}};
  [a,b,ok,no].forEach(function(el){{box.appendChild(el); box.appendChild(document.createTextNode(' '));}});
}}
function cancelResetPw(id){{document.getElementById('urp-'+id).innerHTML='';}}
function saveResetPw(id){{
  var a=document.getElementById('rp1-'+id).value, b=document.getElementById('rp2-'+id).value;
  apiPost('/api/user_resetpw','id='+encodeURIComponent(id)+'&pw1='+encodeURIComponent(a)+'&pw2='+encodeURIComponent(b));
}}
// 备注名：只给管理员自己看（比如这个账号给了谁），不影响登录（登录只认密码）。
function editRemark(id){{
  var box=document.getElementById('urm-'+id);
  box.innerHTML='';
  var cur=document.getElementById('rmk-'+id);
  cur=cur?cur.textContent:'';
  var inp=document.createElement('input');
  inp.id='rmi-'+id; inp.maxLength=50; inp.style.width='60%';
  inp.placeholder='备注名，如：张三（留空则清除）'; inp.value=cur;
  var ok=document.createElement('button'); ok.className='ghost'; ok.textContent='确定';
  ok.onclick=function(){{saveRemark(id);}};
  var no=document.createElement('button'); no.className='ghost'; no.textContent='取消';
  no.onclick=function(){{cancelRemark(id);}};
  box.appendChild(inp); box.appendChild(document.createTextNode(' '));
  box.appendChild(ok); box.appendChild(document.createTextNode(' ')); box.appendChild(no);
  inp.focus();
}}
function cancelRemark(id){{document.getElementById('urm-'+id).innerHTML='';}}
function saveRemark(id){{
  var v=document.getElementById('rmi-'+id).value.trim();
  apiPost('/api/user_remark','id='+encodeURIComponent(id)+'&remark='+encodeURIComponent(v));
}}
// 眼睛：管理员查看某个账号的当前密码。只在管理员的"用户管理"里有这个按钮，
// 普通用户登录后根本看不到这一整块，所以用户本人不会知道。
function togglePw(id, btn){{
  var box=document.getElementById('upw-'+id);
  if(box.dataset.open==='1'){{box.innerHTML='';box.dataset.open='';btn.textContent='👁';return;}}
  // 密码已随页面下发（var _UPW），本地直接显示，不发请求，点开即现
  var pw=(_UPW||{{}})[String(id)];
  box.dataset.open='1'; btn.textContent='👁‍🗨';
  box.innerHTML='';
  var t=document.createElement('span');
  t.className='muted'; t.textContent='密码：';
  var b=document.createElement('b');
  b.textContent=pw||'（老账号，明文未知，改一次密码后可见）';
  var cp=document.createElement('button');
  cp.className='ghost'; cp.textContent='复制'; cp.style.marginLeft='8px';
  cp.onclick=function(){{
    var done=function(){{cp.textContent='已复制';}};
    if(navigator.clipboard&&navigator.clipboard.writeText){{
      navigator.clipboard.writeText(pw).then(done,function(){{cp.textContent='复制失败';}});
    }}else{{
      var ta=document.createElement('textarea');ta.value=pw;document.body.appendChild(ta);
      ta.select();try{{document.execCommand('copy');done();}}catch(e){{cp.textContent='复制失败';}}
      document.body.removeChild(ta);
    }}
  }};
  box.appendChild(t); box.appendChild(b);
  if(pw)box.appendChild(cp);
}}
var _uaf=document.getElementById('userAddForm');
if(_uaf){{_uaf.addEventListener('submit', function(ev){{
  ev.preventDefault();
  postForm('/api/user_add', this, 'userRes', "<div class='ok'>用户已添加，记得把密码告诉他</div>")
  .then(function(j){{if(j.ok)setTimeout(function(){{location.reload();}},1200);}});
}});}}
</script>""")

# 上传区域的小交互：显示已选文件名/总大小、拖拽高亮。三个上传入口共用。
UI_JS = r"""
function fmtSize(n){var u=['B','KB','MB','GB','TB'],i=0;n=+n||0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return i?n.toFixed(1)+u[i]:n+'B';}
function bindDrop(input){
  var zone=input.closest('.drop'); if(!zone) return;
  var label=zone.querySelector('.drop-files');
  function show(){
    var fs=input.files||[], n=fs.length, t=0, names=[], i;
    for(i=0;i<n;i++){t+=fs[i].size; if(i<3) names.push(fs[i].name);}
    zone.classList.toggle('has', n>0);
    label.textContent=n?('已选择 '+n+' 个文件（'+fmtSize(t)+'）：'+names.join('、')+(n>3?' 等':'')):'';
  }
  input.addEventListener('change', show);
  ['dragenter','dragover'].forEach(function(t){zone.addEventListener(t,function(){zone.classList.add('over');});});
  ['dragleave','drop'].forEach(function(t){zone.addEventListener(t,function(){zone.classList.remove('over');setTimeout(show,0);});});
  if(input.form) input.form.addEventListener('reset', function(){setTimeout(show,0);});
}
Array.prototype.forEach.call(document.querySelectorAll('.drop input[type=file]'), bindDrop);
"""

# 控制台“全部文件”的本地搜索（只过滤已渲染的行，不发请求）。
DASH_JS = r"""
(function(){
  var q=document.getElementById('fileSearch'); if(!q) return;
  q.addEventListener('input', function(){
    var v=q.value.trim().toLocaleLowerCase(), rows=document.querySelectorAll('#fileTable .frow'), shown=0, i;
    for(i=0;i<rows.length;i++){
      var hit=!v||rows[i].textContent.toLocaleLowerCase().indexOf(v)>=0;
      rows[i].style.display=hit?'':'none'; if(hit) shown++;
    }
    document.getElementById('fileNoMatch').hidden=shown>0;
  });
})();
"""

# 分享页“查看”：页面上不预先加载任何媒体，点了“查看”才在弹层里创建
# 图片/视频/音频/PDF/文本预览元素。Esc 或返回键关闭，左右键切换文件。
PREVIEW_JS = r"""
(function(){
  var items=Array.prototype.slice.call(document.querySelectorAll('.btn-view'));
  var pv=document.getElementById('pv'); if(!pv||!items.length) return;
  var stage=document.getElementById('pvStage'), nameEl=document.getElementById('pvName'),
      metaEl=document.getElementById('pvMeta'), openA=document.getElementById('pvOpen'),
      dlA=document.getElementById('pvDl'), closeB=document.getElementById('pvClose'),
      prevB=document.getElementById('pvPrev'), nextB=document.getElementById('pvNext'),
      countEl=document.getElementById('pvCount');
  var nodl=pv.hasAttribute('data-nodl');
  // 关闭下载：媒体控件不显示下载项，预览区不弹右键菜单
  if(nodl) stage.addEventListener('contextmenu', function(e){e.preventDefault();});
  var cur=-1, pushed=false, lastFocus=null, token=0, TEXT_LIMIT=1024*1024, tx=null, ty=0, watch=null, resumeAt=0, retries=0;
  var VTYPES={mp4:'video/mp4',m4v:'video/mp4',mov:'video/quicktime',webm:'video/webm',ogv:'video/ogg',ogg:'video/ogg',mkv:'video/x-matroska'};
  function el(tag, cls, text){var e=document.createElement(tag); if(cls) e.className=cls; if(text!=null) e.textContent=text; return e;}
  function clear(){
    token++; clearInterval(watch); watch=null;
    var m=stage.querySelectorAll('video,audio'), i;
    for(i=0;i<m.length;i++){try{m[i].pause();}catch(e){} m[i].removeAttribute('src'); try{m[i].load();}catch(e){}}
    stage.classList.remove('zoom'); stage.textContent='';
  }
  function spinner(){var s=el('div','pv-spin'); s.setAttribute('role','status'); s.setAttribute('aria-label','加载中'); stage.appendChild(s); return s;}
  function actions(box, retry){
    if(retry){var r=el('button','btn pv-retry','重试'); r.type='button'; r.addEventListener('click', retry); box.appendChild(r);}
    if(nodl) return;
    var a=el('a','btn','下载文件'); a.href=items[cur].dataset.dl; a.setAttribute('download',''); box.appendChild(a);
    var o=el('a','btn ghost','新窗口打开'); o.href=items[cur].dataset.src; o.target='_blank'; o.rel='noopener'; box.appendChild(o);
  }
  function fail(text, retry){
    stage.textContent='';
    var box=el('div','pv-msg'); box.appendChild(el('div','',text));
    actions(box, retry);
    stage.appendChild(box);
  }
  function retryVideo(at){ resumeAt=at||0; retries++; render(cur); }
  // 视频：页面自己显示加载状态；出错或长时间没进展时给出重试/新窗口/下载，
  // 不再让用户对着播放器的转圈干等（iOS 遇到不支持的格式/编码常常不报错，
  // 只是一直转圈、时长显示 --:--）。
  function renderVideo(b, my){
    var src=b.dataset.src, name=b.dataset.name, ext=(name.split('.').pop()||'').toLowerCase();
    var wrap=el('div','pv-vwrap'), v=document.createElement('video');
    v.controls=true; if(nodl){v.setAttribute('controlsList','nodownload'); v.disablePictureInPicture=true;}
    v.playsInline=true; v.setAttribute('playsinline',''); v.setAttribute('webkit-playsinline','');
    v.preload='metadata';
    var busy=el('div','pv-vload'); busy.setAttribute('role','status');
    busy.appendChild(el('span','pv-spin sm')); busy.appendChild(el('span','','正在加载视频…'));
    var note=el('div','pv-vnote'); note.hidden=true;
    var hint=el('div','pv-vhint'); hint.hidden=true;
    wrap.appendChild(v); wrap.appendChild(busy); wrap.appendChild(note); wrap.appendChild(hint);
    stage.appendChild(wrap);
    var type=VTYPES[ext]||'', support=(type&&v.canPlayType)?v.canPlayType(type):'maybe';
    var t0=Date.now(), last=t0, lastT=-1, dismissed=false, at=resumeAt; resumeAt=0;
    function alive(){return my===token;}
    function setBusy(on){busy.hidden=!on;}
    function showNote(text){
      if(dismissed||!note.hidden) return;
      note.textContent=''; note.appendChild(el('div','',text));
      actions(note, function(){retryVideo(v.currentTime);});
      var w=el('button','btn ghost','继续等待'); w.type='button';
      w.addEventListener('click', function(){dismissed=true; note.hidden=true;}); note.appendChild(w);
      note.hidden=false; setBusy(false);
    }
    function moved(){last=Date.now(); note.hidden=true;}
    v.addEventListener('loadedmetadata', function(){
      if(!alive()) return;
      if(at>0){try{v.currentTime=at;}catch(e){}}
      if(!v.videoWidth&&!v.videoHeight&&ext!=='ogg'){
        hint.textContent='只有声音没有画面？这个浏览器可能不支持该视频的编码（如 HEVC/H.265），可以下载后用播放器观看。';
        hint.hidden=false;
      }
    });
    ['loadeddata','canplay','playing'].forEach(function(n){v.addEventListener(n, function(){if(alive()){setBusy(false); moved();}});});
    v.addEventListener('pause', function(){if(alive()) setBusy(false);});
    v.addEventListener('waiting', function(){if(alive()&&!v.paused) setBusy(true);});
    v.addEventListener('play', function(){if(alive()){last=Date.now(); if(v.readyState<3) setBusy(true);}});
    v.addEventListener('timeupdate', function(){if(alive()&&v.currentTime!==lastT){lastT=v.currentTime; if(!v.paused) moved();}});
    v.onerror=function(){if(!alive())return; clearInterval(watch);
      fail('视频加载失败：浏览器无法播放这个格式或编码（常见于 MKV/AVI/HEVC），或网络中断。可以重试、在新窗口打开，或下载后用播放器观看。',
           function(){retryVideo(v.currentTime);});};
    watch=setInterval(function(){
      if(!alive()){return;}
      var now=Date.now();
      if(v.readyState<1){
        // 还没拿到时长：不支持的格式 8 秒、其他 15 秒后提示（加载仍在后台继续）
        var lim=support===''?8000:15000;
        if((!v.paused||v.networkState===2)&&now-t0>lim)
          showNote(support===''?'这个浏览器很可能不支持该视频格式（.'+ext+'），一直无法加载。可以在新窗口打开、下载后用播放器观看，或重试。'
                              :'视频加载很慢或无法播放。可以重试、在新窗口打开，或直接下载。');
      }else if(!v.paused&&!v.ended&&v.readyState<3&&now-last>20000){
        showNote('视频缓冲卡住了（网络较慢或连接中断）。可以重试（从当前位置继续）、在新窗口打开，或下载后观看。');
      }
    },1000);
    v.src=retries?src+'?r='+retries:src;
    var p=v.play(); if(p&&p.catch) p.catch(function(){if(alive()&&v.paused) setBusy(false);});
  }
  function decode(buf, truncated){
    var u8=new Uint8Array(buf);
    try{return new TextDecoder('utf-8',{fatal:true}).decode(u8,{stream:truncated});}catch(e){}
    try{return new TextDecoder('gb18030').decode(u8);}catch(e){}
    return new TextDecoder('utf-8').decode(u8);
  }
  function render(i){
    clear(); cur=i;
    var b=items[i], kind=b.dataset.kind, src=b.dataset.src, name=b.dataset.name, my=token;
    nameEl.textContent=name; metaEl.textContent=b.dataset.meta||'';
    if(openA) openA.href=src;
    if(dlA) dlA.href=b.dataset.dl;
    prevB.hidden=nextB.hidden=items.length<2;
    countEl.textContent=items.length>1?(i+1)+' / '+items.length:'';
    pv.setAttribute('data-kind', kind);
    if(kind==='img'){
      var sp=spinner(), img=new Image();
      img.alt=name; img.decoding='async';
      img.onload=function(){if(my!==token)return; sp.remove(); stage.appendChild(img);};
      img.onerror=function(){if(my!==token)return; fail('图片加载失败，可以下载后查看。');};
      img.addEventListener('click', function(){stage.classList.toggle('zoom');});
      img.src=src;
    }else if(kind==='vid'){
      renderVideo(b, my);
    }else if(kind==='aud'){
      var box=el('div','pv-audio');
      box.innerHTML='<svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>';
      box.appendChild(el('div','',name));
      var a=document.createElement('audio'); a.controls=true; a.preload='metadata';
      if(nodl) a.setAttribute('controlsList','nodownload');
      a.onerror=function(){if(my!==token)return; clearInterval(watch);
        fail('音频加载失败：浏览器无法播放这个格式，或网络中断。可以重试，或下载后播放。', function(){retryVideo(0);});};
      a.src=retries?src+'?r='+retries:src; box.appendChild(a); stage.appendChild(box);
      // 同视频：iOS 遇到不支持的格式（如部分 .opus/.oga）可能不报错一直转圈
      var at0=Date.now(), anote=null;
      watch=setInterval(function(){
        // 不要求已经按下播放：iOS 对不支持的格式常常既不报错也不进入 loading，
        // 加上 paused 判断后，15 秒提示永远不会出现。
        if(my!==token||anote||a.readyState>=1||Date.now()-at0<15000) return;
        anote=el('div','pv-amsg','音频加载很慢或浏览器不支持这个格式。'); actions(anote, function(){retryVideo(0);}); box.appendChild(anote);
      },1000);
      a.addEventListener('loadedmetadata', function(){if(anote){anote.remove(); anote=null;} at0=Infinity;});
      var pa=a.play(); if(pa&&pa.catch) pa.catch(function(){});
    }else if(kind==='pdf'){
      if(navigator.pdfViewerEnabled===false||(navigator.pdfViewerEnabled===undefined&&/Android|iPhone|iPad|Mobile/i.test(navigator.userAgent))){
        fail('这个浏览器不能在页面内显示 PDF，请点“新窗口打开”或下载。');
      }else{
        var f=document.createElement('iframe'); f.title=name; f.src=src; stage.appendChild(f);
      }
    }else if(kind==='txt'){
      var sp2=spinner();
      fetch(src,{headers:{'Range':'bytes=0-'+(TEXT_LIMIT-1)}}).then(function(r){
        if(r.status===416) return {buf:new ArrayBuffer(0),total:0};  // 空文件
        if(!r.ok) throw new Error('HTTP '+r.status);
        var total=0, cr=r.headers.get('Content-Range');
        if(cr){var m=/\/(\d+)$/.exec(cr); if(m) total=+m[1];}
        return r.arrayBuffer().then(function(buf){return {buf:buf,total:total};});
      }).then(function(x){
        if(my!==token) return;
        var cut=x.total>x.buf.byteLength;
        sp2.remove();
        var pre=el('pre','', decode(x.buf, cut)+(cut?'\n\n…… 文件较大，只显示前 1MB，完整内容请下载。':''));
        pre.tabIndex=0; stage.appendChild(pre);
      }).catch(function(){if(my!==token)return; fail('文本加载失败，可以下载后查看。');});
    }else{
      fail('这个文件不支持在线查看。');
    }
  }
  function focusables(){return Array.prototype.filter.call(pv.querySelectorAll('a[href],button,video,audio,iframe,pre'),function(e){return !e.hidden&&e.offsetParent!==null;});}
  function open(i){
    lastFocus=document.activeElement; retries=0;
    pv.hidden=false; document.documentElement.classList.add('pv-lock');
    render(i);
    if(!pushed){try{history.pushState({pv:1},''); pushed=true;}catch(e){}}
    closeB.focus();
  }
  function hide(){
    clear(); cur=-1; pv.hidden=true; document.documentElement.classList.remove('pv-lock');
    if(lastFocus&&lastFocus.focus) lastFocus.focus();
  }
  function close(){ if(pushed){history.back();} else {hide();} }
  function step(d){ if(items.length>1&&cur>=0){ retries=0; resumeAt=0; render((cur+d+items.length)%items.length); } }
  window.addEventListener('popstate', function(){ if(pushed){pushed=false; hide();} });
  items.forEach(function(b,i){ b.addEventListener('click', function(ev){ev.preventDefault(); open(i);}); });
  closeB.addEventListener('click', close);
  prevB.addEventListener('click', function(){step(-1);});
  nextB.addEventListener('click', function(){step(1);});
  // 点媒体四周的黑色区域不再关闭预览（手机上很容易误触），只能点右上角 ✕、按 Esc 或返回键关闭。
  document.addEventListener('keydown', function(ev){
    if(pv.hidden) return;
    if(ev.key==='Escape'){ev.preventDefault(); close(); return;}
    var t=ev.target&&ev.target.tagName;
    if(t!=='VIDEO'&&t!=='AUDIO'&&t!=='PRE'){
      if(ev.key==='ArrowLeft'){ev.preventDefault(); step(-1); return;}
      if(ev.key==='ArrowRight'){ev.preventDefault(); step(1); return;}
    }
    if(ev.key==='Tab'){
      var f=focusables(); if(!f.length) return;
      var first=f[0], last=f[f.length-1];
      if(ev.shiftKey&&document.activeElement===first){ev.preventDefault(); last.focus();}
      else if(!ev.shiftKey&&document.activeElement===last){ev.preventDefault(); first.focus();}
    }
  });
  // 左右滑动切换：图片上、或视频/音频周围的空白处都可以滑；视频本身和控制条上的
  // 手势（拖进度条等）留给播放器，不拦截、不 preventDefault。
  function swipeable(t){
    if(stage.classList.contains('zoom')) return false;
    if(pv.getAttribute('data-kind')==='img') return true;
    return !(t.closest&&t.closest('video,audio,iframe,pre,a,button,input'));
  }
  stage.addEventListener('touchstart', function(e){
    if(e.touches.length===1&&swipeable(e.target)){tx=e.touches[0].clientX; ty=e.touches[0].clientY;} else tx=null;
  }, {passive:true});
  stage.addEventListener('touchend', function(e){ if(tx===null) return; var dx=e.changedTouches[0].clientX-tx, dy=e.changedTouches[0].clientY-ty; tx=null; if(Math.abs(dx)>50&&Math.abs(dx)>Math.abs(dy)*1.5) step(dx<0?1:-1); }, {passive:true});
})();
"""

# 能安全在线查看的文件类型（按扩展名判断）。
# svg 故意不算图片：内联打开时 SVG 里的脚本会在本站域名下执行，有风险，只给下载。
# html 同理只给下载。pdf：浏览器自带的 PDF 阅读器打开是安全的（不会执行页面脚本）。
# 文本：按 text/plain 返回，由页面脚本读出来放进 <pre> 里显示，不会被当成网页执行。
IMG_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".avif"}
VID_EXTS = {".mp4", ".webm", ".ogg", ".ogv", ".mov", ".m4v", ".mkv"}
AUD_EXTS = {".mp3", ".m4a", ".aac", ".wav", ".flac", ".oga", ".opus"}
PDF_EXTS = {".pdf"}
TXT_EXTS = {".txt", ".md", ".markdown", ".log", ".csv", ".tsv", ".json", ".yaml", ".yml",
            ".ini", ".conf", ".cfg", ".toml", ".srt", ".vtt", ".lrc", ".py", ".js", ".ts",
            ".css", ".sh", ".bat", ".ps1", ".c", ".h", ".cpp", ".hpp", ".java", ".go",
            ".rs", ".rb", ".php", ".sql", ".diff", ".patch"}
TEXT_PREVIEW_LIMIT = 1024 * 1024

# 白名单类型的 Content-Type 固定写死，不依赖 mimetypes：mimetypes 先读系统的
# /etc/mime.types，没有这个文件时（Alpine/精简 Debian 镜像常见）才用 Python
# 内置表，老版本 Python 内置表里没有 .webm/.mkv/.m4v/.flac/.opus/.avif 等，
# 结果是 application/octet-stream——在线查看会退回成附件下载，<video> 一直转圈。
_MEDIA_TYPES = {
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif",
    ".webp": "image/webp", ".bmp": "image/bmp", ".avif": "image/avif",
    ".mp4": "video/mp4", ".m4v": "video/mp4", ".mov": "video/quicktime",
    ".webm": "video/webm", ".ogv": "video/ogg", ".ogg": "video/ogg",
    ".mkv": "video/x-matroska",
    ".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".aac": "audio/aac", ".wav": "audio/wav",
    ".flac": "audio/flac", ".oga": "audio/ogg", ".opus": "audio/ogg",
    ".pdf": "application/pdf",
}

def guess_type(filename):
    ext = os.path.splitext(filename)[1].lower()
    return (_MEDIA_TYPES.get(ext) or mimetypes.guess_type(filename)[0]
            or "application/octet-stream")

def _view_kind(filename):
    """返回 'img' / 'vid' / 'aud' / 'pdf' / 'txt'，不能在线查看的返回 None。"""
    ext = os.path.splitext(filename)[1].lower()
    if ext in IMG_EXTS:
        return "img"
    if ext in VID_EXTS:
        return "vid"
    if ext in AUD_EXTS:
        return "aud"
    if ext in PDF_EXTS:
        return "pdf"
    if ext in TXT_EXTS:
        return "txt"
    return None

_KIND_ICON = {"img": "image", "vid": "film", "aud": "music", "pdf": "file", "txt": "text"}

def _preview_modal(nodl=False):
    # 关闭下载时不放"下载"和"新窗口"按钮（新窗口打开的媒体页浏览器自带保存）
    nodl_attr = " data-nodl='1'" if nodl else ""
    btns = "" if nodl else f"""<a class='btn pv-btn' id='pvOpen' href='#' target='_blank' rel='noopener' title='在新窗口打开'>{icon('external')}<span class='lbl'>新窗口</span></a>
<a class='btn pv-btn' id='pvDl' href='#' download title='下载'>{icon('download')}<span class='lbl'>下载</span></a>
"""
    return f"""<div class='pv' id='pv'{nodl_attr} hidden role='dialog' aria-modal='true' aria-labelledby='pvName'>
<div class='pv-bar'><div class='pv-title'><div class='pv-name' id='pvName'></div><div class='pv-meta' id='pvMeta'></div></div>
{btns}<button type='button' class='pv-btn icon-only' id='pvClose' aria-label='关闭预览（Esc）' title='关闭（Esc）'>{icon('x')}</button></div>
<div class='pv-body'><div class='pv-stage' id='pvStage'></div>
<button type='button' class='pv-nav pv-prev' id='pvPrev' aria-label='上一个'>{icon('left')}</button>
<button type='button' class='pv-nav pv-next' id='pvNext' aria-label='下一个'>{icon('right')}</button>
<div class='pv-count' id='pvCount'></div></div></div>"""

def _looks_utf8(path):
    """文本预览的编码判断：开头 64KB 是合法 UTF-8 就声明 utf-8，否则不声明，让浏览器自己猜。"""
    try:
        with open(path, "rb") as f:
            data = f.read(65536)
    except OSError:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        # 只是在 64KB 边界切断了一个多字节字符
        return len(data) == 65536 and e.start >= len(data) - 3

# 叠放通知：移植自 Lucian UX/UI Prompt #070 · MIT License (c) 2026 Seokwoooo · https://lucianlabs.dev/uxui-prompt/#070
# 代替 alert() 弹窗。uxToast(标题, 'ok'|'err'|'info', 小字说明)。新通知从底部升到最前，
# 旧的缩到后面；鼠标移上去展开成列表并暂停倒计时；左右划掉单条。
# 操作成功后页面会刷新，用 sessionStorage 把"成功"带到刷新后的页面再弹。
TOAST_JS = r"""
var uxToast = (function () {
  var zone = null, live = null, list = [], open = false, DUR = 4500, ticking = false, last = 0;
  var rm = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var ICON = { ok: '<svg viewBox="0 0 18 18"><path d="M4 9.4l3.2 3.2L14 5.6"/></svg>', err: '<svg viewBox="0 0 18 18"><path d="M9 5v5M9 13h.01"/></svg>', info: '<svg viewBox="0 0 18 18"><path d="M9 8v5M9 5h.01"/></svg>' };
  var COLOR = { ok: 'var(--ux-mint)', err: 'var(--ux-danger)', info: 'var(--ux-accent)' };
  function ensure() {
    if (zone) return;
    zone = document.createElement('div');
    zone.className = 'ux tst-zone'; zone.setAttribute('role', 'region'); zone.setAttribute('aria-label', '通知'); zone.tabIndex = -1;
    live = document.createElement('div'); live.className = 'tst-live'; live.setAttribute('aria-live', 'polite');
    zone.appendChild(live); document.body.appendChild(zone);
    zone.addEventListener('pointerenter', function (e) { if (e.pointerType === 'mouse') setOpen(true); });
    zone.addEventListener('pointerleave', function (e) { if (e.pointerType === 'mouse' && !zone.contains(document.activeElement)) setOpen(false); });
    zone.addEventListener('focusin', function () { setOpen(true); });
    zone.addEventListener('focusout', function (e) { if (!zone.contains(e.relatedTarget)) setOpen(false); });
    zone.addEventListener('click', function (e) { if (!e.target.closest('button') && list.length > 1) setOpen(!open); });
  }
  function layout() {
    var acc = 0;
    list.forEach(function (t, i) {
      var el = t.el;
      el.classList.toggle('back', !open && i > 0);
      if (open) { el.style.setProperty('--y', -acc + 'px'); el.style.setProperty('--s', 1); el.style.setProperty('--o', 1); acc += el.offsetHeight + 8; }
      else { el.style.setProperty('--y', -(i * 14) + 'px'); el.style.setProperty('--s', (1 - i * 0.06).toFixed(2)); el.style.setProperty('--o', i > 2 ? 0 : 1); }
      el.style.zIndex = 50 - i;
      el.inert = !open && i > 0;
    });
    if (!list.length) open = false;
  }
  function remove(t, dir) {
    var i = list.indexOf(t);
    if (i < 0) return;
    list.splice(i, 1);
    t.el.classList.add('leave');
    if (dir) { t.el.style.setProperty('--dir', dir); t.el.classList.add('side'); }
    setTimeout(function () { t.el.remove(); }, 450);
    layout();
  }
  function tick(now) {
    var dt = now - last; last = now;
    if (!open) list.slice().forEach(function (t, i) {
      if (i > 0) return;
      t.left -= dt;
      t.el.style.setProperty('--left', Math.max(0, t.left / DUR).toFixed(3));
      if (t.left <= 0) remove(t);
    });
    // 没有通知就停掉动画循环，下一条来了再开
    if (list.length) requestAnimationFrame(tick); else ticking = false;
  }
  function setOpen(v) { if (open === v) return; open = v; layout(); }
  return function push(title, kind, sub) {
    kind = ICON[kind] ? kind : 'info';
    ensure();
    var el = document.createElement('div');
    el.className = 'tst-t enter';
    el.style.setProperty('--c', COLOR[kind]);
    el.setAttribute('role', kind === 'err' ? 'alert' : 'status');
    el.innerHTML = '<span class="tst-ic" aria-hidden="true">' + ICON[kind] + '</span><span class="tst-tx"><b></b><small></small></span><button class="tst-x" type="button" aria-label="关闭通知"><svg viewBox="0 0 14 14"><path d="M3.5 3.5l7 7M10.5 3.5l-7 7"/></svg></button><span class="tst-bar" aria-hidden="true"></span>';
    el.querySelector('b').textContent = title; el.querySelector('small').textContent = sub || '';
    var t = { el: el, left: DUR };
    zone.appendChild(el);
    list.unshift(t);
    void el.offsetWidth;
    el.classList.remove('enter');
    layout();
    live.textContent = title;
    el.querySelector('.tst-x').addEventListener('click', function () { remove(t); });
    var sx = 0, dx = 0, down = false;
    el.addEventListener('pointerdown', function (e) { if (e.target.closest('button')) return; down = true; sx = e.clientX; dx = 0; el.setPointerCapture(e.pointerId); el.classList.add('drag'); });
    el.addEventListener('pointermove', function (e) { if (!down) return; dx = e.clientX - sx; el.style.setProperty('--dx', dx + 'px'); el.style.setProperty('--o', Math.max(0.2, 1 - Math.abs(dx) / 260)); });
    var end = function () { if (!down) return; down = false; el.classList.remove('drag'); if (Math.abs(dx) > 90) remove(t, dx > 0 ? 1 : -1); else { el.style.setProperty('--dx', '0px'); layout(); } };
    el.addEventListener('pointerup', end); el.addEventListener('pointercancel', end);
    if (!ticking) { ticking = true; last = performance.now(); requestAnimationFrame(tick); }
    if (rm) el.style.transition = 'none';
  };
})();
function uxFlash(msg){ try { sessionStorage.setItem('uxFlash', msg); } catch (e) {} }
(function(){
  var m = null;
  try { m = sessionStorage.getItem('uxFlash'); sessionStorage.removeItem('uxFlash'); } catch (e) {}
  if (m) uxToast(m, 'ok');
})();
"""

# 改文件名：在 slot 里放一个只编辑主文件名的输入框，扩展名作为固定后缀显示。
# 按钮带 data-id / data-stem / data-ext / data-sid（分享页才有）。
RENAME_JS = r"""
function renameFile(btn){
  var d=btn.dataset, box=document.getElementById('rn-'+d.id);
  if(!box)return;
  box.innerHTML='';
  var inp=document.createElement('input');
  inp.value=d.stem;inp.maxLength=200;inp.setAttribute('aria-label','新文件名');
  inp.placeholder='输入新文件名';
  var ext=document.createElement('span');ext.className='muted';ext.textContent=d.ext;
  ext.title='文件格式不能修改';
  var ok=document.createElement('button');ok.type='button';ok.className='ghost sm';ok.textContent='确定';
  var no=document.createElement('button');no.type='button';no.className='ghost sm';no.textContent='取消';
  var msg=document.createElement('span');msg.className='muted';msg.setAttribute('role','status');
  function save(){
    var v=inp.value.trim();
    if(!v){msg.textContent='文件名不能为空';return;}
    if(/[\/\\]/.test(v)){msg.textContent='文件名不能包含 / 或 \\';return;}
    if(v===d.stem){box.innerHTML='';return;}
    ok.disabled=true;msg.textContent='正在保存…';
    fetch('/api/file_rename',{method:'POST',
      headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:'id='+encodeURIComponent(d.id)+'&name='+encodeURIComponent(v)+
        (d.sid?'&sid='+encodeURIComponent(d.sid):'')})
    .then(function(r){return r.text().then(function(t){
      var j=null;try{j=JSON.parse(t);}catch(e){}
      if(!r.ok||!j||!j.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
    });})
    .then(function(){location.reload();})
    .catch(function(e){ok.disabled=false;msg.textContent='改名失败：'+(e.message||'网络错误');});
  }
  ok.onclick=save;
  no.onclick=function(){box.innerHTML='';};
  inp.addEventListener('keydown',function(ev){
    if(ev.key==='Enter'&&!ev.isComposing){ev.preventDefault();save();}
    else if(ev.key==='Escape'){box.innerHTML='';}
  });
  box.appendChild(inp);box.appendChild(ext);box.appendChild(ok);box.appendChild(no);box.appendChild(msg);
  inp.focus();inp.select();
}
"""

def rename_btn(fid, filename, sid="", with_icon=True):
    stem, ext = split_filename(filename)
    attrs = (f"data-id='{fid}' data-stem='{html.escape(stem)}' "
             f"data-ext='{html.escape(ext)}'")
    if sid:
        attrs += f" data-sid='{html.escape(sid)}'"
    return (f"<button type='button' class='ghost sm' {attrs} onclick='renameFile(this)' "
            f"aria-label='修改文件名 {html.escape(filename)}'>"
            f"{icon('edit') if with_icon else ''}改名</button>")

def share_page(sid, share, files, user=None):
    # user 能管理这个分享（本人或管理员）时，页面上可以追加和删除文件
    manage = user is not None and can_manage_share(user, share)
    # 关闭下载只限制访客：分享者本人和管理员照常下载
    nodl = share_nodl(share) and not manage
    rows = []
    pinned_flags = [bool(dict(f).get("pinned", 0)) for f in files]
    total = 0
    for index, f in enumerate(files):
        fd = dict(f)
        total += fd.get("size") or 0
        name = html.escape(f["filename"])
        kind = _view_kind(f["filename"])
        ext = os.path.splitext(f["filename"])[1][1:5]
        meta = hsize(fd.get("size")) + (f" · {htime(fd['created'])}" if fd.get("created") else "")
        dl = "" if nodl else f"/s/{sid}/f/{f['id']}"
        # 图片和视频都不在页面里直接内联显示：没点"查看"就不加载任何媒体内容。
        # 点"查看"由 PREVIEW_JS 在弹层里创建预览元素。
        view_btn = ""
        if kind:
            view_btn = (f"<button type='button' class='btn-view' data-kind='{kind}' "
                        f"data-src='/s/{sid}/v/{f['id']}' data-dl='{dl}' data-name='{name}' "
                        f"data-meta='{html.escape(meta)}' aria-label='查看 {name}'>"
                        f"{icon('play' if kind in ('vid', 'aud') else 'eye')}查看</button>")
        dl_cls = "btn ghost" if kind else "btn"
        dl_btn = "" if nodl else (f"<a class='{dl_cls}' href='{dl}' download aria-label='下载 {name}'>"
                                  f"{icon('download')}下载</a>")
        badge = " <span class='badge pin'>📌 置顶</span>" if pinned_flags[index] else ""
        tile = (f"<div class='ftile k-{kind or 'other'}' aria-hidden='true'>"
                f"{icon(_KIND_ICON.get(kind, 'file'))}<span>{html.escape(ext)}</span></div>")
        manage_row = ""
        if manage:
            action, label = ("unpin", "取消置顶") if pinned_flags[index] else ("pin", "置顶")
            up_disabled = " disabled" if index == 0 or pinned_flags[index-1] != pinned_flags[index] else ""
            down_disabled = " disabled" if index == len(files)-1 or pinned_flags[index+1] != pinned_flags[index] else ""
            manage_row = f"""<div class='sf-manage'>
<button class='ghost sm order-btn'{up_disabled} onclick='arrangeFile({f['id']},"up")' aria-label='上移 {name}'>{icon('up')}上移</button>
<button class='ghost sm order-btn'{down_disabled} onclick='arrangeFile({f['id']},"down")' aria-label='下移 {name}'>{icon('down')}下移</button>
<button class='ghost sm order-btn' onclick='arrangeFile({f['id']},"{action}")'>{icon('pin')}{label}</button>
{rename_btn(f['id'], f['filename'], sid)}
<button class='danger sm' onclick='delShareFile({f['id']},this)'>{icon('trash')}删除</button></div>"""
        rn_slot = f"<div class='edit-slot' id='rn-{f['id']}'></div>" if manage else ""
        rows.append(f"""<div class='sf' id='file-{f['id']}'><div class='sf-main'>{tile}
<div class='sf-info'><div class='sf-name'>{name}{badge}</div><div class='muted sf-meta'>{meta}</div>
{rn_slot}</div></div>
<div class='sf-acts'>{view_btn}{dl_btn}</div>{manage_row}</div>""")
    add_form = ""
    if manage:
        candidates = []
        for f in all_files(user):
            if f["share_id"] == sid:
                continue
            owner = (f" · 用户#{f['owner_id']}" if user["is_admin"] and
                     f["owner_id"] != user["id"] else "")
            candidates.append(f"<label class='file existing-file'><input type='checkbox' "
                              f"value='{f['id']}'> <span>📄 {html.escape(f['filename'])}"
                              f"<small class='muted'> · {hsize(f['size'])}{owner}</small>"
                              "</span></label>")
        existing_picker = ("""<details><summary>从全部文件中添加</summary>
<p class='muted'>选择已上传的文件，原分享中的文件仍会保留。</p>
<input id='existingSearch' type='search' placeholder='搜索文件名' aria-label='搜索文件名'>
<div id='existingList' style='max-height:300px;overflow:auto'>""" +
                           "".join(candidates) + """</div>
<button id='existingBtn' class='ghost block' type='button'>添加选中文件</button>
<div id='existingRes' class='muted'></div></details>""" if candidates else
                           "<p class='muted' style='margin-top:12px'>全部文件中暂无其他可添加的文件</p>")
        add_form = ("""<div class='card'>
<h2>➕ 添加文件</h2><p class='muted'>只有你（分享者或管理员）能看到这一块。</p>
<form id='addForm'>""" + _drop_zone("name='file' multiple required") + """
<button id='addBtn'>""" + icon('upload') + """上传</button>
<div id='addProgWrap' class='prog' style='display:none'><progress id='addProg' value='0' max='100'></progress>
 <span id='addPct' class='muted'>0%</span></div>
<div id='addStat' class='muted'></div></form>
<div id='addRes'></div>""" + existing_picker + """</div>
<script>
var arrangingFile=false;
function arrangeFile(fid, action){
  if(arrangingFile)return;
  arrangingFile=true;
  var buttons=Array.from(document.querySelectorAll('.order-btn'));
  var states=buttons.map(function(b){return b.disabled;});
  buttons.forEach(function(b){b.disabled=true;});
  var status=document.getElementById('orderStatus');
  status.textContent='正在保存…';
  fetch('/api/share_file_order',{method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:'sid='+encodeURIComponent('""" + sid + """')+'&id='+fid+'&action='+action})
  .then(function(r){return r.json().then(function(j){
    if(!r.ok||!j.ok)throw new Error(j.error||'保存失败');
  });})
  .then(function(){location.hash='file-'+fid;location.reload();})
  .catch(function(e){
    status.textContent='保存失败：'+(e.message||'网络错误')+'，请刷新页面确认后重试';
    buttons.forEach(function(b,i){b.disabled=states[i];});
    arrangingFile=false;
  });
}
function delShareFile(fid, el){
  if(!confirm('确定删除这个文件吗？')) return;
  el.disabled = true;
  fetch('/api/share_file_del', {method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:'sid='+encodeURIComponent('""" + sid + """')+'&id='+fid})
  .then(function(r){return r.json();})
  .then(function(j){
    if(j.ok) location.reload();
    else { el.disabled = false; uxToast(j.error || '删除失败', 'err'); }
  })
  .catch(function(){ el.disabled = false; uxToast('请求失败', 'err', '请检查网络后重试'); });
}
""" + CHUNK_JS + UI_JS + TOAST_JS + RENAME_JS + """
var existingSearch=document.getElementById('existingSearch');
if(existingSearch){
  existingSearch.addEventListener('input',function(){
    var q=this.value.trim().toLocaleLowerCase();
    document.querySelectorAll('.existing-file').forEach(function(row){
      row.style.display=row.textContent.toLocaleLowerCase().indexOf(q)>=0?'':'none';
    });
  });
  document.getElementById('existingBtn').addEventListener('click',function(){
    var btn=this, res=document.getElementById('existingRes');
    var ids=Array.from(document.querySelectorAll('.existing-file input:checked'))
      .map(function(el){return el.value;});
    if(!ids.length){res.textContent='请先选择文件';return;}
    if(ids.length>200){res.textContent='一次最多添加 200 个文件';return;}
    btn.disabled=true; res.textContent='正在添加…';
    fetch('/api/share_file_existing',{method:'POST',
      headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:'sid='+encodeURIComponent('""" + sid + """')+'&ids='+encodeURIComponent(ids.join(','))})
    .then(function(r){return r.text().then(function(t){
      var j=JSON.parse(t); if(!r.ok||!j.ok)throw new Error(j.error||'添加失败');
      return j;
    });})
    .then(function(){location.reload();})
    .catch(function(e){res.textContent='添加失败：'+(e.message||'网络错误');
      btn.disabled=false;});
  });
}
document.getElementById('addForm').addEventListener('submit', function(ev){
  ev.preventDefault();
  var res=document.getElementById('addRes'), prog=document.getElementById('addProg'),
      pct=document.getElementById('addPct'), stat=document.getElementById('addStat'),
      btn=document.getElementById('addBtn'), wrap=document.getElementById('addProgWrap');
  var files=ev.target.querySelector("input[type=file]").files;
  if(!files.length) return;
  res.innerHTML=''; btn.disabled=true;
  wrap.style.display='flex'; prog.value=0; pct.textContent='0%';
  stat.textContent='准备上传…';
  // 大文件自动分片：每片 1MB。进度按字节走，30 秒没有新数据就中断重试，
  // 不会像整文件一次 POST 那样被反代掐掉后停在原地。
  chunkUpload({sid:'""" + sid + """', kind:'add'}, files,
    {prog:prog, pct:pct, stat:stat}).then(function(){
      prog.value=100; pct.textContent='100%';
      stat.innerHTML="<b style='color:var(--ok)'>上传完成 ✅</b>";
      setTimeout(function(){location.reload();}, 900);
    }).catch(function(err){
      btn.disabled=false; stat.textContent='';
      res.innerHTML="<div class='err'>"+escapeHtml(err.message||'上传失败')+"</div>";
    });
});
</script>""")
    title = html.escape(share['title'] or '文件分享')
    manage_note = ("<div class='note'>你是这个分享的管理者：可以调整顺序、置顶、改名、删除或添加文件（改名不能改文件格式）。"
                   "置顶数量不限；上移、下移在各自分组内生效，自动保存。新置顶或取消置顶的文件排到对应组末尾。新上传的文件排在最前面（置顶文件之后）。</div>"
                   "<div id='orderStatus' class='muted' role='status' aria-live='polite' style='margin-top:6px'></div>"
                   if manage else "")
    listing = ("".join(rows) if rows else
               "<div class='empty'><span class='big'>📭</span>文件都被删除啦</div>")
    preview = (_preview_modal(nodl) + "<script>" + PREVIEW_JS + "</script>") if rows else ""
    foot = ("分享者已关闭下载：图片、视频、音频、PDF 和文本可点「查看」在线预览，其他文件不能查看或下载。"
            if nodl else "图片、视频、音频、PDF 和文本可点「查看」在线预览，其他文件请下载。")
    if manage and share_nodl(share):
        manage_note += "<div class='note'>这个分享已关闭下载：别人打开时看不到下载按钮，也无法下载文件。你是管理者，仍可下载。</div>"
    hero_cls = "card share-hero has-note" if manage_note else "card share-hero"
    hero_note = f"<div class='hero-note'>{manage_note}</div>" if manage_note else ""
    share_cls = "share-shell" if add_form else "share-shell alone"
    share_side = f"<div class='share-side'>{add_form}</div>" if add_form else ""
    return page("下载文件", f"""<div class='{share_cls}'>
<div class='{hero_cls}'><div class='hero'><div class='logo' aria-hidden='true'>📦</div>
<div style='min-width:0'><h1>{title}</h1>
<div class='chips'><span class='chip'>共 <b>{len(files)}</b> 个文件</span><span class='chip'>{hsize(total)}</span>
<span class='chip'>到期：<b>{htime(share['expires'])}</b></span></div></div></div>{hero_note}</div>
<div class='share-main'>
<div class='card' style='padding-top:6px;padding-bottom:6px'>{listing}</div>
<p class='foot'>{foot}</p>
</div>
{share_side}
</div>
{preview}""")

def share_lock_page(sid, err="", action=None, note=False):
    # note：笔记分享，提交到 /n/<token>/unlock，密码是 6 位数字
    e = f"<div class='err' role='alert'>{html.escape(err)}</div>" if err else ""
    action = action or f"/s/{sid}/unlock"
    if note:
        hint = "请输入 6 位数字密码"
        field = ("placeholder='6 位数字密码' maxlength='6' inputmode='numeric' "
                 "pattern='[0-9]{6}'")
    else:
        hint = "请输入 4 位提取密码"
        field = "placeholder='提取密码（不区分大小写）' maxlength='4'"
    return page("输入密码", _auth_card(f"""{brand()}
<p class='sub'>这个分享设置了密码，{hint}</p>{e}
<form method='post' action='{action}'>
<input type='text' name='pw' {field} required autofocus
 autocomplete='off' autocapitalize='off' spellcheck='false' aria-label='提取密码'>
<button>打开</button></form>"""), "sm")

def receive_page(sid, share):
    limit, _ = upload_limit()
    up_script = ("""<script>
""" + CHUNK_JS + UI_JS + """
document.getElementById('upForm').addEventListener('submit', function(ev){
  ev.preventDefault();
  var form=ev.target, res=document.getElementById('res'), prog=document.getElementById('prog'),
      pct=document.getElementById('upPct'), stat=document.getElementById('upStat'),
      btn=document.getElementById('upBtn'), wrap=document.getElementById('upProgWrap');
  var files=form.querySelector("input[type=file]").files;
  if(!files.length) return;
  res.innerHTML=''; btn.disabled=true;
  wrap.style.display='flex'; prog.value=0; pct.textContent='0%';
  stat.textContent='准备上传…';
  // 大文件自动分片：每片 1MB。进度按字节走，30 秒没有新数据就中断重试，
  // 不会像整文件一次 POST 那样被反代掐掉后停在原地。
  chunkUpload({sid:'""" + sid + """', kind:'upload'}, files,
    {prog:prog, pct:pct, stat:stat}).then(function(){
      prog.value=100; pct.textContent='100%';
      stat.innerHTML="<b style='color:var(--ok)'>上传完成 ✅</b>";
      res.innerHTML="<div class='ok'>上传成功，对方已可收到 ✅ 还可以继续选择文件上传。</div>";
      btn.disabled=false; form.reset();
    }).catch(function(err){
      btn.disabled=false; stat.textContent='';
      res.innerHTML="<div class='err'>"+escapeHtml(err.message||'上传失败')+"</div>";
    });
});
</script>""")
    return page("上传文件", f"""<div class='recv-shell'>
<section class='card recv-info'><div class='hero'><div class='logo' aria-hidden='true'>📤</div>
<div style='min-width:0'><h1>{html.escape(share['title'] or '文件接收')}</h1>
<p class='muted' style='margin:0 0 8px'>选择文件上传，上传完成后对方即可收到。</p>
<div class='chips'><span class='chip'>📦最大可上传 <b>{hsize(limit)}</b>文件</span>
<span class='chip'>到期：<b>{htime(share['expires'])}</b></span></div></div></div>
<ul class='recv-points'>
<li><b>支持多选</b>：一次可以拖进或选择多个文件。</li>
<li><b>大文件自动分片</b>：分片逐个上传，不用把所有内容塞进一个请求。</li>
<li><b>上传即送达</b>：文件直接存到对方的服务器，对方在控制台就能看到。</li>
</ul></section>
<section class='card recv-upload'>
<form id='upForm'>{_drop_zone("name='file' multiple required")}
<button id='upBtn'>{icon('upload')}开始上传</button>
<div id='upProgWrap' class='prog' style='display:none'><progress id='prog' value='0' max='100'></progress>
 <span id='upPct' class='muted'>0%</span></div>
<div id='upStat' class='muted'></div></form>
<div id='res'></div></section>
</div>
""" + up_script)

# 笔记页面共用的复制：http://IP 打开时没有剪贴板 API，退回 execCommand
NOTE_COPY_JS = r"""
function ntCopy(text, btn){
  function done(){
    if(btn){btn.classList.remove('is-copied');void btn.offsetWidth;btn.classList.add('is-copied');
      setTimeout(function(){btn.classList.remove('is-copied');},1800);}
    uxToast('已复制','ok');
  }
  function legacy(){
    var ta=document.createElement('textarea');ta.value=text;ta.setAttribute('readonly','');
    ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();
    var ok=false;try{ok=document.execCommand('copy');}catch(e){}
    document.body.removeChild(ta);
    if(ok)done();else uxToast('浏览器不允许自动复制','err','请手动选中后复制');
  }
  if(window.isSecureContext&&navigator.clipboard&&navigator.clipboard.writeText)
    navigator.clipboard.writeText(text).then(done,legacy);
  else legacy();
}
"""

# 笔记编辑页：停止输入 1.2 秒自动保存，Ctrl/⌘+S 立即保存。保存带版本号，
# 别的页面先保存过会返回 409，这时停止自动保存，避免覆盖。
NOTE_EDIT_JS = r"""
(function(){
  var N=NOTE, title=document.getElementById('ntTitle'), body=document.getElementById('ntBody'),
      stat=document.getElementById('ntStat'), count=document.getElementById('ntCount');
  var dirty=false, saving=null, timer=null, broken=false;
  function setStat(t,cls){stat.textContent=t;stat.className='muted nt-stat'+(cls?' '+cls:'');}
  function updCount(){count.textContent='共 '+body.value.length+' 字';}
  function hm(){var d=new Date();return ('0'+d.getHours()).slice(-2)+':'+('0'+d.getMinutes()).slice(-2);}
  function post(url,data){
    var parts=[],k;for(k in data)parts.push(encodeURIComponent(k)+'='+encodeURIComponent(data[k]));
    return fetch(url,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:parts.join('&')})
    .then(function(r){return r.text().then(function(t){
      var j=null;try{j=JSON.parse(t);}catch(e){}
      if(!r.ok||!j||!j.ok){var err=new Error((j&&j.error)||('HTTP '+r.status));err.status=r.status;throw err;}
      return j;
    });});
  }
  function save(){
    clearTimeout(timer);
    if(broken)return Promise.reject(new Error('笔记已在别的页面修改过，请刷新'));
    if(saving)return saving.then(function(){return dirty?save():null;});
    if(!dirty)return Promise.resolve();
    dirty=false;setStat('正在保存…');
    saving=post('/api/note_save',{id:N.id,ver:N.ver,title:title.value,content:body.value})
    .then(function(j){N.ver=j.ver;saving=null;if(!dirty)setStat('已保存 '+hm(),'ok-t');})
    .catch(function(e){saving=null;dirty=true;if(e.status===409)broken=true;
      setStat('保存失败：'+(e.message||'网络错误'),'err-t');throw e;});
    return saving;
  }
  function later(){clearTimeout(timer);timer=setTimeout(function(){save().catch(function(){});},1200);}
  function changed(){dirty=true;updCount();if(!broken){setStat('有未保存的修改');later();}}
  title.addEventListener('input',changed);body.addEventListener('input',changed);
  document.addEventListener('keydown',function(e){
    if((e.ctrlKey||e.metaKey)&&!e.altKey&&(e.key==='s'||e.key==='S')){e.preventDefault();save().catch(function(){});}
  });
  window.addEventListener('beforeunload',function(e){if(dirty||saving){e.preventDefault();e.returnValue='';}});
  document.getElementById('ntSave').onclick=function(){save().catch(function(){});};
  document.getElementById('ntDl').onclick=function(){
    save().then(function(){location.href='/note/'+N.id+'/txt';})
    .catch(function(e){uxToast('下载前保存失败','err',e.message);});
  };
  // 分享相关操作先保存，保证别人看到的是最新内容；成功后刷新页面
  function act(url,data,msg){
    return save().then(function(){return post(url,data);})
    .then(function(){uxFlash(msg);location.reload();})
    .catch(function(e){uxToast('操作失败：'+(e.message||'网络错误'),'err');});
  }
  var full=N.link&&N.link.charAt(0)==='/'?location.origin+N.link:N.link;
  var lk=document.getElementById('ntLink');if(lk)lk.textContent=full;
  Array.prototype.forEach.call(document.querySelectorAll('[data-act]'),function(b){
    b.addEventListener('click',function(){
      var a=b.getAttribute('data-act');
      if(a==='share')act('/api/note_share',{id:N.id,on:1},'已开启分享');
      else if(a==='unshare'){
        if(confirm('确定关闭分享吗？现在的链接会立即失效，以后再开启会是一个新链接。'))
          act('/api/note_share',{id:N.id,on:0},'已关闭分享');
      }else if(a==='copy')ntCopy(full+(N.pw?' 提取码: '+N.pw:''),b);
      else if(a==='delpw'){
        if(confirm('确定删除密码吗？删除后拿到链接的人都能直接打开。'))
          act('/api/note_share_pw',{id:N.id,pw:''},'密码已删除');
      }else if(a==='setpw'){
        var box=document.getElementById('ntPwSlot');box.innerHTML='';
        var inp=document.createElement('input');inp.maxLength=6;inp.autocomplete='off';
        inp.inputMode='numeric';inp.spellcheck=false;
        inp.placeholder='6 位数字';inp.setAttribute('aria-label','分享密码');
        var ok=document.createElement('button');ok.type='button';ok.className='ghost';ok.textContent='确定';
        ok.onclick=function(){
          var v=inp.value.trim();
          if(!/^[0-9]{6}$/.test(v)){uxToast('密码必须是 6 位数字','err');inp.focus();return;}
          act('/api/note_share_pw',{id:N.id,pw:v},'密码已设置');
        };
        inp.onkeydown=function(e){if(e.key==='Enter'&&!e.isComposing)ok.onclick();};
        var no=document.createElement('button');no.type='button';no.className='ghost';no.textContent='取消';
        no.onclick=function(){box.innerHTML='';};
        box.appendChild(inp);box.appendChild(ok);box.appendChild(no);inp.focus();
      }else if(a==='delete'){
        if(!confirm('确定删除这篇笔记吗？删除后无法恢复，分享链接也会失效。'))return;
        post('/api/note_del',{id:N.id}).then(function(){
          dirty=false;clearTimeout(timer);uxFlash('笔记已删除');location.href='/dash';
        }).catch(function(e){uxToast('删除失败：'+(e.message||'网络错误'),'err');});
      }
    });
  });
  updCount();
})();
"""

# 控制台里的笔记列表：新建后直接进入编辑页
NOTE_DASH_JS = r"""
function newNote(btn){
  btn.disabled=true;
  fetch('/api/note_create',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:''})
  .then(function(r){return r.text().then(function(t){
    var j=null;try{j=JSON.parse(t);}catch(e){}
    if(!r.ok||!j||!j.ok)throw new Error((j&&j.error)||('HTTP '+r.status));
    location.href='/note/'+j.id;
  });})
  .catch(function(e){btn.disabled=false;uxToast('新建失败：'+(e.message||'网络错误'),'err');});
}
function delNote(id){
  if(!confirm('确定删除这篇笔记吗？删除后无法恢复，分享链接也会失效。'))return;
  apiPost('/api/note_del','id='+encodeURIComponent(id));
}
"""

def _note_title(note):
    return note["title"] or "无标题笔记"

def note_editor_page(note, user, public_base=""):
    nid, token, pw = note["id"], note["share_token"], note["share_pw"]
    owner = ""
    if user["is_admin"] and note["owner_id"] != user["id"]:
        owner = f"<p class='muted'><span class='badge recv'>用户#{note['owner_id']}</span> 的笔记，你是管理员可以修改</p>"
    link = public_link(f"/n/{token}", public_base) if token else ""
    if token:
        if pw:
            pw_info = f"访问需要密码：<b>{html.escape(pw)}</b>"
            pw_btns = (f"<button type='button' class='ghost sm' data-act='setpw'>{icon('edit')}修改密码</button>"
                       f"<button type='button' class='ghost sm' data-act='delpw'>{icon('x')}删除密码</button>")
        else:
            pw_info = "没有密码，拿到链接就能打开。"
            pw_btns = f"<button type='button' class='ghost sm' data-act='setpw'>{icon('edit')}增加密码</button>"
        share_body = f"""<p class='muted'>拿到链接的人可以查看、复制和下载 txt，不能修改。{pw_info}</p>
<div class='linkbox' id='ntLink'>{html.escape(link)}</div><div class='edit-slot' id='ntPwSlot'></div>
<div class='acts' style='justify-content:flex-start;margin-top:8px'>
<button type='button' class='ghost sm copybtn' data-act='copy'>{COPY_ICON}复制链接</button>
<a class='btn ghost sm' href='/n/{token}' target='_blank' rel='noopener'>{icon('external')}打开</a>
{pw_btns}<button type='button' class='danger sm' data-act='unshare'>{icon('x')}关闭分享</button></div>"""
    else:
        share_body = ("<p class='muted'>还没有分享。开启后会生成一个只读链接，别人打开就能查看和下载 txt。</p>"
                      f"<button type='button' data-act='share'>{icon('open')}开启分享</button>")
    title = html.escape(note["title"] or "")
    content = html.escape(note["content"] or "")
    data = json.dumps({"id": nid, "ver": note["ver"], "link": link, "pw": pw or ""},
                      ensure_ascii=False).replace("<", "\\u003c")
    # textarea 开头的第一个换行会被浏览器吃掉：先补一个，正文以空行开头时才不会丢
    return page(_note_title(note), f"""<div class='note-grid'>
<section class='card'>
<div class='nt-top'><a class='btn ghost sm' href='/dash'>{icon('left')}返回控制台</a>
<span class='muted nt-stat ok-t' id='ntStat' role='status' aria-live='polite'>已保存</span></div>{owner}
<input id='ntTitle' class='nt-title' maxlength='100' placeholder='笔记标题（可选）' aria-label='笔记标题' value='{title}'>
<textarea id='ntBody' class='nt-body' maxlength='{NOTE_MAX_CHARS}' placeholder='在这里写点什么…停止输入后自动保存' aria-label='笔记内容' spellcheck='false'>
{content}</textarea>
<div class='nt-bar'><span class='muted' id='ntCount'></span><div class='acts'>
<button type='button' id='ntSave'>保存</button>
<button type='button' class='ghost' id='ntDl'>{icon('download')}下载 TXT</button>
<button type='button' class='danger' data-act='delete'>{icon('trash')}删除笔记</button></div></div></section>
<aside class='card note-side'><h2>🔗 分享笔记</h2>{share_body}</aside>
</div>
<script>var NOTE={data};
""" + TOAST_JS + NOTE_COPY_JS + NOTE_EDIT_JS + "</script>", "lg", "page-note")

def note_view_page(token, note):
    content = note["content"] or ""
    return page(_note_title(note), f"""<div class='card'><div class='hero'><div class='logo' aria-hidden='true'>📝</div>
<div style='min-width:0'><h1>{html.escape(_note_title(note))}</h1>
<div class='chips'><span class='chip'>共 <b>{len(content)}</b> 字</span>
<span class='chip'>更新于 <b>{htime(note['updated'])}</b></span></div></div></div>
<div class='acts' style='justify-content:flex-start;margin-top:14px'>
<a class='btn' href='/n/{token}/txt' download>{icon('download')}下载 TXT</a>
<button type='button' class='ghost copybtn' id='ntCopyAll'>{COPY_ICON}复制全文</button></div></div>
<div class='card'><pre class='nt-pre' id='ntText'>
{html.escape(content)}</pre></div>
<p class='foot'>只读分享：可以查看、复制和下载，不能修改。</p>
<script>""" + TOAST_JS + NOTE_COPY_JS + """
document.getElementById('ntCopyAll').onclick=function(){ntCopy(document.getElementById('ntText').textContent,this);};
</script>""", "md", "page-read")

# 所有文件响应（下载和除 PDF 外的在线查看）都带这个 CSP：即使文件内容是网页
# 或脚本，被浏览器打开时也只能在无来源的沙箱里，不能读写本站数据。
FILE_CSP = "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'"

# HTML 页面的安全头：禁止被别的网站用 iframe 嵌入（防点击劫持），禁止插件，
# 表单只能提交回本站。页面内联脚本较多，脚本来源不做限制。
PAGE_CSP = "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"

def content_disposition(kind, filename):
    """带中文文件名的 Content-Disposition。filename* 给现代浏览器；
    filename= 给老客户端一个 ASCII 兜底（非 ASCII 和引号换成 _）。"""
    fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\;' else "_"
                       for ch in filename) or "download"
    return "%s; filename=\"%s\"; filename*=UTF-8''%s" % (
        kind, fallback, quote(filename, safe=""))

def not_found():
    return page("不存在", "<div class='auth'><div class='card empty'><span class='big'>😅</span>"
                "<h1>链接不存在或已过期</h1><p class='muted'>请检查链接是否正确，或联系分享者。</p></div></div>", "sm")

def nodl_page():
    return page("已关闭下载", "<div class='auth'><div class='card empty'><span class='big'>🚫</span>"
                "<h1>分享者已关闭下载</h1><p class='muted'>这个分享的文件不能下载，请联系分享者。</p></div></div>", "sm")

def error_page():
    return page("出错", "<div class='auth'><div class='card empty'><span class='big'>😵</span>"
                "<h1>出错了</h1><p class='muted'>服务器处理请求时出错，请稍后重试。</p></div></div>", "sm")

# ---------------- HTTP 服务 ----------------
class Handler(BaseHTTPRequestHandler):
    server_version = "minishare/" + VERSION

    def version_string(self):
        # 响应头 Server 只报程序版本，不再附带 Python 版本号（不必要的信息泄露）
        return self.server_version
    protocol_version = "HTTP/1.1"

    def send_response(self, code, message=None):
        # 记录"这次请求的响应头已经开始发了"：之后再出错就不能再发一份
        # 错误响应（会被客户端当成上一个响应的正文），只能断开连接。
        self._resp_started = True
        super().send_response(code, message)

    def _error_after_headers(self):
        if getattr(self, "_resp_started", False):
            self.close_connection = True
            return True
        return False

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    def address_string(self):
        # 直接返回客户端 IP，不做反向 DNS 查询：
        # 默认的 address_string() 会查 PTR 记录，某些 IP 查不到时
        # 整个请求会卡在 send_response 之前，客户端一直收不到任何字节
        return self.client_address[0]

    # ---- 小工具 ----
    def _cookie(self):
        c = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                c[k.strip()] = v.strip()
        return c

    def _user(self):
        # 当前登录的账号：{"id","is_admin"}，未登录返回 None
        return session_user(self._cookie().get("sid"))

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        # 页面和接口都是动态内容；控制台页面里还有管理员能看的用户密码，
        # 不让浏览器或中间代理缓存。
        self.send_header("Cache-Control", "no-store")
        if ctype.startswith("text/html"):
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", PAGE_CSP)
            self.send_header("Referrer-Policy", "same-origin")
        if self.close_connection:
            # 出错路径（请求体没读完）会关连接：明确告诉客户端不要复用，
            # 否则它会把残留的请求体当成下一个请求的响应来读。
            self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "_head_only", False):
            return
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False),
                   "application/json; charset=utf-8")

    def _fail_close(self, obj, code):
        # 请求体没读完就报错（超大上传/超大表单）：必须关连接，否则残留的
        # 请求体会被当成同一 keep-alive 连接上的下一个 HTTP 请求来解析。
        self.close_connection = True
        return self._json(obj, code)

    def _close_if_body_pending(self):
        # 调用方不打算读请求体时用：如果客户端发了 body，
        # 关掉这个 keep-alive 连接，否则残留的 body 会被当成
        # 同一连接上的下一个 HTTP 请求来解析（实测曾因此返回 501）。
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return
        try:
            pending = int(self.headers.get("Content-Length") or 0) != 0
        except (TypeError, ValueError):
            pending = True
        if pending:
            self.close_connection = True

    def _framing_bad(self):
        """请求体分帧是否含糊：只接受单个纯数字的 Content-Length。
        之前 Transfer-Encoding: chunked 会被当成没有请求体（_form 读到 0 字节），
        或重复/非法的 Content-Length 只按第一个值读，剩下的字节留在 keep-alive
        连接里被当成下一个 HTTP 请求解析（请求走私/响应错位）。"""
        if self.headers.get("Transfer-Encoding") is not None:
            return True
        values = self.headers.get_all("Content-Length") or []
        if len(values) > 1:
            return True
        if values and not re.fullmatch(r"[0-9]{1,19}", values[0].strip()):
            return True
        return False

    def _discard_body(self, n):
        # 把已经声明的请求体读掉再回响应。不读的话，浏览器还在上传、
        # 服务端的响应又写不进填满的发送窗口，两边一起卡住。
        remain = n
        while remain > 0:
            try:
                data = self.rfile.read(min(65536, remain))
            except (TimeoutError, OSError):
                self.close_connection = True
                return
            if not data:
                self.close_connection = True
                return
            remain -= len(data)

    def _require_auth(self):
        # API 鉴权：通过返回账号字典；未登录回 401，
        # 且 body 没读时关连接（同 _close_if_body_pending 的道理）。
        user = self._user()
        if user:
            return user
        self._close_if_body_pending()
        self._json({"ok": False, "error": "未登录"}, 401)
        return None

    # ---- 登录限流（防暴力破解）----
    # 登录是"密码即账号"（无用户名），天然是暴力破解目标；而且每次尝试
    # 都要做 20 万轮 pbkdf2，不限流会被拿来烧 CPU。规则：同一 IP 10 分钟
    # 内密码错误超过 20 次，该 IP 的登录请求回 429；登录成功清零。
    # 分享提取密码用另一个计数（bucket="_share_fail"），规则相同但和登录互不影响：
    # 输错分享密码不会把同一 IP 的控制台登录也锁住。
    _LOGIN_FAIL_LIMIT = 20
    _LOGIN_FAIL_WINDOW = 600

    def _rate_key(self):
        return client_rate_key(self.client_address[0],
                               self.headers.get("CF-Connecting-IP"),
                               self.headers.get("X-Forwarded-For"))

    def _https_request(self):
        # 只有可信反代可以声明这次访问是 https。页面直接用 http://IP 打开时不设 Secure。
        if not trusted_proxy(self.client_address[0]):
            return False
        visitor = self.headers.get("CF-Visitor") or ""
        if re.search(r'"scheme"\s*:\s*"https"', visitor, re.I):
            return True
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        return proto == "https"

    def _link_base(self):
        return resolve_link_base(self.client_address[0], self.headers.get("Host"),
                                 self.headers, PORT)

    def _login_allowed(self, bucket="_login_fail"):
        ip = self._rate_key()
        now = time.time()
        with self.server._login_lock:
            fails = getattr(self.server, bucket)
            # 顺手清理过期记录，dict 不会无限增长
            for k in [k for k, ts in fails.items()
                      if not ts or now - ts[-1] >= self._LOGIN_FAIL_WINDOW]:
                del fails[k]
            ts = [t for t in fails.get(ip, [])
                  if now - t < self._LOGIN_FAIL_WINDOW]
            fails[ip] = ts
            return len(ts) < self._LOGIN_FAIL_LIMIT

    def _login_failed(self, bucket="_login_fail"):
        ip = self._rate_key()
        with self.server._login_lock:
            getattr(self.server, bucket).setdefault(ip, []).append(time.time())

    def _login_ok(self):
        ip = self._rate_key()
        with self.server._login_lock:
            self.server._login_fail.pop(ip, None)

    def _ext_auth(self):
        """同机程序接口的鉴权。失败时已经回了响应，返回 False。
        和登录共用失败计数：连错太多次先拒 10 分钟。"""
        if not self._login_allowed():
            self._close_if_body_pending()
            self._json({"ok": False, "error": "错误太多次，10 分钟后再试"}, 429)
            return False
        key = ext_key()
        got = (self.headers.get("Authorization") or "").strip()
        if got.lower().startswith("bearer "):
            got = got[7:].strip()
        else:
            got = ""
        if key and got and hmac.compare_digest(got.encode(), key.encode()):
            return True
        self._login_failed()
        self._close_if_body_pending()
        self._json({"ok": False, "error": "密钥不对"}, 401)
        return False

    def _ext_upload(self):
        """POST /api/ext/upload?share=<分享ID>&name=<文件名>，请求体就是文件本身。
        必须带 Content-Length。先写临时文件，收齐后再入库。"""
        if not self._ext_auth():
            return
        try:
            q = parse_qs(urlparse(self.path).query, max_num_fields=10)
        except TypeError:
            q = parse_qs(urlparse(self.path).query)
        except ValueError:
            self._close_if_body_pending()
            return self._json({"ok": False, "error": "参数错误"}, 400)
        sid = (q.get("share") or [""])[0]
        name = _clean_filename((q.get("name") or [""])[0])
        try:
            n = int(self.headers.get("Content-Length") or "-1")
        except (TypeError, ValueError):
            n = -1
        if n < 0:
            self.close_connection = True
            return self._json({"ok": False, "error": "缺少 Content-Length"}, 411)
        if not self._valid_share(sid, "send"):
            self._close_if_body_pending()
            return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
        if n > upload_limit()[0]:
            return self._fail_close({"ok": False, "error": too_large_msg()}, 413)
        # ext_ 开头的临时文件：进程中途崩溃留下的，启动时 _sweep_startup_files 会清掉
        tmp = os.path.join(FILES_DIR, "ext_" + secrets.token_hex(16))
        try:
            with open(tmp, "wb") as out:
                remain = n
                while remain > 0:
                    data = self.rfile.read(min(1024 * 1024, remain))
                    if not data:
                        raise BadUpload("truncated")
                    out.write(data)
                    remain -= len(data)
        except (BadUpload, TimeoutError, socket.timeout, ConnectionError) as e:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            if isinstance(e, BadUpload):
                return self._fail_close({"ok": False, "error": "文件没传完整"}, 400)
            self.close_connection = True
            return
        except OSError as oe:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            if oe.errno == errno.ENOSPC:
                return self._fail_close({"ok": False, "error": "服务器磁盘空间不足"}, 507)
            raise
        # 传的过程中分享可能被删或过期：收齐后再查一次
        share = self._valid_share(sid, "send")
        stored = secrets.token_hex(16)
        try:
            if not share:
                raise LookupError
            os.rename(tmp, os.path.join(FILES_DIR, stored))
            tmp = None
            with db() as c:
                cur = c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                                " VALUES(?,?,?,?,?,?)",
                                (sid, name, stored, n, int(time.time()), share["owner_id"]))
                fid = cur.lastrowid
        except LookupError:
            os.unlink(tmp)
            return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
        except Exception:
            for path in (tmp, os.path.join(FILES_DIR, stored)):
                try:
                    if path:
                        os.unlink(path)
                except OSError:
                    pass
            raise
        self.log_message("ext upload %s -> %s (%d bytes)", name, sid, n)
        return self._json({"ok": True, "file_id": fid, "share": sid,
                           "title": share["title"] or "", "name": name})

    def _require_admin(self):
        # 仅管理员：通过返回账号字典，否则 401/403
        user = self._require_auth()
        if not user:
            return None
        if not user["is_admin"]:
            # 管理员接口的请求体还没读（如 /api/del_files 的表单）：
            # 关连接，防残留 body 污染同一 keep-alive 连接上的下一个请求。
            self._close_if_body_pending()
            self._json({"ok": False, "error": "需要管理员权限"}, 403)
            return None
        return user

    def _redirect(self, loc):
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _set_sid(self, tok):
        secure = "; Secure" if self._https_request() else ""
        self.send_response(302)
        self.send_header("Set-Cookie",
                         f"sid={tok}; HttpOnly; Path=/; SameSite=Lax; "
                         f"Max-Age={SESSION_DAYS * 86400}{secure}")
        self.send_header("Location", "/dash")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _clear_sid(self):
        tok = self._cookie().get("sid")
        if tok:
            drop_session(tok)
        secure = "; Secure" if self._https_request() else ""
        self.send_response(302)
        self.send_header("Set-Cookie", f"sid=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{secure}")
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _form(self, limit=1_000_000):
        # limit：表单最大字节数，笔记保存用 NOTE_FORM_MAX，其余默认 1MB
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            # Content-Length 填了垃圾值：之前 int() 直接抛 ValueError，
            # 走通用 except 变成 500；畸形请求应 400。
            raise BadUpload("bad content length")
        if n < 0 or n > limit:
            raise BadUpload("form too large")
        buf = bytearray()
        remain = n
        while remain > 0:
            try:
                chunk = self.rfile.read(min(CHUNK, remain))
            except (TimeoutError, socket.timeout):
                raise BadUpload("truncated form")
            if not chunk:
                raise BadUpload("truncated form")
            buf += chunk
            remain -= len(chunk)
        raw = bytes(buf)
        try:
            d = parse_qs(raw.decode("utf-8", "replace"),
                         max_num_fields=_MAX_FORM_FIELDS)
        except TypeError:
            # Python < 3.10.7 没有 max_num_fields 参数：退回不限
            d = parse_qs(raw.decode("utf-8", "replace"))
        except ValueError:
            # 字段数超过上限（碎字段 DoS）：畸形请求应 400
            raise BadUpload("too many fields")
        return {k: v[0] for k, v in d.items()}

    def _multipart(self, cap=None):
        ctype = self.headers.get("Content-Type", "")
        m = re.search(r"boundary=([^;]+)", ctype)
        if not m:
            raise BadUpload("no boundary")
        try:
            boundary = m.group(1).strip().strip('"').encode("latin1")
        except UnicodeEncodeError:
            raise BadUpload("bad boundary")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            # 同 _form：垃圾 Content-Length 应 400 而不是 500
            raise BadUpload("bad content length")
        if n <= 0:
            raise BadUpload("empty body" if n == 0 else "bad content length")
        # 注：BaseHTTPRequestHandler 在收到 Expect: 100-continue 时已自动
        # 回过 100，这里不再手动发，避免重复的 interim 响应。
        # 实际生效的上限默认是 min(配置上限, 磁盘剩余空间)，与接收页面上
        # 显示给对方的数字一致：超过剩余空间的上传直接 413 拒绝，
        # 而不是让对方传一半才遇到 500。
        # /api/receive（只创建接收链接、不收文件）传 cap=MAX_UPLOAD：
        # 建链接这个动作本身不占磁盘，不该被磁盘剩余空间卡住。
        limit = cap if cap is not None else upload_limit()[0]
        return parse_multipart(self.rfile, n, boundary, limit)

    # ---- 分片上传 ----
    def _chunk_state(self):
        st = getattr(self.server, "_chunk", None)
        if st is None:
            # 防御：极少数情况下 Handler 没走 Server.__init__
            # （比如单测直接调方法），现场补一个。
            self.server._chunk = {}
            self.server._chunk_lock = threading.Lock()
            st = self.server._chunk
        return st, self.server._chunk_lock

    def _chunk_book(self):
        st, lock = self._chunk_state()
        done = getattr(self.server, "_chunk_done", None)
        if done is None:
            # 已经成功落盘的 token。完成请求的响应如果在路上丢了，
            # 客户端会再叫一次 chunk_done；没有这份记录就会被当成
            # “上传不完整”，文件其实已经在了。
            self.server._chunk_done = {}
            done = self.server._chunk_done
        return st, lock, done

    def _chunk_sweep(self, now):
        # 清理过期没传完的会话与其临时文件。正在落盘的会话先留着，
        # 避免和 chunk_done 同时删掉临时文件。
        st, lock, done = self._chunk_book()
        with lock:
            dead = [t for t, e in st.items()
                    if e["expires"] <= now and not e.get("finishing")]
            for t in dead:
                e = st.pop(t)
                try:
                    os.unlink(e["tmp"])
                except OSError:
                    pass
            for t in [t for t, exp in done.items() if exp <= now]:
                done.pop(t, None)

    def _chunk_done_begin(self, token):
        """返回 (state, extra)。
        dup：这份上传已经成功落盘，再叫一次直接当成功。
        busy：另一个请求正在落盘，让客户端等一下再试。
        bad：会话不存在或没收齐；extra 是要删的临时文件路径或 None。
        go：可以落盘；extra 是会话本身，并且已经标成 finishing。
        """
        st, lock, done = self._chunk_book()
        now = time.time()
        with lock:
            for t in [t for t, exp in done.items() if exp <= now]:
                done.pop(t, None)
            if done.get(token, 0) > now:
                return "dup", None
            e = st.get(token)
            if e is None:
                return "bad", None
            if e.get("finishing"):
                return "busy", None
            if e["expires"] <= now or e["recvd"] != e["size"]:
                st.pop(token, None)
                return "bad", e["tmp"]
            e["finishing"] = True
            return "go", e

    def _chunk_done_abort(self, token, unlink):
        st, lock, _done = self._chunk_book()
        with lock:
            e = st.pop(token, None)
        if unlink and e is not None:
            try:
                os.unlink(e["tmp"])
            except OSError:
                pass

    def _chunk_done_commit(self, token):
        st, lock, done = self._chunk_book()
        with lock:
            st.pop(token, None)
            # 留 10 分钟给丢了响应的客户端重放完成请求。
            done[token] = time.time() + 600

    def _discard_uploads(self, files):
        for fo in files:
            try:
                os.unlink(os.path.join(FILES_DIR, fo["stored"]))
            except OSError:
                pass

    def _chunk_finalize(self, e, token):
        # 分片收齐后落盘入库：与普通上传走同样的 files 表结构。
        # 传的过程中分享可能过期/被删：这时文件不能入库，删临时文件。
        # 成功后先记下 token 再写响应：响应在路上丢了，重放也能认出是同一次。
        want = "send" if e["kind"] == "add" else "receive"
        share = self._valid_share(e["sid"], want)
        if not share:
            self._chunk_done_abort(token, True)
            return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
        stored = secrets.token_hex(16)
        try:
            os.rename(e["tmp"], os.path.join(FILES_DIR, stored))
        except OSError:
            self._chunk_done_abort(token, True)
            return self._json({"ok": False, "error": "保存失败，请重新上传"}, 500)
        now = int(time.time())
        try:
            with db() as c:
                c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                          " VALUES(?,?,?,?,?,?)",
                          (e["sid"], e["filename"], stored, e["size"], now,
                           share["owner_id"]))
        except Exception:
            try:
                os.unlink(os.path.join(FILES_DIR, stored))
            except OSError:
                pass
            self._chunk_done_abort(token, False)
            raise
        self._chunk_done_commit(token)
        return self._json({"ok": True})

    def _parse_range(self, size):
        """解析 Range 头。返回 (start, end, status)：
        status 200 表示忽略 Range 返回整个文件（没有 Range、格式不对、多段 Range
        都按 RFC 9110 允许的方式忽略），206 表示分段，416 表示范围超出文件。"""
        rh = (self.headers.get("Range") or "").strip()
        if not rh:
            return 0, size - 1, 200
        # 数字位数限制：超长数字 int() 会抛 ValueError（Python 的位数上限），
        # 之前直接 500。18 位足够表示任何真实文件大小。
        m = re.fullmatch(r"bytes=(\d{0,18})-(\d{0,18})", rh)
        if not m or (not m.group(1) and not m.group(2)):
            return 0, size - 1, 200
        if m.group(1):
            start = int(m.group(1))
            if m.group(2) and int(m.group(2)) < start:
                return 0, size - 1, 200  # 语法无效（尾在头前面）：忽略
            end = int(m.group(2)) if m.group(2) else size - 1
        else:
            # bytes=-N：文件最后 N 字节
            start = max(size - int(m.group(2)), 0)
            end = size - 1
            if int(m.group(2)) == 0:
                start = size
        end = min(end, size - 1)
        if start >= size:
            return start, end, 416
        return start, end, 206

    def _if_range_ok(self, etag, mtime):
        """If-Range（RFC 9110 13.1.5）：客户端拿着旧的 ETag/Last-Modified 续传时，
        文件没变才按 Range 回 206，否则回 200 整个文件，防止把新旧两份拼在一起。"""
        v = (self.headers.get("If-Range") or "").strip()
        if not v:
            return True
        if v.startswith('"') or v.startswith("W/"):
            return v == etag  # 只认强校验器
        try:
            return int(parsedate_to_datetime(v).timestamp()) == int(mtime)
        except (TypeError, ValueError, IndexError, OverflowError):
            return False

    def _not_modified(self, etag):
        inm = self.headers.get("If-None-Match")
        if not inm:
            return False
        tags = [t.strip() for t in inm.split(",")]
        return "*" in tags or etag in tags or ("W/" + etag) in tags

    def _stream_file(self, path, filename, ctype, disposition, extra_headers=()):
        st = os.stat(path)
        size = st.st_size
        # 校验器：存储文件名是随机的、内容写入后不再改，大小+mtime 足够唯一。
        # Safari/iOS 的媒体加载器会用它们做 If-Range 续传和缓存复用。
        etag = '"%x-%x"' % (size, st.st_mtime_ns)
        last_mod = formatdate(st.st_mtime, usegmt=True)
        common = [("ETag", etag), ("Last-Modified", last_mod),
                  # 可以存但每次用前都要回源确认：分享删除/过期后不会继续从缓存里看到
                  ("Cache-Control", "private, no-cache"),
                  ("Accept-Ranges", "bytes"),
                  ("X-Content-Type-Options", "nosniff")]
        if self._not_modified(etag) and not self.headers.get("Range"):
            self.send_response(304)
            for k, v in common:
                self.send_header(k, v)
            self.end_headers()
            return
        start, end, status = self._parse_range(size)
        if status != 200 and not self._if_range_ok(etag, st.st_mtime):
            start, end, status = 0, size - 1, 200
        if status == 416:
            self.send_response(416)
            self.send_header("Content-Range", "bytes */%d" % size)
            self.send_header("Content-Length", "0")
            for k, v in common:
                self.send_header(k, v)
            self.end_headers()
            return
        length = end - start + 1 if size else 0
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        # 下载也支持 Range：大文件下载中断后浏览器/下载工具可以续传
        if status == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        self.send_header("Content-Disposition", content_disposition(disposition, filename))
        # X-Content-Type-Options: nosniff 在 common 里：浏览器只能按声明的类型处理
        for k, v in common:
            self.send_header(k, v)
        for k, v in extra_headers:
            self.send_header(k, v)
        self.end_headers()
        if getattr(self, "_head_only", False):
            return
        if length <= 0:
            return
        # 零拷贝发送：Linux 上 socket.sendfile 走内核 sendfile(2)，文件页缓存
        # 直接进套接字发送队列，不再「读进 Python 字节串再 sendall」每 64KB
        # 拷两次、进一次解释器。没有 sendfile 的平台由 Python 自动退回普通
        # send 循环。Range 请求只送 [start, start+length) 这一段。
        with open(path, "rb", buffering=0) as f:
            try:
                sent = self.connection.sendfile(f, start, length)
            except (OSError, ValueError):
                # 客户端提前关了（比如只预读了视频开头），或者长时间不读
                # （iOS 暂停播放时会停着连接不读，120 秒后发送超时）。
                # 响应头和部分正文已经发出：这时绝不能再回 500 页面——之前
                # 超时异常落到 do_GET 的通用 except，把 "HTTP/1.1 500" 和
                # 错误页 HTML 接着写进了视频数据流里。直接关连接，
                # 播放器会用新的 Range 请求从断点接着取。
                self.close_connection = True
                return
            if sent != length:
                # 文件中途变短（被删/被截断）：已声明的 Content-Length 发不满，
                # 只能断开连接，让客户端知道这次响应不完整。
                self.close_connection = True

    def _send_file(self, path, filename):
        ctype = guess_type(filename)
        # 下载的文件即使被人直接在地址栏打开（或浏览器无视 attachment），
        # sandbox 也让里面的脚本不能以本站身份运行。
        return self._stream_file(path, filename, ctype, "attachment",
                                 (("Content-Security-Policy", FILE_CSP),))

    def _send_file_inline(self, path, filename, allow_download=True):
        """在线查看：Content-Disposition: inline + 支持 Range 分片（视频拖进度条需要）。
        能否内联只看扩展名白名单（_view_kind），不看猜出来的 MIME 前缀：
        之前 image/svg+xml 以 image/ 开头也被内联，SVG 里的脚本能在本站域名下执行。"""
        kind = _view_kind(filename)
        if not allow_download and (not kind or (
                kind in ("img", "vid", "aud") and
                guess_type(filename).split("/")[0] not in ("image", "video", "audio"))):
            return self._send(403, nodl_page())
        if not kind:
            # 不在白名单：不内联，退回普通下载（防 MIME 混淆）
            return self._send_file(path, filename)
        extra = (("Content-Security-Policy", FILE_CSP),)
        if kind == "pdf":
            # Chrome 的 PDF 阅读器在 sandbox 里会被拦截，PDF 不加 sandbox；
            # PDF 里的脚本只在阅读器自己的沙箱里运行，碰不到本站页面。
            ctype, extra = "application/pdf", ()
        elif kind == "txt":
            # 文本预览一律按 text/plain 返回，浏览器只会当纯文本显示。
            ctype = "text/plain; charset=utf-8" if _looks_utf8(path) else "text/plain"
        else:
            ctype = guess_type(filename)
            if ctype.split("/")[0] not in ("image", "video", "audio"):
                return self._send_file(path, filename)
            # 白名单里的位图/音视频本身不能执行脚本，不加 sandbox：sandbox 会让
            # 浏览器的媒体页变成无来源，"新窗口打开"的视频就加载不出来了。
            extra = ()
        return self._stream_file(path, filename, ctype, "inline", extra)

    def _send_txt(self, title, content):
        # 笔记下载：总是作为附件，带和文件下载相同的沙箱 CSP
        body = note_txt_bytes(content)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", content_disposition("attachment", note_txt_name(title)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", FILE_CSP)
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _note_locked(self, note):
        # 有密码的笔记分享：作者/管理员直接看；访客要带上输对密码后的 cookie
        if not note["share_pw"]:
            return False
        user = self._user()
        if user and can_manage_note(user, note):
            return False
        tok = self._cookie().get("np_" + note["share_token"], "")
        return not hmac.compare_digest(tok.encode("utf-8", "replace"),
                                       note_unlock_token(note["share_token"], note["share_pw"]).encode())

    def _valid_share(self, sid, want_type=None):
        s = get_share(sid)
        if not s:
            return None
        if is_expired(s):
            delete_share(sid)
            return None
        if want_type and s["type"] != want_type:
            return None
        return s

    def _share_nodl(self, s):
        # 关闭下载的分享：访客不能下载；分享者本人/管理员不受限制
        if not share_nodl(s):
            return False
        user = self._user()
        return not (user and can_manage_share(user, s))

    def _share_locked(self, s):
        # 有密码的发送分享：分享者本人/管理员直接看；访客要带上输对密码后的 cookie
        if s["type"] != "send" or not s["pw"]:
            return False
        user = self._user()
        if user and can_manage_share(user, s):
            return False
        # 按字节比较：compare_digest 遇到非 ASCII 的 str 会抛 TypeError（伪造的 cookie 会变成 500）
        tok = self._cookie().get("sp_" + s["id"], "")
        return not hmac.compare_digest(tok.encode("utf-8", "replace"),
                                       share_unlock_token(s["id"], s["pw"]).encode())

    def do_HEAD(self):
        # 原来没有 HEAD，Cloudflare 和浏览器探活会拿到 501。
        self._head_only = True
        try:
            self.do_GET()
        finally:
            self._head_only = False

    # ---- GET ----
    def do_GET(self):
        self._resp_started = False
        try:
            if self._framing_bad():
                return self._fail_close({"ok": False, "error": "请求格式无效"}, 400)
            # 本应用的 GET 接口都不读请求体：带 body 的 GET 直接标记关连接，
            # 否则残留 body 会污染同一 keep-alive 连接上的下一个请求。
            self._close_if_body_pending()
            p = urlparse(self.path).path
            if p == "/healthz":
                # Check SQLite too: a listening socket alone does not mean the app works.
                with db() as c:
                    c.execute("SELECT 1")
                return self._json({"service": "minishare", "ok": True})
            if p == "/api/ext/shares":
                if not self._ext_auth():
                    return
                try:
                    q = parse_qs(urlparse(self.path).query, max_num_fields=10)
                except TypeError:
                    q = parse_qs(urlparse(self.path).query)
                except ValueError:
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                shares = ext_list_shares()
                if (q.get("fmt") or [""])[0] == "tsv":
                    # 纯文本格式：一行一个分享，字段用 Tab 隔开。给没有 JSON 模块的
                    # 程序用（比如只装了 perl-base 的 Debian 上的 ytdlp-web）。
                    def cell(v):
                        return re.sub(r"[\t\r\n]+", " ", str(v))
                    lines = ["\t".join(cell(s[k]) for k in
                                       ("id", "files", "size", "expires", "owner", "title"))
                             for s in shares]
                    return self._send(200, "".join(l + "\n" for l in lines),
                                      "text/plain; charset=utf-8")
                return self._json({"ok": True, "shares": shares})
            if not has_users():
                if p in ("/", "/setup"):
                    return self._send(200, setup_page())
                return self._redirect("/")
            if p == "/":
                return self._redirect("/dash" if self._user() else "/login")
            if p == "/login":
                if self._user():
                    return self._redirect("/dash")
                return self._send(200, login_page())
            if p == "/logout":
                return self._clear_sid()
            if p == "/dash":
                user = self._user()
                if not user:
                    return self._redirect("/login")
                # 已过期的分享不列出来（每小时会被清理线程删掉，
                # 在删掉之前访问链接已经是 404，这里保持一致）。
                # 管理员看全部分享，普通用户只看自己的。
                with db() as c:
                    if user["is_admin"]:
                        shares = c.execute(
                            "SELECT * FROM shares WHERE expires=0 OR expires>?"
                            " ORDER BY created DESC",
                            (int(time.time()),)).fetchall()
                    else:
                        shares = c.execute(
                            "SELECT * FROM shares WHERE owner_id=?"
                            " AND (expires=0 OR expires>?)"
                            " ORDER BY created DESC",
                            (user["id"], int(time.time()))).fetchall()
                return self._send(200, dash_page(shares, user, self._link_base()))

            m = re.fullmatch(r"/dl/(\d{1,18})", p)
            if m:
                # 控制台下载必须与文件列表使用同一归属规则；普通用户不能
                # 猜测递增的文件 ID 下载其他账号（包括已删链接的文件）。
                user = self._user()
                if not user:
                    return self._redirect("/login")
                with db() as c:
                    f = c.execute("SELECT f.*, s.expires FROM files f"
                                  " LEFT JOIN shares s ON s.id=f.share_id"
                                  " WHERE f.id=?",
                                  (int(m.group(1)),)).fetchone()
                if not f or (not user["is_admin"] and
                             f["owner_id"] != user["id"]):
                    return self._send(404, not_found())
                if f["expires"] and f["expires"] < time.time():
                    # 所属分享已过期（清理线程每小时才跑一轮）：跟控制台
                    # "全部文件"隐藏过期分享保持一致，这里也 404，同时把
                    # 过期分享删掉。分享已删的孤儿文件 expires 为 NULL，
                    # 不受影响，照样能下。
                    delete_share(f["share_id"])
                    return self._send(404, not_found())
                path = os.path.join(FILES_DIR, f["stored"])
                if not os.path.isfile(path):
                    return self._send(404, not_found())
                return self._send_file(path, f["filename"])

            m = re.fullmatch(r"/s/([A-Za-z0-9_\-]{1,16})", p)
            if m:
                sid = m.group(1)
                s = self._valid_share(sid)
                if not s:
                    return self._send(404, not_found())
                if s["type"] == "receive":
                    return self._redirect(f"/r/{sid}")
                if self._share_locked(s):
                    return self._send(200, share_lock_page(sid))
                return self._send(200, share_page(sid, s, share_files(sid),
                                                  self._user()))

            m = re.fullmatch(r"/s/([A-Za-z0-9_\-]{1,16})/f/(\d{1,18})", p)
            if m:
                sid, fid = m.group(1), int(m.group(2))
                s = self._valid_share(sid, "send")
                if not s:
                    return self._send(404, not_found())
                if self._share_locked(s):
                    return self._redirect(f"/s/{sid}")
                with db() as c:
                    f = c.execute(
                        "SELECT * FROM files WHERE id=? AND share_id=?",
                        (fid, sid)).fetchone()
                if not f:
                    return self._send(404, not_found())
                if self._share_nodl(s):
                    return self._send(403, nodl_page())
                path = os.path.join(FILES_DIR, f["stored"])
                if not os.path.isfile(path):
                    return self._send(404, not_found())
                return self._send_file(path, f["filename"])

            m = re.fullmatch(r"/s/([A-Za-z0-9_\-]{1,16})/v/(\d{1,18})", p)
            if m:
                # 在线查看：图片直接显示，视频用 <video> 播放
                sid, fid = m.group(1), int(m.group(2))
                s = self._valid_share(sid, "send")
                if not s:
                    return self._send(404, not_found())
                if self._share_locked(s):
                    return self._redirect(f"/s/{sid}")
                with db() as c:
                    f = c.execute(
                        "SELECT * FROM files WHERE id=? AND share_id=?",
                        (fid, sid)).fetchone()
                if not f:
                    return self._send(404, not_found())
                path = os.path.join(FILES_DIR, f["stored"])
                if not os.path.isfile(path):
                    return self._send(404, not_found())
                if self._share_nodl(s):
                    # 不能内联的格式会退回成附件下载，关闭下载时直接拒绝
                    return self._send_file_inline(path, f["filename"], allow_download=False)
                return self._send_file_inline(path, f["filename"])

            m = re.fullmatch(r"/note/(\d{1,18})(/txt)?", p)
            if m:
                # 笔记编辑页 / 作者下载：只有作者和管理员能打开
                user = self._user()
                if not user:
                    return self._redirect("/login")
                note = get_note(int(m.group(1)))
                if not note or not can_manage_note(user, note):
                    return self._send(404, not_found())
                if m.group(2):
                    return self._send_txt(note["title"], note["content"])
                return self._send(200, note_editor_page(note, user, self._link_base()))

            m = re.fullmatch(r"/n/([A-Za-z0-9_\-]{1,32})(/txt)?", p)
            if m:
                # 笔记只读分享页 / 访客下载 txt
                token = m.group(1)
                note = note_by_token(token)
                if not note:
                    return self._send(404, not_found())
                if self._note_locked(note):
                    if m.group(2):
                        return self._redirect(f"/n/{token}")
                    return self._send(200, share_lock_page(token, action=f"/n/{token}/unlock", note=True))
                if m.group(2):
                    return self._send_txt(note["title"], note["content"])
                return self._send(200, note_view_page(token, note))

            m = re.fullmatch(r"/r/([A-Za-z0-9_\-]{1,16})", p)
            if m:
                sid = m.group(1)
                s = self._valid_share(sid)
                if not s:
                    return self._send(404, not_found())
                if s["type"] == "send":
                    return self._redirect(f"/s/{sid}")
                return self._send(200, receive_page(sid, s))

            return self._send(404, not_found())
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            self.log_message("GET %s error: %s", self.path, e)
            # 出错时请求体不一定读完了，关连接防污染同一连接的下一个请求
            self.close_connection = True
            if self._error_after_headers():
                return
            try:
                self._send(500, error_page())
            except Exception:
                pass

    def _cross_site_post(self):
        """浏览器发来的跨站 POST（CSRF）。SameSite=Lax 挡不住同站的其他子域名，
        也挡不住不支持 SameSite 的老浏览器，这里再按浏览器自带的来源头判断一次。
        没有这些头的请求（curl、脚本）不是浏览器 CSRF，照常处理。"""
        site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if site:
            return site not in ("same-origin", "none")
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return False
        if origin == "null":
            return True
        try:
            netloc = urlparse(origin).netloc.lower()
        except ValueError:
            return True
        hosts = {(self.headers.get("Host") or "").strip().lower()}
        if trusted_proxy(self.client_address[0]):
            # 反代改写了 Host 时，以反代转来的原始域名为准
            hosts.add((self.headers.get("X-Forwarded-Host") or "").split(",")[0].strip().lower())
        return netloc not in hosts

    # ---- POST ----
    def do_POST(self):
        self._resp_started = False
        try:
            if self._framing_bad():
                return self._fail_close({"ok": False, "error": "请求格式无效"}, 400)
            p = urlparse(self.path).path
            if self._cross_site_post():
                self._close_if_body_pending()
                return self._json({"ok": False, "error": "拒绝跨站请求，请在本站页面操作"}, 403)
            if p == "/api/ext/upload":
                return self._ext_upload()
            if p == "/setup" and not has_users():
                f = self._form()
                pw1, pw2 = f.get("pw1", ""), f.get("pw2", "")
                if len(pw1) < 4:
                    return self._send(200, setup_page("密码至少 4 位"))
                if pw1 != pw2:
                    return self._send(200, setup_page("两次输入不一致"))
                try:
                    admin = create_initial_admin(pw1, f.get("setup_code", ""))
                except ValueError as e:
                    return self._send(403, setup_page(str(e)))
                if admin is None:
                    return self._redirect("/login")
                return self._set_sid(new_session(admin["id"]))

            if p == "/login" and has_users():
                f = self._form()
                if not self._login_allowed():
                    # body 已经由 _form() 读完，直接回登录页（带 429 状态），
                    # 不用关连接
                    return self._send(429, login_page("密码试错太多次，10 分钟后再试"))
                user = find_user_by_pw(f.get("pw", ""))
                if user:
                    self._login_ok()
                    return self._set_sid(new_session(user["id"]))
                self._login_failed()
                return self._send(200, login_page("密码错误"))

            if p == "/logout":
                # 退出链接是 GET，一般没 body；但有人 POST 带 body 时也要
                # 关连接，防残留污染同一 keep-alive 连接上的下一个请求。
                self._close_if_body_pending()
                return self._clear_sid()

            m = re.fullmatch(r"/s/([A-Za-z0-9_\-]{1,16})/unlock", p)
            if m:
                # 访客输入分享密码。按 IP 限制试错次数防止爆破 4 位密码，计数和登录分开。
                # 输对不清零：否则知道某个分享密码的人可以靠反复输对来重置次数，继续猜别的分享
                sid = m.group(1)
                f = self._form()
                s = self._valid_share(sid, "send")
                if not s:
                    return self._send(404, not_found())
                if not s["pw"]:
                    return self._redirect(f"/s/{sid}")
                if not self._login_allowed("_share_fail"):
                    return self._send(429, share_lock_page(sid, "密码试错太多次，10 分钟后再试"))
                given = (f.get("pw", "") or "").strip().lower()
                if not hmac.compare_digest(given.encode("utf-8", "replace"), s["pw"].encode()):
                    self._login_failed("_share_fail")
                    return self._send(200, share_lock_page(sid, "密码错误"))
                secure = "; Secure" if self._https_request() else ""
                self.send_response(302)
                self.send_header("Set-Cookie",
                                 f"sp_{sid}={share_unlock_token(sid, s['pw'])}; HttpOnly; "
                                 f"Path=/s/{sid}; SameSite=Lax; Max-Age={SESSION_DAYS * 86400}{secure}")
                self.send_header("Location", f"/s/{sid}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            m = re.fullmatch(r"/s/([A-Za-z0-9_\-]{1,16})/add", p)
            if m:
                # 给已创建的分享追加文件：本人或管理员才能操作
                user = self._require_auth()
                if not user:
                    return
                sid = m.group(1)
                s = self._valid_share(sid, "send")
                if not s:
                    # 请求体还没读：关连接，防残留 body 污染同一 keep-alive
                    # 连接上的下一个请求（同 /r/<sid>/upload 的 404 路径）。
                    self._close_if_body_pending()
                    return self._json({"ok": False, "error": "分享不存在"}, 404)
                if not can_manage_share(user, s):
                    self._close_if_body_pending()
                    return self._json({"ok": False, "error": "只能操作自己的分享"}, 403)
                try:
                    _, files = self._multipart()
                except UploadTooLarge:
                    return self._fail_close({"ok": False, "error": too_large_msg()}, 413)
                except BadUpload as e:
                    return self._fail_close({"ok": False, "error": f"上传解析失败: {e}"}, 400)
                except OSError as oe:
                    if oe.errno == errno.ENOSPC:
                        # 写盘中途磁盘满：parse_multipart 已清理已落盘的临时文件。
                        # 请求体没读完，关连接防污染（同 UploadTooLarge 路径）。
                        return self._fail_close(
                            {"ok": False, "error": "服务器磁盘空间不足，上传失败"}, 507)
                    raise
                if not files:
                    return self._json({"ok": False, "error": "没有收到文件"}, 400)
                # 传的过程中分享可能被取消或过期（大文件要传很久）：和分片上传
                # 一样，入库前再查一次，否则文件会挂到已失效的分享上。
                if not self._valid_share(sid, "send"):
                    self._discard_uploads(files)
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                now = int(time.time())
                try:
                    with db() as c:
                        for fo in files:
                            c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                                      " VALUES(?,?,?,?,?,?)",
                                      (sid, fo["filename"], fo["stored"], fo["size"], now,
                                       s["owner_id"]))
                except Exception:
                    for fo in files:
                        try:
                            os.unlink(os.path.join(FILES_DIR, fo["stored"]))
                        except OSError:
                            pass
                    raise
                return self._json({"ok": True, "count": len(files)})

            if p == "/api/share_file_del":
                # 删除分享里的单个文件：本人或管理员才能操作
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("sid", "")
                fid = f.get("id", "")
                if not re.fullmatch(r"[0-9]{1,18}", fid or ""):
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                s = self._valid_share(sid)
                if not s:
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                if not can_manage_share(user, s):
                    return self._json({"ok": False, "error": "只能操作自己的分享"}, 403)
                with db() as c:
                    row = c.execute("SELECT id FROM files WHERE id=? AND share_id=?",
                                    (int(fid), sid)).fetchone()
                if not row:
                    return self._json({"ok": False, "error": "文件不存在"}, 404)
                delete_files([int(fid)])
                return self._json({"ok": True})

            if p == "/api/share_file_order":
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid, fid = f.get("sid", ""), f.get("id", "")
                if (not re.fullmatch(r"[A-Za-z0-9_\-]{1,16}", sid) or
                        not re.fullmatch(r"[0-9]{1,19}", fid) or
                        int(fid) > 9223372036854775807):
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                try:
                    arrange_share_file(sid, int(fid), f.get("action", ""), user)
                except PermissionError as e:
                    return self._json({"ok": False, "error": str(e)}, 403)
                except LookupError as e:
                    return self._json({"ok": False, "error": str(e)}, 404)
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)
                return self._json({"ok": True})

            if p == "/api/file_rename":
                # 改文件名（扩展名不变）。带 sid 是分享页（分享者或管理员），
                # 不带是"全部文件"（管理员或文件所有者）。
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid, fid = f.get("sid", ""), f.get("id", "")
                if ((sid and not re.fullmatch(r"[A-Za-z0-9_\-]{1,16}", sid)) or
                        not re.fullmatch(r"[0-9]{1,18}", fid)):
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                try:
                    name = rename_file(int(fid), f.get("name", ""), user, sid or None)
                except PermissionError as e:
                    return self._json({"ok": False, "error": str(e)}, 403)
                except LookupError as e:
                    return self._json({"ok": False, "error": str(e)}, 404)
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)
                return self._json({"ok": True, "filename": name})

            if p == "/api/share_file_existing":
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("sid", "")
                raw_ids = (f.get("ids") or "").split(",")
                if (not re.fullmatch(r"[A-Za-z0-9_\-]{1,16}", sid) or
                        any(not re.fullmatch(r"[0-9]{1,18}", x) for x in raw_ids)):
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                try:
                    count = add_existing_files(sid, [int(x) for x in raw_ids], user)
                except PermissionError as e:
                    return self._json({"ok": False, "error": str(e)}, 403)
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)
                except OSError:
                    return self._json({"ok": False, "error": "读取已有文件失败，请检查文件是否仍在服务器上"}, 500)
                return self._json({"ok": True, "count": count})

            if p == "/api/share":
                user = self._require_auth()
                if not user:
                    return
                try:
                    fields, files = self._multipart()
                except UploadTooLarge:
                    return self._fail_close({"ok": False, "error": too_large_msg()}, 413)
                except BadUpload as e:
                    # 解析失败时请求体可能没读完（如 Content-Type 里没 boundary）：
                    # 必须关连接，否则残留的请求体会污染同一 keep-alive 连接上
                    # 的下一个请求（实测：服务端曾把残留 body 当成新请求解析）。
                    return self._fail_close({"ok": False, "error": f"上传解析失败: {e}"}, 400)
                except OSError as oe:
                    if oe.errno == errno.ENOSPC:
                        return self._fail_close(
                            {"ok": False, "error": "服务器磁盘空间不足，上传失败"}, 507)
                    raise
                if not files:
                    return self._json({"ok": False, "error": "没有收到文件"}, 400)
                title = (fields.get("title") or "").strip()[:100]
                secs = _expiry_seconds(fields.get("expiry"))
                now = int(time.time())
                try:
                    sid = new_share_id()
                    with db() as c:
                        c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id)"
                                  " VALUES(?,?,?,?,?,?)",
                                  (sid, "send", title, now, now + secs if secs else 0,
                                   user["id"]))
                        for fo in files:
                            c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                                      " VALUES(?,?,?,?,?,?)",
                                      (sid, fo["filename"], fo["stored"], fo["size"], now,
                                       user["id"]))
                except Exception:
                    # 入库失败（如磁盘满）：删掉已落盘的文件，不能留孤儿占空间
                    for fo in files:
                        try:
                            os.unlink(os.path.join(FILES_DIR, fo["stored"]))
                        except OSError:
                            pass
                    raise
                return self._json({"ok": True, "link": f"/s/{sid}", "id": sid})

            if p == "/api/share_create":
                # 分片上传配套：先只建分享（不收文件），返回 sid；
                # 前端随后用 /api/chunk_init?kind=add 把文件一片片传上来。
                # （控制台“发送文件”大文件走这个流程，避免整文件一次
                # POST 被反代掐掉。）
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                title = (f.get("title") or "").strip()[:100]
                secs = _expiry_seconds(f.get("expiry"))
                now = int(time.time())
                sid = new_share_id()
                # 文件是建好分享之后才分片传上来的：有效期很短（10 分钟这类）时，
                # 大文件还没传完分享就过期了，上传失败、链接也被删。先给至少
                # 1 天，前端传完后再调 /api/expiry 从“传完那一刻”重新计时。
                if secs:
                    secs = max(secs, 86400)
                with db() as c:
                    c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id)"
                              " VALUES(?,?,?,?,?,?)",
                              (sid, "send", title, now,
                               now + secs if secs else 0, user["id"]))
                return self._json({"ok": True, "link": f"/s/{sid}", "id": sid})

            if p == "/api/receive":
                user = self._require_auth()
                if not user:
                    return
                try:
                    fields, files = self._multipart(MAX_UPLOAD)
                except UploadTooLarge:
                    # 建链接不收文件：用配置上限解析，不受磁盘剩余空间限制
                    return self._fail_close({"ok": False, "error": "文件太大，超出上限"}, 413)
                except BadUpload as e:
                    return self._fail_close({"ok": False, "error": str(e)}, 400)
                if files:
                    # 创建接收链接不需要传文件：删掉已落盘的孤儿文件，
                    # 不能让它们留在磁盘上谁也看不见、也清不掉。
                    for fo in files:
                        try:
                            os.unlink(os.path.join(FILES_DIR, fo["stored"]))
                        except OSError:
                            pass
                    return self._json({"ok": False, "error": "创建接收链接不需要上传文件"}, 400)
                title = (fields.get("title") or "").strip()[:100]
                secs = _expiry_seconds(fields.get("expiry"))
                now = int(time.time())
                sid = new_share_id()
                with db() as c:
                    c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id)"
                              " VALUES(?,?,?,?,?,?)",
                              (sid, "receive", title, now, now + secs if secs else 0,
                               user["id"]))
                return self._json({"ok": True, "link": f"/r/{sid}", "id": sid})

            if p == "/api/delete":
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("id", "")
                # 用 _valid_share：过期的分享在这里直接 404（并顺手删掉），
                # 与 /api/share_file_del 等接口保持一致
                s = self._valid_share(sid)
                if not s:
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                # 普通用户只能取消自己的分享链接，管理员可以取消任何人的
                if not can_manage_share(user, s):
                    return self._json({"ok": False, "error": "只能删除自己的分享"}, 403)
                # files=1：连同这个分享里的文件一起删（磁盘 + 记录）。
                # 删文件历来只有管理员可以，这里保持一致。
                if (f.get("files") or "").strip().lower() in ("1", "true", "yes", "on"):
                    if not user["is_admin"]:
                        return self._json({"ok": False, "error": "只有管理员可以连同文件一起删除"}, 403)
                    removed = delete_share_with_files(sid)
                    return self._json({"ok": True, "files": removed})
                delete_share(sid)
                return self._json({"ok": True})

            if p == "/api/del_files":
                # 删文件只有管理员可以，普通用户没有任何删除文件的权限
                if not self._require_admin():
                    return
                f = self._form()
                # 注意：str.isdigit() 对 "²" 这类 Unicode 数字也返回 True，
                # 但 int() 转不了，会抛 ValueError 变成 500。用 ASCII 数字校验。
                ids = [int(x) for x in (f.get("ids") or "").split(",")
                       if re.fullmatch(r"[0-9]{1,18}", x.strip() or "")]
                removed = delete_files(ids)
                return self._json({"ok": True, "deleted": removed})

            if p == "/api/expiry":
                # 手动调整已创建分享的过期时间（延长或缩短）：
                # 普通用户只能改自己的，管理员可以改任何人的
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("id", "")
                # 必须查有效期：之前直接查库不看过期，已过期的分享在清理线程
                # 跑之前还能调这个接口把过期时间改到未来，等于"复活"。
                s = self._valid_share(sid)
                if not s:
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                if not can_manage_share(user, s):
                    return self._json({"ok": False, "error": "只能修改自己的分享"}, 403)
                secs = _expiry_seconds(f.get("expiry"))
                now = int(time.time())
                with db() as c:
                    c.execute("UPDATE shares SET expires=? WHERE id=?",
                              (now + secs if secs else 0, sid))
                return self._json({"ok": True})

            if p == "/api/title":
                # 改分享的备注名（发送/接收通用），空字符串表示清除备注：
                # 普通用户只能改自己的，管理员可以改任何人的
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("id", "")
                title = (f.get("title", "") or "").strip()[:100]
                if not re.fullmatch(r"[A-Za-z0-9_\-]{1,16}", sid):
                    return self._json({"ok": False, "error": "bad id"}, 400)
                # 同 /api/expiry：过期分享在清理前不许再改（之前直接查库不看过期）
                s = self._valid_share(sid)
                if not s:
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                if not can_manage_share(user, s):
                    return self._json({"ok": False, "error": "只能修改自己的分享"}, 403)
                with db() as c:
                    c.execute("UPDATE shares SET title=? WHERE id=?", (title, sid))
                return self._json({"ok": True})

            if p == "/api/share_pw":
                # 增加/修改（pw 为 4 位数字或字母）或删除（pw 为空）发送分享的密码：
                # 普通用户只能改自己的，管理员可以改任何人的
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("id", "")
                s = self._valid_share(sid)
                if not s or s["type"] != "send":
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                if not can_manage_share(user, s):
                    return self._json({"ok": False, "error": "只能修改自己的分享"}, 403)
                pw = f.get("pw", "")
                if pw:
                    try:
                        pw = normalize_share_pw(pw)
                    except ValueError as e:
                        return self._json({"ok": False, "error": str(e)}, 400)
                set_share_pw(sid, pw)
                return self._json({"ok": True})

            if p == "/api/share_dl":
                # 开启（on=1）或关闭（on=0）发送分享的下载：普通用户只能改自己的，管理员可以改任何人的
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                sid = f.get("id", "")
                s = self._valid_share(sid)
                if not s or s["type"] != "send":
                    return self._json({"ok": False, "error": "分享不存在或已过期"}, 404)
                if not can_manage_share(user, s):
                    return self._json({"ok": False, "error": "只能修改自己的分享"}, 403)
                on = f.get("on", "")
                if on not in ("0", "1"):
                    return self._json({"ok": False, "error": "参数无效"}, 400)
                set_share_nodl(sid, on == "0")
                return self._json({"ok": True})

            if p == "/api/chpw":
                # 改自己的密码（管理员和普通用户都走这里，改的是当前登录的账号）
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                if len(f.get("new1", "")) < 4 or f.get("new1") != f.get("new2"):
                    return self._json({"ok": False, "error": "新密码至少4位且两次一致"}, 400)
                try:
                    set_user_pw(user["id"], f["new1"])
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)
                # 改密码很可能是因为旧密码泄露：让这个账号在其他设备/浏览器上
                # 的旧会话立即失效，只保留当前这一个会话不断线。
                # 注意只踢掉自己的会话，不能影响别的账号。
                me = self._cookie().get("sid")
                with db() as c:
                    if me:
                        c.execute("DELETE FROM sessions WHERE user_id=? AND token!=?",
                                  (user["id"], me))
                    else:
                        c.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
                return self._json({"ok": True})

            # ---- 在线记事本 ----
            if p == "/api/note_create":
                user = self._require_auth()
                if not user:
                    return
                f = self._form()
                nid = create_note(user, f.get("title", ""))
                return self._json({"ok": True, "id": nid, "url": f"/note/{nid}"})

            if p in ("/api/note_save", "/api/note_del", "/api/note_share", "/api/note_share_pw"):
                # 作者或管理员才能操作；正文可能很长，保存接口放宽表单上限
                user = self._require_auth()
                if not user:
                    return
                try:
                    f = self._form(NOTE_FORM_MAX if p == "/api/note_save" else 1_000_000)
                except BadUpload as e:
                    if str(e) == "form too large":
                        return self._fail_close({"ok": False, "error": "笔记太长，保存失败"}, 413)
                    return self._fail_close({"ok": False, "error": "请求不完整或格式错误"}, 400)
                nid = _small_int(f.get("id", ""))
                if nid is None:
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                try:
                    if p == "/api/note_save":
                        ver = _small_int(f.get("ver", ""))
                        if ver is None:
                            return self._json({"ok": False, "error": "参数错误"}, 400)
                        ver, updated = save_note(nid, user, f.get("title", ""),
                                                 f.get("content", ""), ver)
                        return self._json({"ok": True, "ver": ver, "updated": updated})
                    if p == "/api/note_del":
                        delete_note(nid, user)
                        return self._json({"ok": True})
                    if p == "/api/note_share":
                        on = f.get("on", "")
                        if on not in ("0", "1"):
                            return self._json({"ok": False, "error": "参数无效"}, 400)
                        token = set_note_share(nid, user, on == "1")
                        return self._json({"ok": True,
                                           "link": f"/n/{token}" if token else ""})
                    pw = f.get("pw", "")
                    if pw:
                        pw = normalize_note_pw(pw)
                    set_note_share_pw(nid, user, pw)
                    return self._json({"ok": True})
                except NoteConflict as e:
                    return self._json({"ok": False, "error": str(e)}, 409)
                except PermissionError as e:
                    return self._json({"ok": False, "error": str(e)}, 403)
                except LookupError as e:
                    return self._json({"ok": False, "error": str(e)}, 404)
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)

            m = re.fullmatch(r"/n/([A-Za-z0-9_\-]{1,32})/unlock", p)
            if m:
                # 访客输入笔记分享密码：和发送分享共用试错计数
                token = m.group(1)
                f = self._form()
                note = note_by_token(token)
                if not note:
                    return self._send(404, not_found())
                if not note["share_pw"]:
                    return self._redirect(f"/n/{token}")
                action = f"/n/{token}/unlock"
                if not self._login_allowed("_share_fail"):
                    return self._send(429, share_lock_page(token, "密码试错太多次，10 分钟后再试", action, True))
                given = (f.get("pw", "") or "").strip().lower()
                if not hmac.compare_digest(given.encode("utf-8", "replace"), note["share_pw"].encode()):
                    self._login_failed("_share_fail")
                    return self._send(200, share_lock_page(token, "密码错误", action, True))
                secure = "; Secure" if self._https_request() else ""
                self.send_response(302)
                self.send_header("Set-Cookie",
                                 f"np_{token}={note_unlock_token(token, note['share_pw'])}; HttpOnly; "
                                 f"Path=/n/{token}; SameSite=Lax; Max-Age={SESSION_DAYS * 86400}{secure}")
                self.send_header("Location", f"/n/{token}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            # ---- 用户管理（仅管理员；账号没有注册入口，只能由管理员添加） ----
            if p == "/api/user_add":
                if not self._require_admin():
                    return
                f = self._form()
                if f.get("pw1", "") != f.get("pw2", ""):
                    return self._json({"ok": False, "error": "两次输入不一致"}, 400)
                try:
                    u = create_user(f.get("pw1", ""), is_admin=False,
                                    remark=f.get("remark", ""))
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)
                return self._json({"ok": True, "id": u["id"]})

            if p == "/api/user_remark":
                # 管理员给账号改备注名（比如这个账号给了谁）：只展示用，
                # 不影响登录，登录永远只认密码。
                if not self._require_admin():
                    return
                f = self._form()
                uid = _small_int(f.get("id", ""))
                if uid is None:
                    return self._json({"ok": False, "error": "bad id"}, 400)
                if not get_user(uid):
                    return self._json({"ok": False, "error": "用户不存在"}, 404)
                set_user_remark(uid, f.get("remark", ""))
                return self._json({"ok": True})

            if p == "/api/user_pw":
                # 管理员点"眼睛"查看某个账号的当前密码。
                # 只有管理员能调（普通用户看不到眼睛按钮）；用户改密码/
                # 管理员重设密码时明文会同步更新，所以看到的永远是当前密码。
                # 老版本迁移来的账号明文未知：返回空，让他改一次密码后就能看。
                if not self._require_admin():
                    return
                f = self._form()
                uid = _small_int(f.get("id", ""))
                if uid is None:
                    return self._json({"ok": False, "error": "bad id"}, 400)
                target = get_user(uid)
                if not target:
                    return self._json({"ok": False, "error": "用户不存在"}, 404)
                if target["is_admin"]:
                    return self._json({"ok": False, "error": "这是管理员账号"}, 403)
                return self._json({"ok": True, "pw": get_user_pw(uid) or ""})

            if p == "/api/user_del":
                if not self._require_admin():
                    return
                f = self._form()
                uid = _small_int(f.get("id", ""))
                if uid is None:
                    return self._json({"ok": False, "error": "bad id"}, 400)
                target = get_user(uid)
                if not target:
                    return self._json({"ok": False, "error": "用户不存在"}, 404)
                if target["is_admin"]:
                    return self._json({"ok": False, "error": "不能删除管理员账号"}, 403)
                delete_user(uid)
                return self._json({"ok": True})

            if p == "/api/user_resetpw":
                # 管理员给普通用户重设密码（管理员改自己的密码走"修改密码"）
                if not self._require_admin():
                    return
                f = self._form()
                uid = _small_int(f.get("id", ""))
                if uid is None:
                    return self._json({"ok": False, "error": "bad id"}, 400)
                target = get_user(uid)
                if not target:
                    return self._json({"ok": False, "error": "用户不存在"}, 404)
                if target["is_admin"]:
                    return self._json({"ok": False, "error": "管理员请用修改密码"}, 403)
                if f.get("pw1", "") != f.get("pw2", ""):
                    return self._json({"ok": False, "error": "两次输入不一致"}, 400)
                try:
                    set_user_pw(uid, f.get("pw1", ""))
                except ValueError as e:
                    return self._json({"ok": False, "error": str(e)}, 400)
                # 密码被重置后，踢掉该账号的所有会话
                with db() as c:
                    c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
                return self._json({"ok": True})

            m = re.fullmatch(r"/r/([A-Za-z0-9_\-]{1,16})/upload", p)
            if m:
                sid = m.group(1)
                s = self._valid_share(sid, "receive")
                if not s:
                    self._close_if_body_pending()
                    return self._json({"ok": False, "error": "链接不存在或已过期"}, 404)
                try:
                    _, files = self._multipart()
                except UploadTooLarge:
                    return self._fail_close({"ok": False, "error": too_large_msg()}, 413)
                except BadUpload as e:
                    # 同 /api/share：解析失败可能没读完请求体，关连接防污染
                    return self._fail_close({"ok": False, "error": f"上传解析失败: {e}"}, 400)
                except OSError as oe:
                    if oe.errno == errno.ENOSPC:
                        return self._fail_close(
                            {"ok": False, "error": "服务器磁盘空间不足，上传失败"}, 507)
                    raise
                if not files:
                    return self._json({"ok": False, "error": "没有收到文件"}, 400)
                # 传的过程中分享可能被取消或过期（大文件要传很久）：和分片上传
                # 一样，入库前再查一次，否则文件会挂到已失效的分享上。
                if not self._valid_share(sid, "receive"):
                    self._discard_uploads(files)
                    return self._json({"ok": False, "error": "链接不存在或已过期"}, 404)
                now = int(time.time())
                try:
                    with db() as c:
                        for fo in files:
                            c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                                      " VALUES(?,?,?,?,?,?)",
                                      (sid, fo["filename"], fo["stored"], fo["size"], now,
                                       s["owner_id"]))
                except Exception:
                    # 入库失败（如磁盘满）：删掉已落盘的文件，不能留孤儿占空间
                    for fo in files:
                        try:
                            os.unlink(os.path.join(FILES_DIR, fo["stored"]))
                        except OSError:
                            pass
                    raise
                return self._json({"ok": True, "count": len(files)})

            if p == "/api/chunk_init":
                # 分片上传第 1 步：建会话。kind=add 给分享追加文件（要登录且
                # 是本人/管理员），kind=upload 走接收链接（免登录）。
                # _form() 已经把小 body 读完，后面 early return 不用关连接。
                f = self._form()
                sid = f.get("sid", "")
                kind = f.get("kind", "")
                name = _clean_filename(f.get("name", ""))
                try:
                    size = int(f.get("size", "-1"))
                    chunks = int(f.get("chunks", "0"))
                except (TypeError, ValueError):
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                if kind == "add":
                    user = self._require_auth()
                    if not user:
                        return
                    s = self._valid_share(sid, "send")
                    if not s:
                        return self._json({"ok": False, "error": "分享不存在"}, 404)
                    if not can_manage_share(user, s):
                        return self._json({"ok": False, "error": "只能操作自己的分享"}, 403)
                elif kind == "upload":
                    s = self._valid_share(sid, "receive")
                    if not s:
                        return self._json({"ok": False, "error": "链接不存在或已过期"}, 404)
                else:
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                # 片数必须与大小自洽：防止客户端谎报
                expect = (size + CHUNK_SIZE - 1) // CHUNK_SIZE if size > 0 else 1
                if size < 0 or chunks != expect:
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                limit = upload_limit()[0]
                if size > limit:
                    return self._json({"ok": False, "error": too_large_msg()}, 413)
                now = int(time.time())
                self._chunk_sweep(now)
                st, lock = self._chunk_state()
                with lock:
                    if len(st) >= MAX_CHUNK_SESSIONS:
                        # _form() 已经把小 body 读完，直接回 429，不用关连接。
                        # 检查必须在建临时文件之前：被拒的请求不能留下
                        # 无会话的 chunk_* 空文件（sweep 只清有会话的）。
                        return self._json(
                            {"ok": False, "error": "服务器上传任务太多，请稍后再试"}, 429)
                    token = secrets.token_hex(16)
                    tmp = os.path.join(FILES_DIR, "chunk_" + token)
                    try:
                        open(tmp, "wb").close()
                    except OSError as oe:
                        if oe.errno == errno.ENOSPC:
                            return self._json(
                                {"ok": False, "error": "服务器磁盘空间不足，上传失败"}, 507)
                        return self._json({"ok": False, "error": "服务器错误"}, 500)
                    st[token] = {"sid": sid, "kind": kind, "filename": name,
                                 "size": size, "chunks": chunks, "next": 0,
                                 "recvd": 0, "tmp": tmp,
                                 "expires": now + CHUNK_TTL}
                return self._json({"ok": True, "up": token})

            if p == "/api/chunk":
                # 分片上传第 2 步：收一片。body 就是分片的原始字节，
                # 不是 multipart，解析开销最小。
                try:
                    q = parse_qs(urlparse(self.path).query,
                                 max_num_fields=10)
                except TypeError:
                    # Python < 3.10.7 没有 max_num_fields 参数：退回不限。
                    # query 里只有 up/i 两个参数，请求行最长 64KB，
                    # 老版本上可放大的上限有限，风险可接受。
                    q = parse_qs(urlparse(self.path).query)
                except ValueError:
                    # 碎字段 query（DoS）：body 还没读，关连接防污染
                    self._close_if_body_pending()
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                token = (q.get("up") or [""])[0]
                idx_s = (q.get("i") or [""])[0]
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    idx = int(idx_s)
                except (TypeError, ValueError):
                    self._close_if_body_pending()
                    return self._json({"ok": False, "error": "参数错误"}, 400)
                st, lock = self._chunk_state()
                now = time.time()
                with lock:
                    e = st.get(token)
                    live = e is not None and e["expires"] > now and not e.get("finishing")
                    # 正常收片：序号必须等于 next，且不能超出总片数。
                    # 另允许重发上一片：客户端某片成功后若没收到响应会重传
                    # 该片，直接回成功（不重复写盘），否则一次丢包就导致
                    # 整个文件重传。
                    dup = (live and idx >= 0 and e["next"] > 0
                           and idx == e["next"] - 1
                           and n == e.get("last_n", -1))
                    if live and not dup and idx == e["next"] and idx < e["chunks"]:
                        expect_n = min(CHUNK_SIZE, e["size"] - e["recvd"])
                    else:
                        expect_n = -1
                if not live or (not dup and (n != expect_n or n < 0 or n > CHUNK_SIZE)):
                    # 序号/大小对不上。片本身不超过上限时先把 body 读掉再返回，
                    # 否则浏览器还在传、服务端又不读，两边互相堵住，进度会停住。
                    # 谎报的超大 Content-Length 不能读，直接关连接。
                    if 0 <= n <= CHUNK_SIZE:
                        self._discard_body(n)
                        return self._json(
                            {"ok": False, "error": "分片已失效，请重新上传"}, 400)
                    return self._fail_close(
                        {"ok": False, "error": "分片已失效，请重新上传"}, 400)
                try:
                    # 先把 body 读进内存（不持锁，网络读可能慢），再持锁
                    # 校验+写盘：杜绝两个并发请求带同序号导致重复追加。
                    buf = bytearray()
                    remain = n
                    while remain > 0:
                        data = self.rfile.read(min(65536, remain))
                        if not data:
                            raise BadUpload("truncated chunk")
                        buf += data
                        remain -= len(data)
                except (BadUpload, TimeoutError, socket.timeout):
                    return self._fail_close(
                        {"ok": False, "error": "分片接收失败，请重试"}, 400)
                with lock:
                    e2 = st.get(token)
                    if e2 is None or e2["expires"] <= time.time() or e2.get("finishing"):
                        return self._json(
                            {"ok": False, "error": "分片已失效，请重新上传"}, 400)
                    redup = (idx >= 0 and e2["next"] > 0
                             and idx == e2["next"] - 1
                             and n == e2.get("last_n", -1))
                    if idx == e2["next"] and idx < e2["chunks"]:
                        try:
                            with open(e2["tmp"], "ab") as out:
                                out.write(buf)
                        except OSError as oe:
                            # 写盘失败（最常见是磁盘满了）：整个上传会话作废，
                            # 删临时文件，给明确提示而不是笼统的服务器错误。
                            # 会话已 pop，sweep 也不会再碰它。
                            st.pop(token, None)
                            try:
                                os.unlink(e2["tmp"])
                            except OSError:
                                pass
                            if oe.errno == errno.ENOSPC:
                                return self._json(
                                    {"ok": False,
                                     "error": "服务器磁盘空间不足，上传失败"}, 507)
                            raise
                        e2["recvd"] += n
                        e2["next"] += 1
                        e2["last_n"] = n
                    elif not redup:
                        return self._json(
                            {"ok": False, "error": "分片已失效，请重新上传"}, 400)
                    # 每片成功都顺延过期时间：大文件传得慢也不怕 2 小时不够
                    e2["expires"] = time.time() + CHUNK_TTL
                    recvd = e2["recvd"]
                return self._json({"ok": True, "recvd": recvd})

            if p == "/api/chunk_done":
                # 分片上传第 3 步：收齐确认，落盘入库。
                # 响应丢了客户端会再叫一次：已经入库的直接回成功，
                # 正在入库的让它等一下再试，避免两路同时 rename。
                f = self._form()
                token = f.get("up", "")
                if not re.fullmatch(r"[0-9a-f]{32}", token or ""):
                    return self._json({"ok": False, "error": "上传会话无效"}, 400)
                state, extra = self._chunk_done_begin(token)
                if state == "dup":
                    return self._json({"ok": True})
                if state == "busy":
                    return self._json({"ok": False, "error": "正在保存，请重试"}, 503)
                if state != "go":
                    if extra:
                        try:
                            os.unlink(extra)
                        except OSError:
                            pass
                    return self._json({"ok": False, "error": "上传不完整，请重新上传"}, 400)
                e = extra
                try:
                    if e["kind"] == "add":
                        # 完成阶段重新鉴权：初始化时有权限，不代表传完时还有。
                        # 用户可能被删、会话可能失效、分享可能易主——这时不能入库。
                        # 会话还在内存里（标了 finishing），成败都要摘掉并删临时文件，
                        # 否则 sweep 看到 finishing 不会清，会一直占磁盘。
                        user = self._require_auth()
                        if not user:
                            self._chunk_done_abort(token, True)
                            return
                        s = self._valid_share(e["sid"], "send")
                        if not s or not can_manage_share(user, s):
                            self._chunk_done_abort(token, True)
                            return self._json(
                                {"ok": False, "error": "无权限或分享已失效"}, 403)
                    return self._chunk_finalize(e, token)
                except Exception:
                    self._chunk_done_abort(token, True)
                    raise

            # 未知路径：body 没读的话关连接，防残留污染 keep-alive
            self._close_if_body_pending()
            return self._json({"ok": False, "error": "unknown"}, 404)
        except BadUpload as e:
            # 表单/分块解析失败（超大、缺 boundary 等）统一 400，各接口内部的
            # except BadUpload 会先捕获，这里只处理漏网的。请求体可能没读完，
            # 关连接防污染。
            self._fail_close({"ok": False, "error": str(e) or "请求无效"}, 400)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            self.log_message("POST %s error: %s", self.path, e)
            # 出错时请求体不一定读完了，关连接是最稳妥的
            self.close_connection = True
            if self._error_after_headers():
                return
            try:
                self._json({"ok": False, "error": "服务器错误"}, 500)
            except Exception:
                pass


def _small_int(v):
    """表单里的数据库 id：只收 1~18 位 ASCII 数字，超出 SQLite 整数范围的
    （之前会抛 OverflowError 变成 500）和其他垃圾值都返回 None。"""
    v = (v or "").strip()
    return int(v) if re.fullmatch(r"[0-9]{1,18}", v) else None

def _expiry_seconds(v):
    """有效期转成秒数，0 表示永久。纯数字是天数（最多 365 天），
    带 m / h 后缀是分钟 / 小时（最多 365 天），其他值按默认 7 天。"""
    v = (v or "").strip().lower()
    m = re.fullmatch(r"(\d{1,6})([mh]?)", v)
    if not m or (m.group(2) and int(m.group(1)) == 0):
        return 7 * 86400
    n = int(m.group(1))
    unit = {"m": 60, "h": 3600, "": 86400}[m.group(2)]
    return min(n * unit, 365 * 86400)


# ---------------- 主程序 ----------------
class Server(ThreadingHTTPServer):
    # listen 队列：socketserver 默认只有 5，并发连接一多（多人同时上传、
    # 反代突发建连）内核直接丢弃/重置新连接，实测 40 个并发上传有 11 个
    # 被 reset。线程是 accept 后才开的，这里只是让内核多排一会儿队。
    request_queue_size = 128
    # 每个连接"连续无数据"的超时秒数（见 get_request）
    conn_timeout = 120

    def __init__(self, server_address, handler, bind_and_activate=True):
        self.address_family = (socket.AF_INET6 if ":" in server_address[0]
                               else socket.AF_INET)
        # 登录失败计数（防暴力破解）：ip -> [失败时间戳]。
        # 放 Server 实例上而不是模块全局：每个 Server 独立计数，测试里
        # 每个用例起一个新 Server 就不会互相污染。
        self._login_fail = {}
        # 分享提取密码的失败计数，和登录分开（同一把锁）
        self._share_fail = {}
        self._login_lock = threading.Lock()
        # 分片上传会话：token -> {sid,kind,filename,size,chunks,next,
        # recvd,tmp,expires,finishing}。放 Server 实例上，测试里每个 Server 互不干扰。
        self._chunk = {}
        self._chunk_lock = threading.Lock()
        # 已成功完成的 token -> 过期时间。完成响应丢失时重放用。
        self._chunk_done = {}
        super().__init__(server_address, handler, bind_and_activate)

    def get_request(self):
        # 每个连接设 120 秒无数据超时：客户端只建连不发数据（或发一半
        # 就停住）时，工作线程不会永远卡在 rfile.read() 里。线程数无上限，
        # 不设超时一个慢连接就能永久占住一个线程直到耗尽内存。
        # 超时按"连续无数据"计算，正常传大文件不受影响。
        conn, addr = super().get_request()
        conn.settimeout(self.conn_timeout)
        # 小的 JSON 回包不要等 Nagle 攒包。上传每片都在等这个回包，
        # 延迟攒一会儿，进度看起来就像一顿一顿地停。
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, AttributeError):
            pass
        return conn, addr

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            # Match the selected IP version consistently across Linux/BSD.
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        # 在 listen 之前钳住 MSS：所有 accept 出来的子连接都会继承，
        # 服务端只发小包。用于穿越 PMTU 黑洞链路（大包被中间环节静
        # 默丢弃、ICMP 分片通知又回不来时，连接会一直卡住）。
        # 注意：accept 之后再设 TCP_MAXSEG 是无效的，必须在 listen 前。
        if MSS > 0:
            try:
                self.socket.setsockopt(socket.IPPROTO_TCP,
                                       socket.TCP_MAXSEG, MSS)
            except (OSError, AttributeError):
                pass
        super().server_bind()


def clamp_public_mss():
    """把访客真正连上的端口的 TCP MSS 也钳住。

    Python 自己的 TCP_MAXSEG 只影响本进程 listen 的套接字。前面是 Caddy 时，
    访客连的是 Caddy，大包被 PMTU 黑洞丢掉，上传就会停住。这里在每次启动时
    补上同样的规则（SHARE_MSS=0 则不动）。失败不影响服务启动。
    """
    if MSS <= 0:
        return []
    try:
        if os.geteuid() != 0:
            return []
    except AttributeError:
        return []
    ports = []
    if HOST not in ("127.0.0.1", "::1", "localhost"):
        ports.append(PORT)
    try:
        base = caddy_public_base(PORT)
    except Exception:
        base = ""
    if base:
        try:
            public_port = urlparse(base).port or 443
        except ValueError:
            public_port = None
        if public_port:
            ports.append(public_port)
    seen = []
    for port in ports:
        if isinstance(port, int) and 1 <= port <= 65535 and port not in seen:
            seen.append(port)
    if not seen:
        return []
    for fw in ("iptables", "ip6tables"):
        if shutil.which(fw) is None:
            continue
        for port in seen:
            for chain, flag in (("OUTPUT", "--sport"), ("INPUT", "--dport")):
                rule = ["-p", "tcp", flag, str(port), "--tcp-flags", "SYN,RST",
                        "SYN", "-j", "TCPMSS", "--set-mss", str(MSS)]
                try:
                    chk = subprocess.run(
                        [fw, "-t", "mangle", "-C", chain, *rule],
                        capture_output=True, timeout=5)
                    if chk.returncode != 0:
                        subprocess.run(
                            [fw, "-t", "mangle", "-A", chain, *rule],
                            capture_output=True, timeout=5)
                except (OSError, subprocess.SubprocessError):
                    continue
    return seen


def check_server(host, port, attempts=10):
    host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    error = "no response"
    for attempt in range(attempts):
        conn = HTTPConnection(host, port, timeout=2)
        try:
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            body = response.read(4096)
            if response.status == 200 and json.loads(body) == {"service": "minishare", "ok": True}:
                print("minishare 本机 HTTP 和数据库检查通过", flush=True)
                return 0
            error = "unexpected HTTP response: %s" % response.status
        except (OSError, ValueError, HTTPException) as exc:
            error = str(exc)
        finally:
            conn.close()
        if attempt + 1 < attempts:
            time.sleep(1)
    print("minishare 本机检查失败：%s" % error, file=sys.stderr)
    return 1


def _sweep_startup_files():
    # 启动时清理上次异常退出留下的分片临时文件：内存里的上传会话
    # 已丢失，这些 chunk_* 文件永远不会被认领，不清会一直占磁盘。
    # 另外清理"孤儿文件"：_chunk_finalize 里 rename 成功、但 INSERT 入库前
    # 进程崩溃，或者 multipart 上传文件已落盘、但入库事务没提交就崩溃，
    # 都会留下一个有文件、无 DB 行的孤儿。启动时没有任何上传在进行中，
    # FILES_DIR 里非 chunk_ 前缀、且 DB 里没有对应行的文件一定是孤儿，
    # 可以删。
    try:
        with db() as c:
            known = {r[0] for r in c.execute("SELECT stored FROM files")}
        for fn in os.listdir(FILES_DIR):
            # chunk_*：分片临时文件，内存会话已丢失，永远不会被认领，删；
            # 非 chunk_ 但 DB 无对应行：崩溃留下的孤儿文件，删；
            # DB 有行的正常文件：保留。
            if not fn.startswith("chunk_") and fn in known:
                continue
            try:
                os.unlink(os.path.join(FILES_DIR, fn))
            except OSError:
                pass
    except OSError:
        pass


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--check":
        sys.exit(check_server(sys.argv[2], int(sys.argv[3])))
    clamped = clamp_public_mss()
    init_db()
    ext_key()
    _sweep_startup_files()
    cleanup_expired()
    threading.Thread(target=cleanup_loop, daemon=True).start()
    srv = Server((HOST, PORT), Handler)
    srv.daemon_threads = True
    url_host = f"[{HOST}]" if ":" in HOST else HOST
    extra = (" 公网MSS端口=" + ",".join(str(p) for p in clamped)) if clamped else ""
    print(f"minishare v{VERSION} 启动：http://{url_host}:{PORT}  数据目录={DATA_DIR} MSS={MSS}{extra}",
          flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
