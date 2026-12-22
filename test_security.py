"""Security regressions: inline whitelist, Range edge cases, CSRF, headers, bounded ids."""
import http.client
import importlib.util
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location('security_app', Path(__file__).with_name('fileshare.py'))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

DATA = bytes(range(256)) * 40  # 10240 字节


class SecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        app.DATA_DIR = self.tmp.name
        app.FILES_DIR = os.path.join(self.tmp.name, 'files')
        app.DB_PATH = os.path.join(self.tmp.name, 'share.db')
        app.init_db()
        now = int(time.time())
        with app.db() as c:
            c.execute("INSERT INTO users(id,pw,is_admin,created) VALUES(1,'x',1,?)", (now,))
            c.execute("INSERT INTO sessions VALUES('tok1',1,?,?)", (now, now + 3600))
            c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id) VALUES('share','send','t',?,0,1)", (now,))
            self.ids = {}
            for name, data in (("evil.svg", b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"),
                               ("page.html", b"<script>alert(1)</script>"),
                               ("v.mp4", DATA), ("pic.png", b"\x89PNG" + DATA),
                               ("中文 名字;\"x\".bin", b"abc"), ("empty.txt", b"")):
                stored = "st%d" % len(self.ids)
                with open(os.path.join(app.FILES_DIR, stored), "wb") as f:
                    f.write(data)
                cur = c.execute("INSERT INTO files(share_id,filename,stored,size,created,owner_id)"
                                " VALUES('share',?,?,?,?,1)", (name, stored, len(data), now))
                self.ids[name] = cur.lastrowid
        self.server = app.Server(('127.0.0.1', 0), app.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def req(self, method, path, headers=None, form=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        body = urlencode(form) if form is not None else None
        h = dict(headers or {})
        if form is not None:
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        conn.request(method, path, body, h)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data

    def test_svg_and_html_never_inline(self):
        for name in ("evil.svg", "page.html"):
            s, h, _ = self.req("GET", "/s/share/v/%d" % self.ids[name])
            self.assertEqual(s, 200)
            self.assertTrue(h["content-disposition"].startswith("attachment"), name)
            self.assertIn("sandbox", h["content-security-policy"])
            self.assertEqual(h["x-content-type-options"], "nosniff")
            # 下载接口同样带 sandbox，直接在地址栏打开也不能以本站身份执行
            s, h, _ = self.req("GET", "/s/share/f/%d" % self.ids[name])
            self.assertIn("sandbox", h["content-security-policy"])

    def test_media_inline_without_sandbox(self):
        # 音视频/图片不加 sandbox：否则浏览器新窗口直接打开视频会因无来源而加载失败
        for name, ctype in (("v.mp4", "video/mp4"), ("pic.png", "image/png")):
            s, h, _ = self.req("GET", "/s/share/v/%d" % self.ids[name])
            self.assertEqual((s, h["content-type"]), (200, ctype))
            self.assertTrue(h["content-disposition"].startswith("inline"))
            self.assertNotIn("content-security-policy", h)

    def test_range_edge_cases(self):
        path = "/s/share/v/%d" % self.ids["v.mp4"]
        n = len(DATA)
        cases = [("bytes=0-99", 206, DATA[:100], "bytes 0-99/%d" % n),
                 ("bytes=100-", 206, DATA[100:], "bytes 100-%d/%d" % (n - 1, n)),
                 ("bytes=-10", 206, DATA[-10:], None),
                 ("bytes=-99999", 206, DATA, None),
                 ("bytes=0-999999", 206, DATA, "bytes 0-%d/%d" % (n - 1, n)),
                 ("bytes=%d-" % n, 416, b"", "bytes */%d" % n),
                 ("bytes=-0", 416, b"", None),
                 # 格式不支持/无效：忽略 Range，返回整个文件（之前多段 Range 回 416）
                 ("bytes=0-1,5-6", 200, DATA, None),
                 ("bytes=5-2", 200, DATA, None),
                 ("items=0-1", 200, DATA, None),
                 # 超长数字：之前 int() 抛异常，500
                 ("bytes=" + "9" * 5000 + "-", 200, DATA, None)]
        for rng, status, body, crange in cases:
            s, h, data = self.req("GET", path, {"Range": rng})
            self.assertEqual(s, status, rng)
            self.assertEqual(data, body, rng)
            if crange:
                self.assertEqual(h.get("content-range"), crange, rng)
        # 下载接口也支持 Range（断点续传）
        s, h, data = self.req("GET", "/s/share/f/%d" % self.ids["v.mp4"], {"Range": "bytes=10-19"})
        self.assertEqual((s, data), (206, DATA[10:20]))
        self.assertEqual(h["accept-ranges"], "bytes")
        self.assertTrue(h["content-disposition"].startswith("attachment"))
        # HEAD 不带 body
        s, h, data = self.req("HEAD", path, {"Range": "bytes=0-9"})
        self.assertEqual((s, h["content-length"], data), (206, "10", b""))
        # 空文件
        s, _, data = self.req("GET", "/s/share/v/%d" % self.ids["empty.txt"])
        self.assertEqual((s, data), (200, b""))

    def test_content_disposition_chinese_name(self):
        s, h, _ = self.req("GET", "/s/share/f/%d" % self.ids["中文 名字;\"x\".bin"])
        self.assertEqual(s, 200)
        cd = h["content-disposition"]
        self.assertEqual(cd, "attachment; filename=\"__ ____x_.bin\"; "
                             "filename*=UTF-8''%E4%B8%AD%E6%96%87%20%E5%90%8D%E5%AD%97%3B%22x%22.bin")

    def test_cross_site_posts_rejected(self):
        form = {"title": "csrf", "expiry": "1"}
        for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                        {"Origin": "https://evil.example"}, {"Origin": "null"}):
            headers = dict(headers, Cookie="sid=tok1")
            s, _, body = self.req("POST", "/api/share_create", headers, form)
            self.assertEqual(s, 403, headers)
            self.assertFalse(json.loads(body)["ok"])
        with app.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM shares").fetchone()[0], 1)
        host = "127.0.0.1:%d" % self.server.server_port
        for headers in ({"Sec-Fetch-Site": "same-origin"}, {"Origin": "http://" + host}, {}):
            headers = dict(headers, Cookie="sid=tok1")
            s, _, body = self.req("POST", "/api/share_create", headers, form)
            self.assertEqual(s, 200, headers)
        # 老浏览器只带 Origin、反代改写了 Host：本机反代转来的 X-Forwarded-Host 算同源
        s, _, _ = self.req("POST", "/api/share_create",
                           {"Cookie": "sid=tok1", "Origin": "https://files.example.com",
                            "Host": "127.0.0.1", "X-Forwarded-Host": "files.example.com"}, form)
        self.assertEqual(s, 200)
        # 跨站登录（login CSRF）同样拒绝
        s, _, _ = self.req("POST", "/login", {"Sec-Fetch-Site": "cross-site"}, {"pw": "x"})
        self.assertEqual(s, 403)

    def test_page_security_headers(self):
        s, h, _ = self.req("GET", "/s/share")
        self.assertEqual(s, 200)
        self.assertEqual(h["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", h["content-security-policy"])
        self.assertEqual(h["cache-control"], "no-store")
        self.assertEqual(h["x-content-type-options"], "nosniff")

    def test_share_cancelled_during_plain_upload_not_attached(self):
        # 回归：普通（非分片）上传只在开始时查分享；传到一半分享被取消/过期，
        # 文件仍会挂到失效分享上。现在入库前再查一次，并删掉已落盘的文件。
        from unittest.mock import patch
        now = int(time.time())
        with app.db() as c:
            c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id) VALUES('recv','receive','t',?,0,1)", (now,))
        orig = app.Handler._multipart

        def cancel_midway(handler, *a, **kw):
            res = orig(handler, *a, **kw)
            app.delete_share(self._cancel)
            return res
        boundary = "BOUNDARYx"
        body = ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n"
                "Content-Type: text/plain\r\n\r\nhello\r\n--%s--\r\n" % (boundary, boundary)).encode()
        before = set(os.listdir(app.FILES_DIR))
        with patch.object(app.Handler, "_multipart", cancel_midway):
            for self._cancel, path, cookie in (("recv", "/r/recv/upload", None),
                                               ("share", "/s/share/add", "sid=tok1")):
                conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
                h = {"Content-Type": "multipart/form-data; boundary=" + boundary}
                if cookie:
                    h["Cookie"] = cookie
                conn.request("POST", path, body, h)
                r = conn.getresponse()
                r.read()
                conn.close()
                self.assertEqual(r.status, 404, path)
        with app.db() as c:
            n = c.execute("SELECT COUNT(*) FROM files WHERE filename='a.txt'").fetchone()[0]
        self.assertEqual(n, 0)
        self.assertEqual(set(os.listdir(app.FILES_DIR)), before)

    def test_bidi_controls_stripped_from_filenames(self):
        # 匿名上传的"发票\u202egnp.exe"不能在页面上显示成"发票exe.png"
        self.assertEqual(app._clean_filename("发票\u202egnp.exe"), "发票gnp.exe")
        self.assertEqual(app._clean_filename("a\u2066b\u2069\u202a.txt"), "ab.txt")
        self.assertEqual(app._clean_filename("中文 😀 名字.txt"), "中文 😀 名字.txt")

    def test_filename_edge_cases(self):
        self.assertEqual(app._clean_filename(".."), "unnamed")
        self.assertEqual(app._clean_filename("a/."), "unnamed")
        long = "名" * 300 + ".mp4"
        out = app._clean_filename(long)
        self.assertEqual(len(out), 200)
        self.assertTrue(out.endswith(".mp4"))
        self.assertEqual(app._view_kind(out), "vid")
        self.assertEqual(len(app._clean_filename("x" * 300)), 200)

    def test_listen_backlog_not_tiny(self):
        # socketserver 默认 listen(5)：并发上传一多，新连接直接被内核 reset
        self.assertGreaterEqual(app.Server.request_queue_size, 128)
        results = []

        def hit():
            try:
                st, _, _ = self.req('GET', '/healthz')
                results.append(st)
            except OSError as e:
                results.append(repr(e))
        ts = [threading.Thread(target=hit) for _ in range(60)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(results, [200] * 60)

    def test_server_header_hides_python_version(self):
        st, h, _ = self.req('GET', '/healthz')
        self.assertEqual(h.get('server'), 'minishare/' + app.VERSION)

    def test_db_and_files_not_world_readable(self):
        # 数据库里有明文密码（管理员可查看），同机其他账号不能读
        os.chmod(app.DB_PATH, 0o644)
        os.chmod(app.FILES_DIR, 0o755)
        app.init_db()  # 升级旧安装时也收紧
        self.assertEqual(os.stat(app.DB_PATH).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(app.FILES_DIR).st_mode & 0o777, 0o700)

    def test_oversized_ids_are_not_500(self):
        big = "9" * 25
        for path in ("/s/share/f/" + big, "/s/share/v/" + big, "/dl/" + big):
            s, _, _ = self.req("GET", path, {"Cookie": "sid=tok1"})
            self.assertEqual(s, 404, path)
        for url, form in (("/api/del_files", {"ids": big}),
                          ("/api/user_remark", {"id": big, "remark": "x"}),
                          ("/api/user_del", {"id": big}),
                          ("/api/user_resetpw", {"id": big, "pw1": "abcd", "pw2": "abcd"}),
                          ("/api/user_pw", {"id": big}),
                          ("/api/share_file_del", {"sid": "share", "id": big}),
                          ("/api/share_file_existing", {"sid": "share", "ids": big})):
            s, _, _ = self.req("POST", url, {"Cookie": "sid=tok1"}, form)
            self.assertIn(s, (200, 400, 404), url)

    def test_negative_content_length_multipart_rejected(self):
        # 回归：负数 Content-Length 曾绕过 if not n 检查，传入 rfile.read(-1) 导致无上限读入内存
        import socket
        now = int(time.time())
        with app.db() as c:
            c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id) VALUES('rneg','receive','t',?,0,1)", (now,))
        sock = socket.create_connection(('127.0.0.1', self.server.server_port), timeout=5)
        try:
            sock.sendall(
                b"POST /r/rneg/upload HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: multipart/form-data; boundary=abc\r\n"
                b"Content-Length: -1\r\n\r\n"
                b"--abc--\r\n"
            )
            resp = sock.recv(4096)
        finally:
            sock.close()
        self.assertTrue(resp.startswith(b"HTTP/1.1 400 "), resp[:80])

    def test_parse_multipart_empty_last_part_at_eof(self):
        # 回归：结尾分界符 "--" 后只有 2 个字节，比 keep+1 短。最后一个是空字段
        # （read_data_mem）或空文件（read_data_file）、且刚好读在块边界上时，
        # buf 里其实已经是完整结尾，之前却抛 BadUpload("truncated data")。
        import io
        boundary = "BOUNDx"

        class SlowReader(io.BytesIO):
            def read(self, n=-1):
                return super().read(1 if n != 0 else 0)

        bodies = (
            # 空字段在最后（read_data_mem）
            (b'--BOUNDx\r\nContent-Disposition: form-data; name="f"; filename="e.txt"\r\n\r\n\r\n'
             b'--BOUNDx\r\nContent-Disposition: form-data; name="a"\r\n\r\n\r\n'
             b'--BOUNDx--', {"a": ""}, [("e.txt", 0)]),
            # 空文件在最后（read_data_file）
            (b'--BOUNDx\r\nContent-Disposition: form-data; name="a"\r\n\r\n\r\n'
             b'--BOUNDx\r\nContent-Disposition: form-data; name="f"; filename="e.txt"\r\n\r\n\r\n'
             b'--BOUNDx--', {"a": ""}, [("e.txt", 0)]),
        )
        for body, want_fields, want_files in bodies:
            fields, files = app.parse_multipart(
                SlowReader(body), len(body), boundary.encode(), 1000)
            self.assertEqual(fields, want_fields)
            self.assertEqual([(f["filename"], f["size"]) for f in files], want_files)
            for fo in files:
                os.unlink(os.path.join(app.FILES_DIR, fo["stored"]))
        # 真正被截断（结尾少一个 "-"）仍然必须拒绝
        broken = (b'--BOUNDx\r\nContent-Disposition: form-data; name="a"\r\n\r\n\r\n'
                  b'--BOUNDx-')
        with self.assertRaises(app.BadUpload):
            app.parse_multipart(SlowReader(broken), len(broken), boundary.encode(), 1000)

    def test_empty_final_file_at_read_chunk_boundary_over_http(self):
        # 回归（真实 HTTP）：匿名接收链接上传一个 0 字节文件，若最后这个 part 的
        # 头部刚好结束在 64KB 读块边界（65536 字节）上，rfile.read 读完头部后
        # buf 为空、剩余只有结尾分界符 39 字节 < keep+1，之前直接 400
        # "上传解析失败: truncated data"，文件根本传不上去。
        import socket
        now = int(time.time())
        with app.db() as c:
            c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id)"
                      " VALUES('rbound','receive','t',?,0,1)", (now,))
        boundary = "----WebKitFormBoundaryABC123xyz"

        def part(name, filename, data):
            head = '--%s\r\nContent-Disposition: form-data; name="%s"' % (boundary, name)
            if filename is not None:
                head += '; filename="%s"\r\nContent-Type: application/octet-stream' % filename
            return (head + "\r\n\r\n").encode() + data + b"\r\n"

        tail = ("--%s--\r\n" % boundary).encode()
        last = part("file", "empty.txt", b"")
        pad = 65536 - (len(part("pad", None, b"")) + len(last) - 2)
        body = part("pad", None, b"P" * pad) + last + tail
        self.assertEqual(len(body) - len(tail) - 2, 65536)
        sock = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5)
        try:
            sock.sendall((
                "POST /r/rbound/upload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                "Content-Type: multipart/form-data; boundary=%s\r\n"
                "Content-Length: %d\r\nConnection: close\r\n\r\n" % (boundary, len(body))
            ).encode() + body)
            resp = b""
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                resp += data
        finally:
            sock.close()
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 "), resp[:160])
        with app.db() as c:
            row = c.execute("SELECT filename, size FROM files WHERE share_id='rbound'").fetchone()
        self.assertEqual((row["filename"], row["size"]), ("empty.txt", 0))

    def test_truncated_form_rejected_and_preserves_note(self):
        # 回归：POST 表单在读满 Content-Length 前断开时，不能静默按截断内容写入（会截断笔记）
        import socket
        nid = app.create_note({"id": 1, "is_admin": True}, "原标")
        app.save_note(nid, {"id": 1, "is_admin": True}, "原标", "完整内容不能丢", 1)
        payload = urlencode({"id": nid, "ver": 2, "title": "新标", "content": "完整新内容" * 50}).encode()
        sock = socket.create_connection(('127.0.0.1', self.server.server_port), timeout=5)
        try:
            sock.sendall(
                b"POST /api/note_save HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Cookie: sid=tok1\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                + ("Content-Length: %d\r\n\r\n" % len(payload)).encode()
                + payload[:30]
            )
            sock.shutdown(socket.SHUT_WR)
            resp = sock.recv(4096)
        finally:
            sock.close()
        self.assertTrue(resp.startswith(b"HTTP/1.1 400 "), resp[:80])
        note = app.get_note(nid)
        self.assertEqual(note["content"], "完整内容不能丢")
        self.assertEqual(note["ver"], 2)

    def test_disp_param_prefers_filename_star(self):
        # 回归：RFC 6266 中 filename= 在前、filename*= 在后时必须优先采用 filename*=
        disp = 'form-data; name="file"; filename="____.txt"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87.txt'
        self.assertEqual(app._disp_param(disp, "filename"), "中文.txt")
        disp2 = 'form-data; name="file"; filename="a\\"b;c.txt"'
        self.assertEqual(app._disp_param(disp2, "filename"), 'a\\"b;c.txt')

    def test_chunk_rejected_while_finishing(self):
        tok = "a" * 32
        self.server._chunk[tok] = {
            "sid": "share", "kind": "add", "filename": "x.bin",
            "size": 0, "chunks": 1, "next": 0, "recvd": 0,
            "tmp": os.path.join(app.FILES_DIR, "chunk_" + tok),
            "expires": time.time() + 3600, "finishing": True,
        }
        s, _, _ = self.req("POST", "/api/chunk?up=%s&i=0" % tok, {"Content-Length": "0"})
        self.assertEqual(s, 400)
        self.assertFalse(os.path.exists(os.path.join(app.FILES_DIR, "chunk_" + tok)))

    def test_chpw_validation_error_returns_400(self):
        s, _, body = self.req("POST", "/api/chpw", {"Cookie": "sid=tok1"},
                              {"new1": "123", "new2": "123"})
        self.assertEqual(s, 400)
        self.assertFalse(json.loads(body)["ok"])

    def test_ext_shares_fmt_tsv_exact_param(self):
        key = app.ext_key()
        s, h, body = self.req("GET", "/api/ext/shares?x=fmt=tsv",
                              {"Authorization": "Bearer " + key})
        self.assertEqual(s, 200)
        self.assertIn("application/json", h["content-type"])
        self.assertTrue(json.loads(body)["ok"])

    def test_db_connection_closes_and_rolls_back(self):
        # 回归：sqlite3.Connection 的 with 不关闭连接，之前每个请求结束后
        # 连接只能等 GC 回收（测试出现大量 unclosed database 警告）。
        with app.db() as c:
            self.assertEqual(c.execute("SELECT 1").fetchone()[0], 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            c.execute("SELECT 1")
        with self.assertRaises(RuntimeError):
            with app.db() as c2:
                c2.execute("INSERT INTO meta(k,v) VALUES('rollback-probe','1')")
                raise RuntimeError("boom")
        with self.assertRaises(sqlite3.ProgrammingError):
            c2.execute("SELECT 1")
        with app.db() as c3:
            row = c3.execute("SELECT v FROM meta WHERE k='rollback-probe'").fetchone()
        self.assertIsNone(row)

    def _raw_exchange(self, payload):
        s = socket.create_connection(('127.0.0.1', self.server.server_port), timeout=5)
        try:
            s.sendall(payload)
            s.settimeout(1.0)
            chunks = []
            while True:
                try:
                    data = s.recv(65536)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)
        finally:
            s.close()

    def test_ambiguous_body_framing_rejected_without_desync(self):
        # 回归：chunked 或重复/非法 Content-Length 的 POST 之前会被当成 0 字节
        # 请求体处理，剩余字节留在 keep-alive 连接里被解析成下一个请求。
        body = b"pw=whatever"
        smuggled = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        chunked = (b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   b"Content-Type: application/x-www-form-urlencoded\r\n"
                   b"Transfer-Encoding: chunked\r\n\r\n"
                   + ("%x\r\n" % len(body)).encode() + body + b"\r\n0\r\n\r\n" + smuggled)
        duplicated = (b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Content-Type: application/x-www-form-urlencoded\r\n"
                      b"Content-Length: 0\r\nContent-Length: " + str(len(body)).encode()
                      + b"\r\n\r\n" + body + smuggled)
        invalid = (b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   b"Content-Type: application/x-www-form-urlencoded\r\n"
                   b"Content-Length: +7\r\n\r\n" + body)
        for payload in (chunked, duplicated, invalid):
            resp = self._raw_exchange(payload)
            self.assertTrue(resp.startswith(b"HTTP/1.1 400 "), resp[:80])
            self.assertEqual(resp.count(b"HTTP/1.1 "), 1, resp[:300])
            self.assertIn(b"Connection: close", resp)
        # 正常表单请求不受影响
        s, _, page = self.req("POST", "/login", {}, {"pw": "wrong"})
        self.assertEqual(s, 200)
        self.assertIn("密码错误".encode("utf-8"), page)

    def test_no_raw_bidi_controls_in_source(self):
        src = Path(__file__).with_name('fileshare.py').read_text(encoding='utf-8')
        for ch in ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                   "\u2066", "\u2067", "\u2068", "\u2069"):
            self.assertNotIn(ch, src)


if __name__ == '__main__':
    unittest.main()
