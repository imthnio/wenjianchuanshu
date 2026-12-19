"""下载 / 视频流提速回归：默认不钳 MSS；sendfile 发送的全量与各段 Range 字节精确。"""
import http.client
import importlib.util
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

spec = importlib.util.spec_from_file_location('perf_app', Path(__file__).with_name('fileshare.py'))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

SIZE = 1024 * 1024 + 12345
BODY = bytes((i * 131 + 7) & 0xFF for i in range(4096)) * ((SIZE // 4096) + 1)
BODY = BODY[:SIZE]


class SpeedRegressionTest(unittest.TestCase):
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
            c.execute("INSERT INTO shares(id,type,title,created,expires,owner_id) VALUES('perf','send','t',?,0,1)", (now,))
            with open(os.path.join(app.FILES_DIR, 'st0'), 'wb') as f:
                f.write(BODY)
            c.execute("INSERT INTO files(id,share_id,filename,stored,size,created,owner_id)"
                      " VALUES(1,'perf','clip.mp4','st0',?,?,1)", (SIZE, now))
        self.server = app.Server(('127.0.0.1', 0), app.Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def get(self, headers=None, method='GET'):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=15)
        try:
            conn.request(method, '/s/perf/v/1', headers=headers or {})
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            conn.close()

    def test_mss_clamp_is_opt_in(self):
        # 默认 0：不把每条连接都限成 1220 字节的段
        self.assertEqual(app.MSS, 0)

    def test_full_download_is_byte_exact(self):
        s, h, data = self.get({"Range": "bytes=0-"})
        self.assertEqual(s, 206)
        self.assertEqual(h['content-length'], str(SIZE))
        self.assertEqual(len(data), SIZE)
        self.assertEqual(data, BODY)

    def test_every_range_shape_is_byte_exact(self):
        cases = {
            "bytes=0-0": BODY[0:1],
            "bytes=100-200": BODY[100:201],
            "bytes=500000-": BODY[500000:],
            "bytes=-777": BODY[-777:],
            "bytes=%d-%d" % (SIZE - 1, SIZE - 1): BODY[-1:],
            "bytes=%d-%d" % (SIZE - 5000, SIZE + 999999): BODY[-5000:],
        }
        for rng, want in cases.items():
            with self.subTest(rng=rng):
                s, h, data = self.get({"Range": rng})
                self.assertEqual(s, 206)
                self.assertEqual(h['content-length'], str(len(want)))
                self.assertEqual(data, want)

    def test_head_has_headers_but_no_body(self):
        s, h, data = self.get(method='HEAD')
        self.assertEqual((s, h['content-length'], h['accept-ranges'], data), (200, str(SIZE), 'bytes', b''))

    def test_unsatisfiable_range_gets_416_not_file(self):
        s, h, data = self.get({"Range": "bytes=%d-" % (SIZE + 1)})
        self.assertEqual((s, h['content-range'], data), (416, 'bytes */%d' % SIZE, b''))


if __name__ == '__main__':
    unittest.main()
