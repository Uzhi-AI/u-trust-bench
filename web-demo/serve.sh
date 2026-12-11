#!/usr/bin/env bash
# Standalone static server with GZip & ETag for UTrustBench Web Demo & Leaderboard.
# Usage: bash web-demo/serve.sh [port] [bind_host]
set -euo pipefail

PORT="${1:-8088}"
HOST="${2:-127.0.0.1}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "===================================================================="
echo " UTrustBench Interactive Web Demo (GZip + ETag)"
echo "  Web Demo Portal : http://${HOST}:${PORT}/web-demo/"
echo "  v1.0 Leaderboard: http://${HOST}:${PORT}/leaderboard/"
echo "===================================================================="

exec python3 - "${PORT}" "${HOST}" "${REPO_ROOT}" <<'PY'
import functools
import gzip
import http.server
import sys
from pathlib import Path

port, host, directory = int(sys.argv[1]), sys.argv[2], sys.argv[3]
COMPRESSIBLE_EXTS = {".html", ".htm", ".js", ".mjs", ".css", ".json", ".svg", ".txt", ".md", ".xml"}
_GZIP_CACHE: dict[tuple[str, int, int], bytes] = {}


class FastStaticHandler(http.server.SimpleHTTPRequestHandler):
    def _send_cached_file(self, send_body: bool) -> None:
        fs_path = Path(self.translate_path(self.path))
        if fs_path.is_dir():
            for idx in ("index.html", "index.htm"):
                cand = fs_path / idx
                if cand.is_file():
                    fs_path = cand
                    break
            else:
                if send_body:
                    super().do_GET()
                else:
                    super().do_HEAD()
                return
        if not fs_path.is_file():
            self.send_error(404, "File not found")
            return
        st = fs_path.stat()
        ext = fs_path.suffix.lower()
        etag = f'W/"{st.st_mtime_ns:x}-{st.st_size:x}"'
        cc = "no-cache" if ext in (".html", ".htm") else "public, max-age=3600"
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cc)
            self.send_header("Vary", "Accept-Encoding")
            self.end_headers()
            return
        ctype = self.guess_type(str(fs_path))
        accept_enc = (self.headers.get("Accept-Encoding") or "").lower()
        use_gzip = ("gzip" in accept_enc) and (ext in COMPRESSIBLE_EXTS) and (st.st_size >= 512)
        if use_gzip:
            cache_key = (str(fs_path), st.st_mtime_ns, st.st_size)
            payload = _GZIP_CACHE.get(cache_key)
            if payload is None:
                if len(_GZIP_CACHE) > 256:
                    _GZIP_CACHE.clear()
                payload = gzip.compress(fs_path.read_bytes(), compresslevel=6)
                _GZIP_CACHE[cache_key] = payload
        else:
            payload = fs_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", cc)
        self.send_header("Vary", "Accept-Encoding")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if send_body:
            self.wfile.write(payload)

    def do_GET(self) -> None:
        self._send_cached_file(send_body=True)

    def do_HEAD(self) -> None:
        self._send_cached_file(send_body=False)


handler = functools.partial(FastStaticHandler, directory=directory)
with http.server.ThreadingHTTPServer((host, port), handler) as httpd:
    httpd.serve_forever()
PY
