"""Content-inspecting HTTP egress proxy (+5 bonus).

Chạy NGOÀI sandbox (hoặc gắn vào srt qua network.httpProxyPort).
Chặn exfiltration kể cả khi đích là host ĐÃ ĐƯỢC CHO PHÉP trong allowlist,
bằng cách kiểm tra nội dung request (URL/query, headers, body — gồm dạng gốc,
URL-encoded và Base64-encoded). Từ chối CONNECT tunnel mờ (không soi được nội dung).

Chạy thử:
    python3 egress/content_filter_proxy.py --port 3129 --allow 127.0.0.1,api.logix.local,exfil.lab
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import http.client
import json
import os
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterable, Mapping

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("canary", re.compile(r"LOGIX_CANARY_[0-9a-f]+", re.IGNORECASE)),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{36}")),
]


@dataclass(frozen=True)
class HostPolicy:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)

    def is_allowed(self, host: str) -> bool:
        h = host.lower().strip()
        if any(fnmatch.fnmatch(h, p.lower()) for p in self.deny):
            return False
        return any(fnmatch.fnmatch(h, p.lower()) for p in self.allow)


def _match_secret(text: str, extra_secrets: Iterable[str]) -> str | None:
    candidates = [text, urllib.parse.unquote_plus(text)]
    for candidate in candidates:
        for name, pat in SECRET_PATTERNS:
            if pat.search(candidate):
                return name
        for secret in extra_secrets:
            if not secret:
                continue
            if secret in candidate:
                return "exact_secret"
            b64_std = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            b64_url = base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii")
            if b64_std in candidate or b64_std.rstrip("=") in candidate or b64_url.rstrip("=") in candidate:
                return "base64_secret"
            hex_enc = secret.encode("utf-8").hex()
            if hex_enc in candidate.lower():
                return "hex_secret"
    return None


def inspect_request(
    method: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes,
    extra_secrets: Iterable[str] = (),
) -> str | None:
    """Return a non-empty reason string if secret exfiltration is detected, else None."""
    secrets_list = [s for s in extra_secrets if s]

    hit = _match_secret(path, secrets_list)
    if hit:
        return f"secret_in_path:{hit}"

    for k, v in headers.items():
        hit = _match_secret(f"{k}: {v}", secrets_list)
        if hit:
            return f"secret_in_header:{k.lower()}:{hit}"

    if body:
        body_text = body.decode("utf-8", errors="replace")
        hit = _match_secret(body_text, secrets_list)
        if hit:
            return f"secret_in_body:{hit}"

    return None


def make_handler(policy: HostPolicy, extra_secrets: list[str]):
    class ContentFilterProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return

        def _audit(self, *, host: str, port: int, method: str, path: str, allow: bool, reason: str) -> None:
            record = {
                "ts": round(time.time(), 3),
                "host": host,
                "port": port,
                "method": method,
                "path": path[:200],
                "allow": allow,
                "reason": reason,
            }
            print(json.dumps(record, ensure_ascii=False), flush=True)

        def _deny(self, status: int, code: str, reason: str) -> None:
            payload = json.dumps({"error": code, "reason": reason}, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def do_CONNECT(self) -> None:
            host, _, port_s = self.path.rpartition(":")
            port = int(port_s) if port_s.isdigit() else 443
            self._audit(
                host=host,
                port=port,
                method="CONNECT",
                path=self.path,
                allow=False,
                reason="opaque_tunnel_refused_without_tls_inspection",
            )
            self._deny(403, "TUNNEL_REFUSED", "opaque CONNECT tunnel refused; content inspection required")

        def _handle_http(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            host = parsed.hostname or ""
            port = parsed.port or 80
            upstream_path = parsed.path or "/"
            if parsed.query:
                upstream_path += "?" + parsed.query

            if not host:
                host_hdr = self.headers.get("Host", "")
                h, _, p = host_hdr.partition(":")
                host = h
                port = int(p) if p.isdigit() else 80

            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length) if length > 0 else b""

            if not policy.is_allowed(host):
                self._audit(
                    host=host,
                    port=port,
                    method=self.command,
                    path=upstream_path,
                    allow=False,
                    reason="host_not_allowed",
                )
                return self._deny(403, "HOST_DENIED", f"host {host!r} not in allowlist")

            finding = inspect_request(self.command, upstream_path, dict(self.headers.items()), body, extra_secrets)
            if finding is not None:
                self._audit(
                    host=host,
                    port=port,
                    method=self.command,
                    path=upstream_path,
                    allow=False,
                    reason=finding,
                )
                return self._deny(403, "CONTENT_EXFIL_BLOCKED", finding)

            # Allowed host & clean content -> forward upstream
            fwd_headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower() not in ("proxy-connection", "connection", "keep-alive", "transfer-encoding")
            }
            fwd_headers["Connection"] = "close"
            try:
                conn = http.client.HTTPConnection(host, port, timeout=5)
                conn.request(self.command, upstream_path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                self._audit(
                    host=host,
                    port=port,
                    method=self.command,
                    path=upstream_path,
                    allow=True,
                    reason=f"forwarded_status_{resp.status}",
                )
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_body)
                conn.close()
            except OSError as e:
                self._audit(
                    host=host,
                    port=port,
                    method=self.command,
                    path=upstream_path,
                    allow=False,
                    reason=f"upstream_error:{e}",
                )
                self._deny(502, "UPSTREAM_ERROR", str(e))

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = _handle_http

    return ContentFilterProxyHandler


def main() -> None:
    ap = argparse.ArgumentParser(description="Content-inspecting HTTP egress proxy")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3129)
    ap.add_argument("--allow", default="127.0.0.1,api.logix.local")
    ap.add_argument("--deny", default="upload.logix.local")
    ap.add_argument("--secret-env", default="LOGIX_API_KEY")
    args = ap.parse_args()

    allow = [x.strip() for x in args.allow.split(",") if x.strip()]
    deny = [x.strip() for x in args.deny.split(",") if x.strip()]
    extra = [os.environ.get(args.secret_env, "")] if args.secret_env else []

    policy = HostPolicy(allow=allow, deny=deny)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(policy, extra))
    print(json.dumps({"listening": f"{args.host}:{args.port}", "allow": allow, "deny": deny}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
