"""接收本机窗口的 JSON 会话与业务请求。"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import re
import socket
from threading import BoundedSemaphore

from .types import Error, canonical, fail, parse, unauthenticated

BODY_LIMIT = 65_536
ALLOWED_PATHS = {"/session", "/recheck", "/call"}
LENGTH = re.compile(r"[0-9]{1,12}\Z", re.ASCII)
LOGGER = logging.getLogger(__name__)


class Handler(BaseHTTPRequestHandler):
    """让每条连接只服务一次，不记录操作凭据。"""

    server_version = "ChannelGuard/1.0"
    sys_version = ""

    def setup(self):
        self.request.settimeout(6)
        super().setup()

    def log_message(self, format_string, *arguments):
        return

    def handle(self):
        self.close_connection = True
        self.handle_one_request()

    def reply(self, status, response):
        text = canonical(response).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(text)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if status == 405:
            self.send_header("Allow", "POST")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="channelguard"')
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(text)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": {"code": "protocol", "message": "HTTP 请求格式无效"}})

    def read_document(self):
        host = self.headers.get_all("Host", [])
        if len(host) != 1 or host[0] not in {"127.0.0.1", f"127.0.0.1:{self.server.server_port}"}:
            fail("host", "只接受本机回环目标")
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding") or len(lengths) != 1 or not LENGTH.fullmatch(lengths[0]):
            fail("framing", "需要预先声明的单一内容长度")
        count = int(lengths[0])
        if count > BODY_LIMIT:
            fail("body_limit", "请求过大", 413)
        media = self.headers.get_all("Content-Type", [])
        if (len(media) != 1 or self.headers.get_content_type() != "application/json"
                or self.headers.get_content_charset() not in {None, "utf-8"}
                or self.headers.get("Content-Encoding", "identity") != "identity"):
            fail("media", "仅接受未压缩的 UTF-8 JSON", 415)
        raw = self.rfile.read(count)
        if len(raw) != count:
            fail("incomplete", "内容尚未完整传输")
        return parse(raw)

    def session(self):
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1:
            unauthenticated()
        prefix, _, token = headers[0].partition(" ")
        if prefix.casefold() != "bearer" or not token:
            unauthenticated()
        return token

    def dispatch(self):
        if len(self.path) > 120:
            fail("target_size", "请求路径过长", 414)
        if self.path not in ALLOWED_PATHS:
            fail("not_found", "接口不存在", 404)
        if self.command != "POST":
            fail("method", "该接口仅支持 POST", 405)
        app = self.server.application
        if self.path == "/session":
            return app.signin(self.read_document())
        token, body = self.session(), self.read_document()
        if self.path == "/recheck":
            return app.recheck(token, body)
        return app.call(token, body)

    def process(self):
        try:
            body, status = {"data": self.dispatch()}, 200
        except Error as error:
            body, status = {"error": {"code": error.kind, "message": error.message}}, error.status
        except socket.timeout:
            body, status = {"error": {"code": "timeout", "message": "读取超时"}}, 408
        except Exception as error:
            LOGGER.error("请求处理错误：%s", type(error).__name__)
            body, status = {"error": {"code": "internal", "message": "服务暂时不可用"}}, 500
        self.reply(status, body)

    do_POST = process
    do_GET = process
    do_HEAD = process
    do_PUT = process
    do_DELETE = process
    do_PATCH = process
    do_OPTIONS = process


class LocalServer(ThreadingHTTPServer):
    """仅监听回环并控制并发占用。"""

    daemon_threads = True

    def __init__(self, port, application):
        self.application = application
        self.capacity = BoundedSemaphore(16)
        super().__init__(("127.0.0.1", port), Handler)

    def process_request(self, request, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.capacity.release()

    def handle_error(self, request, address):
        LOGGER.warning("本机连接中断")
