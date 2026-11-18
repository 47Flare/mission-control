"""Non-sensitive static upstream used only to demonstrate Gateway DEV routing."""
from wsgiref.simple_server import WSGIRequestHandler, make_server


class QuietHandler(WSGIRequestHandler):
    def log_message(self, _format, *args):
        # Paths/queries are application input and must not end up in service logs.
        return


def app(environ, start_response):
    if environ.get("PATH_INFO") == "/health":
        status, body = "200 OK", b"synthetic-upstream-ok\n"
    elif environ.get("REQUEST_METHOD") in {"GET", "HEAD"}:
        status = "200 OK"
        body = (b"<!doctype html><meta charset=utf-8><title>Atlas Gateway DEV</title>"
                b"<h1>Synthetic protected application</h1>"
                b"<p>Request reached the fixed upstream after live Core authorization.</p>")
    else:
        status, body = "405 Method Not Allowed", b"method-not-allowed\n"
    start_response(status, [("Content-Type", "text/html; charset=utf-8"),
                            ("Content-Length", str(len(body))),
                            ("Cache-Control", "no-store")])
    return [] if environ.get("REQUEST_METHOD") == "HEAD" else [body]


if __name__ == "__main__":
    make_server("127.0.0.1", 18774, app, handler_class=QuietHandler).serve_forever()
