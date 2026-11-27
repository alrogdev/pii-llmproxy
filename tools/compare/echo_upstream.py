#!/usr/bin/env python3
"""Эхо-апстрим для эксперимента: возвращает тело запроса в base64.

Зачем base64: прокси демаскирует ответы, и если вернуть текст с плейсхолдерами
`<EMAIL_1>` как есть, они превратятся обратно в оригиналы — наблюдать будет нечего.
Кодирование убирает плейсхолдеры из ответа, а клиент их декодирует.
"""

import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        payload = {
            "id": "echo-1",
            "object": "chat.completion",
            "created": 0,
            "model": "echo",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": base64.b64encode(body).decode(),
                },
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
