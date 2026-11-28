#!/usr/bin/env python3
"""Upstream-заглушка для оценки llm-proxy-pii-rust (L2).

Склеивает содержимое всех message.content запроса в один ответ OpenAI-схемы.
Работает в паре с docker-compose.rust-eval.yml: rust-raw (PII_DEBUG_SKIP_DEMASK)
отдаёт маскированный текст наружу — по нему восстанавливаются спаны;
rust-prod (обычный) демаскирует ответ — по нему проверяется round-trip.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Echo(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        parts = []
        for msg in body.get("messages", []):
            c = msg.get("content")
            if isinstance(c, str):
                parts.append(c)
        text = "".join(parts)
        resp = {
            "id": "chatcmpl-echo", "object": "chat.completion", "created": 0,
            "model": body.get("model", "echo"),
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
        out = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args, **kwargs):  # тишина в логах
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Echo).serve_forever()
