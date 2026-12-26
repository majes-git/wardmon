"""Test-Empfänger: SMTP auf 2525, Push-Dienst auf 9000. Entschlüsselt Push-Nachrichten wie ein echtes Gerät."""
import base64
import email
import email.policy
import json
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import http_ece
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from py_vapid import Vapid02

KEY, AUTH = ec.generate_private_key(ec.SECP256R1()), b"0123456789abcdef"
LOG: list[dict] = []


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Push(BaseHTTPRequestHandler):
    def reply(self, code, data=None):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/keys":
            pub = KEY.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            return self.reply(200, {"p256dh": b64(pub), "auth": b64(AUTH)})
        self.reply(200, LOG)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/gone":
            return self.reply(410)
        assert Vapid02.verify(self.headers["Authorization"]), "VAPID-Signatur ungültig"
        msg = json.loads(http_ece.decrypt(raw, private_key=KEY, auth_secret=AUTH, version="aes128gcm"))
        LOG.append({"at": time.time(), "via": "push", "to": self.path[1:], **msg})
        self.reply(201)

    def log_message(self, *_):
        pass


class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda s: self.wfile.write(s.encode() + b"\r\n")
        say("220 sink")
        while line := self.rfile.readline().decode().strip():
            if line.upper() == "DATA":
                say("354 los")
                data = b""
                while (part := self.rfile.readline()) != b".\r\n":
                    data += part
                m = email.message_from_bytes(data, policy=email.policy.default)
                LOG.append({"at": time.time(), "via": "mail", "to": m["To"], "title": m["Subject"], "body": m.get_content()})
            elif line.upper() == "QUIT":
                return say("221 bye")
            say("250 ok")


threading.Thread(target=socketserver.ThreadingTCPServer(("", 2525), Smtp).serve_forever, daemon=True).start()
ThreadingHTTPServer(("", 9000), Push).serve_forever()
