"""Nachgebaute Proxmox-API mit den Feldern, die der Abgleich nutzt. Aufbau nach dem Quellcode von pve-manager."""
import json
import re
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "monitoring@pve!icinga=geheim"
GIB = 2**30


class Cluster:
    """nodes: Name -> Adresse. Ein einzelner Server ist ein Cluster ohne Namen."""

    def __init__(self, name: str, nodes: dict[str, str]):
        self.name, self.nodes = name, nodes
        self.online = set(nodes)
        self.quorate = self.permitted = True
        self.guests: dict[int, dict] = {}
        self.storages: dict[tuple[str, str], dict] = {(n, "local"): {"disk": 20 * GIB, "maxdisk": 100 * GIB} for n in nodes}
        self.servers: dict[str, ThreadingHTTPServer] = {}
        self.fingerprints = {}
        for n in nodes:
            self.start(n)

    def guest(self, vmid, name, node, status="running", type="qemu", ip="", onboot=0, **more):
        self.guests[vmid] = {"vmid": vmid, "name": name, "node": node, "status": status, "type": type, "template": 0,
                             "ip": ip, "onboot": onboot, **more}

    def start(self, node: str) -> None:
        d = tempfile.mkdtemp()
        if node not in self.fingerprints:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k", "-out", f"{d}/c",
                            "-days", "9", "-subj", f"/CN={node}"], check=True, capture_output=True)
            out = subprocess.run(["openssl", "x509", "-in", f"{d}/c", "-noout", "-fingerprint", "-sha256"], check=True,
                                 capture_output=True, text=True).stdout
            self.tls = getattr(self, "tls", {}) | {node: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)}
            self.tls[node].load_cert_chain(f"{d}/c", f"{d}/k")
            self.fingerprints[node] = out.strip().partition("=")[2]
        cluster = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get("Authorization") != f"PVEAPIToken={TOKEN}":
                    return self.answer(401)
                data = cluster.answer(node, self.path.removeprefix("/api2/json"))
                self.answer(500 if data is None else 200, data)

            def answer(self, code, data=None):
                body = json.dumps({"data": data}).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        s = ThreadingHTTPServer((self.nodes[node], 8006), Handler)
        s.socket = self.tls[node].wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        self.servers[node] = s
        self.online.add(node)

    def stop(self, node: str) -> None:
        self.online.discard(node)
        s = self.servers.pop(node)
        s.shutdown()
        s.server_close()

    def answer(self, node: str, path: str):
        if path == "/cluster/status":
            head = [{"type": "cluster", "name": self.name, "quorate": int(self.quorate)}] if self.name else []
            return head + [{"type": "node", "name": n, "ip": ip, "online": int(n in self.online), "local": int(n == node)}
                           for n, ip in self.nodes.items()]
        if path == "/cluster/resources":
            out = []
            for g in self.guests.values() if self.permitted else ():
                g = {k: v for k, v in g.items() if k not in ("ip", "onboot", "net0")}
                if g["node"] not in self.online or g["status"] == "unknown":
                    g["status"] = "unknown"
                    del g["name"]
                out.append(g)
            for n in self.nodes:
                up = n in self.online
                out.append({"type": "node", "node": n, "status": "online" if up else "offline", "mem": 40 * GIB,
                            "maxmem": 64 * GIB, "disk": 10 * GIB, "maxdisk": 50 * GIB})
            for (n, name), v in self.storages.items():
                out.append({"type": "storage", "node": n, "storage": name, "shared": 0,
                            "status": "available" if v.get("maxdisk") else "unknown", **v})
            return out
        if m := re.fullmatch(r"/nodes/([^/]+)/(qemu|lxc)/(\d+)/(.+)", path):
            g = self.guests[int(m[3])]
            if m[4] == "config":
                return {k: g[k] for k in ("onboot", "net0") if g.get(k)}
            if not g["ip"]:
                return None
            if m[4] == "interfaces":
                return [{"name": "lo", "inet": "127.0.0.1/8"}, {"name": "eth0", "inet": g["ip"] + "/24"}]
            return {"result": [{"name": "lo", "ip-addresses": [{"ip-address": "127.0.0.1"}]},
                               {"name": "docker0", "ip-addresses": [{"ip-address": "172.17.0.1"}]},
                               {"name": "ens18", "ip-addresses": [{"ip-address": "fe80::1"}, {"ip-address": g["ip"]}]}]}
        return None
