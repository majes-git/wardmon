"""Lasttest für das Agent-Gateway: viele simulierte Agenten, je Runde ein Bericht. Läuft im Container agent-gateway:
docker compose exec -T agent-gateway python - <Token> <Anzahl> < testenv/last_agenten.py"""
import asyncio
import sys
import time

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

TOKEN, COUNT = sys.argv[1], int(sys.argv[2])
KEY = ec.generate_private_key(ec.SECP256R1())
CSR = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(KEY, hashes.SHA256()) \
    .public_bytes(serialization.Encoding.PEM).decode()


def report(info, cpu):
    disks = [{"path": p, "total": 100 * 2**30, "used": 40 * 2**30, "free": 60 * 2**30, "inodes": 3} for p in ("/", "/var", "/srv")]
    return {"time": int(time.time()), "info": info, "uptime": 99999, "cpu": cpu, "mem_total": 2**34, "mem_used": 2**33,
            "filesystems": disks, "docker": [{"name": f"c{i}", "image": "x", "state": "running", "status": "Up"} for i in range(9)],
            "updates": {"checked": 1, "total": 3, "security": 0, "names": ["a", "b", "c"]}}


async def main():
    limit = asyncio.Semaphore(50)
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8000", timeout=60) as c:
        async def one(i):
            info = {"hostname": f"last-{COUNT}-{i:04d}", "ips": ["10.9.9.9"], "address": "10.9.9.9", "os": "linux", "platform": "debian"}
            async with limit:
                r = await c.post("/agent/v1/enroll", json={"token": TOKEN, "csr": CSR, "rolle": "server", "info": info})
                r.raise_for_status()
                cert = x509.load_pem_x509_certificate(r.json()["certificate"].encode())
                return info, cert.subject.rfc4514_string()

        async def send(agent, cpu):
            async with limit:
                t = time.time()
                r = await c.post("/agent/v1/report", json=report(agent[0], cpu), headers={"X-Agent-Subject": agent[1]})
                r.raise_for_status()
                return time.time() - t
        t = time.time()
        agents = await asyncio.gather(*map(one, range(COUNT)))
        print(f"{COUNT} registriert in {time.time() - t:.0f} s", flush=True)
        for name, cpu in (("Erster Bericht", 5), ("Folgebericht", 6), ("Alle mit Warnung", 95)):
            t = time.time()
            took = sorted(await asyncio.gather(*(send(a, cpu) for a in agents)))
            print(f"{name}: {time.time() - t:.0f} s, einzeln 95 % unter {took[int(.95 * COUNT)]:.1f} s", flush=True)

asyncio.run(main())
