
import json
import os

from communication.client import Client, HttpTransport
from communication.protocol import MODES

pinned = json.load(open(os.environ.get("PQHS_KEYFILE", "keys/server_pub.json")))
url = os.environ.get("PQHS_URL", "http://127.0.0.1:8000")
for mode in MODES:
    t = HttpTransport(url)
    c = Client(t, pinned, mode, mode).connect()
    reply = c.send(b"hello over a quantum-safe channel")
    print(f"{mode:9s} reply={reply!r}  bytes_out={t.bytes_out} bytes_in={t.bytes_in}")
    t.close()
