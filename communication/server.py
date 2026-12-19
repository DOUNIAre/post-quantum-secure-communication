"""FastAPI wrapper around the protocol Server.
   uvicorn communication.server:app --port 8000        (ONE worker: state lives in memory)
env: PQHS_SUPPORTED=classical,pqc,hybrid  PQHS_MIN_MODE=classical
     PQHS_KEYFILE=keys/server_pub.json     PQHS_POLICY_API=1  (experiments only)
"""
import json
import os

from fastapi import FastAPI

from communication.protocol import MODES, Server, ServerIdentity


def create_app(server: Server) -> FastAPI:
    app = FastAPI(title="pqhs-v0 demo server")

    @app.post("/hello")
    def hello(ch: dict):
        return server.handle_hello(ch)

    @app.post("/message")
    def message(body: dict):
        return server.handle_message(body.get("session_id"), body.get("msg", {}))

    @app.get("/pubkeys")
    def pubkeys():
        return server.identity.public()

    if os.environ.get("PQHS_POLICY_API") == "1":      # unauthenticated: experiments only!
        @app.post("/policy")
        def policy(body: dict):
            if "min_mode" in body:
                server.min_mode = body["min_mode"]
            if "supported" in body:
                server.supported = [m for m in body["supported"] if m in MODES]
            return {"min_mode": server.min_mode, "supported": server.supported}

    return app


_identity = ServerIdentity()
_server = Server(_identity,
                 os.environ.get("PQHS_SUPPORTED", ",".join(MODES)).split(","),
                 os.environ.get("PQHS_MIN_MODE", "classical"))
_keyfile = os.environ.get("PQHS_KEYFILE", "keys/server_pub.json")
os.makedirs(os.path.dirname(_keyfile) or ".", exist_ok=True)
with open(_keyfile, "w") as f:
    json.dump(_identity.public(), f)               # stands in for out-of-band key pinning
app = create_app(_server)
