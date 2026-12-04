"""Runtime agent entry point: ``python3.14 -m agent.main``."""

import signal
import threading

from agent import credential_server, servers, telemetry
from agent.runtime import Runtime


def main() -> None:
    rt = Runtime()
    credential_server.start(rt.creds)
    hook_server = servers.serve(servers.HOOK_PORT, servers.make_hook_handler(rt))
    app_server = servers.serve(servers.APP_PORT, servers.make_app_handler(rt))
    threading.Thread(target=hook_server.serve_forever, name="hooks", daemon=True).start()
    threading.Thread(target=app_server.serve_forever, name="app", daemon=True).start()
    rt.warm_up()
    telemetry.log("info", "runtime agent listening", hookPort=servers.HOOK_PORT, appPort=servers.APP_PORT)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    if rt.worker:
        rt.worker.stop()


if __name__ == "__main__":
    main()
