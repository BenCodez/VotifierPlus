"""Additional end-to-end checks on disposable, local-only servers."""
import socket
import time

from server import wait


def sustained(server):
    for name in ("Café", "玩家", "Игрок", "Zoë_42"):
        server.vote(name, server.token)
    start = time.monotonic()
    for i in range(361):
        time.sleep(max(0, start + i * .5 - time.monotonic()))
        server.record(server.submit(f"Long{i}", server.token, site=f"Site{i % 4}"))
        if i % 60 == 0:
            server.verify()
    print("Verified Unicode V2 events and 361 sustained votes over 180 seconds", flush=True)


def failed_reload(server, port):
    original = server.port
    server.port = port
    server.configure()
    server.console(server.command + " reload", "Failed to reload VotifierPlus")
    server.port = original
    server.reload()
    server.vote("RecoveredPort", server.token)


def listener_recovery(server):
    failed_reload(server, 65536)
    with socket.create_server((server.host, 0)) as occupied:
        failed_reload(server, occupied.getsockname()[1])
        occupied.settimeout(2)
        with socket.create_connection(occupied.getsockname(), timeout=2) as client:
            connection, _ = occupied.accept()
            with connection:
                client.sendall(b"CI")
                connection.settimeout(2)
                with connection.makefile("rb") as stream:
                    if stream.read(2) != b"CI":
                        raise AssertionError("Existing port owner was disrupted")
    print("Verified invalid and occupied port recovery", flush=True)


def shutdown_vote(server):
    # Bungee invokes the probe on the receiver worker. Its final callback
    # waits for listener closure before recording the accepted vote.
    with server.running():
        server.record(server.submit("DrainVote", server.token))
        wait(server.process, lambda: (server.root / "draining").exists(), "active callback")
    if "Forced forwarding shutdown" in server.log.read_text(errors="replace"):
        raise AssertionError("Forced shutdown during drain")
    print("Verified in-flight callback completed during shutdown", flush=True)


def retry_boundaries(proxy, alpha, beta):
    # Start with both destinations offline. Explicitly allow cold retries on
    # beta and disable retries on alpha, with the same previous-success rule.
    proxy.retry_limits = {"alpha": 0, "beta": 1}
    proxy.configure()

    def queued(name):
        fields = proxy.vote(name, proxy.token)
        for target in ("alpha", "beta"):
            wait(proxy.process, lambda: f"Failed to forward vote to {target}" in
                 proxy.log.read_text(errors="replace"), f"failed send to {target}")
        wait(proxy.process, lambda: (proxy.root / name).exists(), "scheduled retry")
        return fields

    with proxy.running():
        queued("QueuedBefore")

    # Warm the JVMs away from the configured targets. Startup time must
    # not consume the one-minute retry window.
    ports = {alpha: alpha.port, beta: beta.port}
    for destination, port in ports.items():
        destination.port = port + 100
        destination.configure()
    with alpha.running(), beta.running():
        with proxy.running():
            started = time.monotonic()
            pending = queued("QueuedAfter")
            for destination, port in ports.items():
                destination.port = port
                destination.reload()
                destination.vote("Ready", destination.token)
            if time.monotonic() - started >= 55:
                raise AssertionError("Backends missed retry window")
            beta.record(pending)
            beta.verify(timeout=100)
            if time.monotonic() - started < 55:
                raise AssertionError("Premature retry")
            time.sleep(3)  # Include both destinations' first retry deadlines.
            fields = proxy.vote("BothRecovered", proxy.token)
            for destination in (alpha, beta):
                destination.record(fields)
                destination.verify()
            print("Verified restart discarded old retry, alpha disabled, beta retried once", flush=True)
