"""Additional end-to-end checks on disposable, local-only servers."""
from concurrent.futures import ThreadPoolExecutor
from copy import copy
import secrets
import socket
import time
from threading import Event

from server import send, wait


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


def listener_recovery(server):
    # Run in strict mode. Even a rejected proposal that changes credentials
    # and protocol must leave the working listener's policy untouched.
    original = server.config.read_text()
    candidate = secrets.token_hex(24)
    server.private.append(candidate)
    changed = original.replace(server.token, candidate).replace("DisableV1: true", "DisableV1: false")

    def reject_config(contents, name):
        if contents is None:
            server.config.unlink()
        else:
            server.config.write_text(contents)
        server.console(server.command + " reload", "Failed to reload VotifierPlus")
        server.submit("Uncommitted", candidate, reject=True)
        server.submit("StillStrict", reject=True)
        server.vote(name, server.token)

    reject_config(changed.replace(f"port: {server.port}", "port: 65536"), "InvalidPort")
    with socket.create_server((server.host, 0)) as occupied:
        reject_config(changed.replace(f"port: {server.port}", f"port: {occupied.getsockname()[1]}"), "BusyPort")
        occupied.settimeout(2)
        with socket.create_connection(occupied.getsockname(), timeout=2) as client:
            connection, _ = occupied.accept()
            with connection:
                client.sendall(b"CI")
                connection.settimeout(2)
                with connection.makefile("rb") as stream:
                    if stream.read(2) != b"CI":
                        raise AssertionError("Existing port owner was disrupted")
    reject_config(None, "MissingFile")
    reject_config("", "EmptyFile")
    reject_config("host: [broken", "DamagedFile")
    server.reload()
    server.vote("RecoveredPort", server.token)
    print("Verified uninterrupted strict delivery across five failed reloads", flush=True)


def rotate_site(server):
    old = server.sites["Alpha"]
    server.sites["Alpha"] = secrets.token_hex(24)
    server.reload()
    server.submit("OldAlpha", old, site="Alpha", reject=True)
    for site in ("Alpha", "Beta"):
        server.vote("SiteRotation", server.sites[site], site=site)
    server.vote("DefaultKept", server.token)


def rotate_keys(server):
    old = server.root / "previous.der"
    old.write_bytes(server.key.read_bytes())
    with ThreadPoolExecutor(1) as pool:
        # Keep authenticated votes flowing across the actual command.
        def traffic():
            accepted = []
            while not done.is_set() or len(accepted) < 4:
                accepted.append(server.submit(f"Rotate{len(accepted)}", server.token))
                time.sleep(.05)
            return accepted

        done = Event()
        future = pool.submit(traffic)
        try:
            wait(server.process, lambda: len(server.receipts()) > len(server.expected), "rotation traffic")
            server.console(server.command + " generatekeys", "New keys generated")
        finally:
            done.set()
        for fields in future.result():
            server.record(fields)
    server.verify()
    send("OldRSA", old, address=(server.host, server.port), reject=True)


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
        # Keep the original target addresses even while the backends warm up.
        for name, (target, protocol, enabled) in list(proxy.targets.items()):
            snapshot = copy(target)
            snapshot.port = ports[target]
            proxy.targets[name] = (snapshot, protocol, enabled)
        with proxy.running():
            queued("QueuedReload")
            proxy.reload()
            queued("QueuedRemoved")
            saved = proxy.targets.pop("beta")
            proxy.reload()
            proxy.vote("Removed", proxy.token)
            proxy.targets["beta"] = saved
            proxy.reload()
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
            print("Verified restart, reload and removal discarded pending retries", flush=True)
            retry_exhaustion(proxy, alpha, beta)


def retry_exhaustion(proxy, alpha, beta):
    port = beta.port
    beta.port += 100
    beta.reload()
    proxy.retry_limits["beta"] = 2
    proxy.reload()
    # Count TCP attempts directly. Closing before the V2 greeting is an
    # unambiguous failed send, even when repeated log messages are suppressed.
    with socket.create_server((beta.host, port)) as offline:
        alpha.record(proxy.vote("Exhaust", proxy.token))
        for timeout in (10, 80, 10):
            offline.settimeout(timeout)
            connection, _ = offline.accept()
            connection.close()
        alpha.verify()
        offline.settimeout(5)
        try:
            connection, _ = offline.accept()
        except TimeoutError:
            pass
        else:
            connection.close()
            raise AssertionError("Retry exceeded configured limit")
    beta.port = port
    beta.reload()
    fields = proxy.vote("AfterExhaust", proxy.token)
    for target in (alpha, beta):
        target.record(fields)
        target.verify()
    print("Verified retry exhaustion and fresh delivery", flush=True)
