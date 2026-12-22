"""Upgrade, listener settings and multi-server delivery on the existing live jobs."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import socket
import time
from zipfile import ZipFile

from prepare import download, prepare
from server import PLUGINS, Server, wait
from resilience import retry_boundaries


def backend(parent, name, index, version="26.4.1"):
    root = parent.root / name
    root.mkdir()
    prepare(root, "paper", version)
    with (root / "server.properties").open("a") as props:
        print(f"server-port={25566 + index}", file=props)
    server = Server(root, "paper", 18200 + index)
    server.configure()
    return server


def client_permissions(server):
    client = server.root / "client"
    client.mkdir()
    shutil.copy(Path(__file__).with_name("permissions.cjs"), client)
    subprocess.run(["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
                    "mineflayer@4.39.1"], cwd=client, check=True, timeout=150)
    public = server.public.read_bytes()
    subprocess.run(["node", "permissions.cjs"], cwd=client, check=True, timeout=180)
    if public != server.public.read_bytes():
        raise AssertionError("A player changed the RSA key")
    server.record("ClientSite AllowedCI Address TestVote")
    server.verify()
    server.vote("AfterCommands")
    print("Verified denied and permitted player commands", flush=True)


def upgrade(parent, version):
    checksums = {
        "1.3": "ac727e4071a9ffa563fcab58b7f129bf7eb38e115e6b61b4309115b630637ad2",
        "1.4.3": "42015fc6fc45f9b865d6c3caa669b621902dbcbcaeaa7d98cfeec8a0dee388d0",
    }
    server = backend(parent, "previous-" + version, 0, "1.21.8")
    jar = server.plugins / "VotifierPlus.jar"
    download("https://nexus.bencodez.com/repository/maven-releases/com/bencodez/"
             f"votifierplus/{version}/votifierplus-{version}.jar", jar)
    if hashlib.sha256(jar.read_bytes()).hexdigest() != checksums[version]:
        raise AssertionError(f"Unexpected {version} artifact")
    with ZipFile(jar) as archive:
        server.template = archive.read("config.yml").decode().replace("\r\n", "\n")
    server.legacy = version == "1.3"
    if server.legacy:
        server.config.write_text(server.template.replace("host: 0.0.0.0", "host: 127.0.0.1").replace(
            "port: 8192", f"port: {server.port}"))
    else:
        server.configure()
    # The old release predates the optional diagnostics accessor.
    (server.plugins / "BukkitProbe.jar").unlink()
    with server.running(old=True):
        if f"Enabling VotifierPlus v{version}" not in server.log.read_text(errors="replace"):
            raise AssertionError("Previous version not enabled")
    if not server.public.exists() or (not server.legacy and server.token not in server.config.read_text()):
        raise AssertionError("Old installation did not retain credentials")
    for name in ("VotifierPlus.jar", "BukkitProbe.jar"):
        shutil.copy(PLUGINS / name, server.plugins)
    if not server.legacy:
        # Disposable Paper server bound to loopback only.
        with (server.root / "server.properties").open("a") as props:
            print("\nonline-mode=false\nenforce-secure-profile=false", file=props)
    with server.running():
        server.vote("UpgradeV1")
        if not server.legacy:
            server.vote("UpgradeV2", server.token)
            client_permissions(server)
    print(f"Verified upgrade from {version} on Paper 1.21.8")


def paper(server):
    upgrade(server, "1.3")
    upgrade(server, "1.4.3")
    server.strict = False
    server.throttle = server.trusted = True
    for level in ("INFO", "EXTRA", "DEV"):
        server.debug = level
        server.configure()
        with server.running():
            server.vote("TrustedPeer", server.token, proxy=True)
            if level == "INFO":
                for _ in range(2):
                    server.submit("Rejected", "temporary-wrong-token", reject=True)
                # The greeting precedes the per-client decision. A correctly
                # signed vote must get no OK and must not reach the event probe.
                server.submit("WhileBlocked", server.token, reject=True)
                wait(server.process, lambda: "Votifier throttling" in server.log.read_text(errors="replace"),
                     "configured throttle")
                time.sleep(3.5)
                server.vote("Recovered", server.token)
        if "Accepted connection from:" not in server.log.read_text(errors="replace"):
            raise AssertionError(f"Missing debug evidence for {level}")
    print("Verified throttle expiry, trusted source, debug levels and credential redaction")
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::1", 0))
    except OSError as error:
        print("IPv6 loopback unavailable", error)
        return
    server.host = "::1"
    server.configure()
    with server.running():
        server.vote("IPv6", server.token)
        # Forward over IPv6 to a second live Paper receiver.
        peer = backend(server, "ipv6", 1)
        peer.host = "::1"
        peer.targets = {"destination": (server, 2, True)}
        peer.configure()
        with peer.running():
            server.record(peer.vote("ForwardIPv6", peer.token))
            server.verify()


def failed_forwarding_reload(proxy, alpha, beta):
    # Propose disabling both targets with an occupied listener port. Keep
    # proxy.targets unchanged so the receipt check requires both old names.
    original = proxy.config.read_text()
    try:
        with socket.create_server((proxy.host, 0)) as occupied:
            header, targets = original.split("\nForwarding:\n", 1)
            if targets.count("    Enabled: true") != 2:
                raise AssertionError("Expected two active forwarding targets")
            header = header.replace(f"port: {proxy.port}", f"port: {occupied.getsockname()[1]}")
            proxy.config.write_text(header + "\nForwarding:\n" +
                                    targets.replace("    Enabled: true", "    Enabled: false"))
            proxy.console(proxy.command + " reload", "Failed to reload VotifierPlus")
            fields = proxy.vote("KeptTargets", proxy.token)
            for destination in (alpha, beta):
                destination.record(fields)
                destination.verify()
    finally:
        proxy.config.write_text(original)
    print("Verified both forwarding routes survived failed reload", flush=True)


def proxies(proxy):
    alpha = backend(proxy, "alpha", 0)
    beta = backend(proxy, "beta", 1)
    beta.strict = True
    beta.configure()
    with alpha.running():
        proxy.targets = {"alpha": (alpha, 1, True), "beta": (beta, 2, True)}
        proxy.configure()
        with proxy.running():
            with beta.running():
                proxy.submit("InvalidForward", "temporary-wrong-token", reject=True)
                fields = proxy.vote("Both", proxy.token)
                for server in (alpha, beta):
                    server.record(fields)
                    server.verify()
                print("Verified RSA and signed forwarding to two Paper servers", flush=True)
                failed_forwarding_reload(proxy, alpha, beta)
                if proxy.platform == "velocity":
                    proxy.targets["beta"] = (beta, 2, False)
                    proxy.reload()
                    alpha.record(proxy.vote("OnlyAlpha", proxy.token))
                    alpha.verify()
                    # Remove alpha, add a new destination, then change its address and protocol.
                    proxy.targets = {"active": (beta, 2, True)}
                    proxy.reload()
                    beta.record(proxy.vote("OnlyBeta", proxy.token))
                    beta.verify()
                    proxy.targets["active"] = (alpha, 1, True)
                    proxy.reload()
                    alpha.record(proxy.vote("Retargeted", proxy.token))
                    alpha.verify()
                    return
            # The first successful write qualifies beta for its default retry.
            # Keep alpha online and prove it does not get the same vote twice.
            fields = proxy.vote("Outage", proxy.token)
            alpha.record(fields)
            alpha.verify()
            wait(proxy.process, lambda: "Failed to forward vote to beta" in
                 proxy.log.read_text(errors="replace"), "failed delivery to beta")
            beta.record(fields)
            with beta.running():
                beta.verify(timeout=100)
                fields = proxy.vote("Restored", proxy.token)
                for server in (alpha, beta):
                    server.record(fields)
                    server.verify()
                print("Verified retry to beta and exactly-once delivery on alpha", flush=True)
    retry_boundaries(proxy, alpha, beta)
