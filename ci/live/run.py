"""One platform per job. Reuse each installation for lifecycle tests."""
import base64
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import time
from threading import Event

from prepare import prepare
from server import Server, wait
from resilience import listener_recovery, rotate_keys, rotate_site, shutdown_vote, sustained


def commands(server):
    if server.kind == "Bukkit":
        server.console("votifierplus help", "GenerateKeys")
    aliases = [server.command]
    if server.kind == "Velocity":
        aliases += ["votifierplusvelocity", "votifierplusbungee"]
    for number, alias in enumerate(aliases):
        action = "vote" if number or server.kind == "Bungee" else "test"
        server.console(f"{alias} {action} Command{number} CmdSite", "Test vote received")
        server.record(f"CmdSite Command{number} Address TestVote")
        server.verify()


def burst(server):
    with ThreadPoolExecutor(8) as workers:
        votes = [workers.submit(server.submit, f"User_{i}", server.token, site=f"Site{i % 4}")
                 for i in range(32)]
        for vote in votes:
            server.record(vote.result())
    server.verify()
    print("Verified 32 concurrent events across four sites", flush=True)


def command_burst(server):
    # Submit the asynchronous Bukkit commands together, without waiting for
    # individual replies. Require every command to complete before probing.
    offset = server.log.stat().st_size
    count = 6
    server.process.stdin.write((server.command + " reload\n") * count)
    server.process.stdin.flush()

    def completed():
        with server.log.open("rb") as stream:
            stream.seek(offset)
            output = stream.read().lower()
        if b"failed to reload votifierplus" in output:
            raise AssertionError("Concurrent reload failed")
        return output.count(b" reloaded") >= count

    wait(server.process, completed, "six reload results", 35)
    server.vote("AfterBurst", server.token)
    print("Verified one listener after batched reload commands", flush=True)


def reloads(server):
    # A receiver can close a pending connection while being retired. Every OK
    # response must correspond to exactly one event, even across that boundary.
    old = server.sites["Alpha"]
    server.vote("BeforeSwitch", old, site="Alpha")
    replacement = secrets.token_hex(24)
    switched = Event()

    def traffic(site):
        accepted, uncertain = [], []
        for i in range(40):
            if switched.is_set():
                key = replacement if site == "Alpha" else server.token
                accepted.append(server.submit(f"During{site}{i}", key, site=site))
                time.sleep(.05)
                continue
            attempted = []
            try:
                key = old if site == "Alpha" else server.token
                accepted.append(server.submit(f"During{site}{i}", key, site=site, attempted=attempted))
            except (EOFError, ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
                uncertain.extend(attempted)
            time.sleep(.05)
        if not switched.wait(40):
            raise AssertionError("Reload never completed")
        key = replacement if site == "Alpha" else server.token
        accepted.append(server.submit(f"During{site}End", key, site=site))
        return accepted, uncertain

    with ThreadPoolExecutor(2) as pool:
        sites = ("LiveCI", "Alpha")
        results = [pool.submit(traffic, site) for site in sites]
        wait(server.process, lambda: all(any(f" During{site}" in line for line in server.receipts())
                                         for site in sites), "both vote streams started")
        if any(result.done() for result in results):
            raise AssertionError("Load finished before reload")
        # Switch senders once the console confirms the new key. An old-key
        # packet in flight can be rejected during that transition.
        server.sites["Alpha"] = replacement
        server.reload()
        switched.set()
        for result in results:
            accepted, uncertain = result.result()
            for fields in uncertain:
                server.record(fields, uncertain=True)
            for fields in accepted:
                server.record(fields)
    server.verify()
    server.submit("ExpiredAlpha", old, site="Alpha", reject=True)
    server.vote("AfterSwitch", replacement, site="Alpha")
    server.reload()
    server.vote("Warm", server.token)
    for i in range(10):
        server.reload()
        server.vote(f"Cycle{i}", server.token)


def basic(server):
    server.vote("LegacyVote")
    server.vote("TokenVote", server.token)
    commands(server)
    if server.platform in ("paper", "velocity"):
        for site, key in server.sites.items():
            server.vote("Dedicated", key, site=site)
            server.submit("WrongService", server.token, site=site, reject=True)
        server.vote("Fallback", server.token, site="Other")
    if server.platform == "folia":
        for user in ("Mixed_Case", "1234567890abcdef", ".BedrockUser"):
            server.vote(user, server.token)
    if server.platform == "spigot":
        for site, stamp in zip(("Vote.Example.org", "Site Name", "Mixed_Site-2!"),
                               (str(int(time.time())), str(int(time.time() * 1000)), "TestVote")):
            server.vote("Timestamp", server.token, site=site, stamp=stamp)
    rotate_site(server)
    rotate_keys(server)
    new_key = base64.b64decode(server.public.read_bytes())
    if new_key == server.key.read_bytes():
        raise AssertionError("Key was not replaced")
    server.private.append((server.data / "rsa/private.key").read_text().strip())
    server.key.write_bytes(new_key)
    server.vote("Regenerated")
    old, server.token = server.token, secrets.token_hex(24)
    server.reload()
    server.submit("ExpiredToken", old, reject=True)
    server.vote("ReloadVote", server.token)
    if server.platform == "velocity":
        stamp = str(int(time.time()))
        for _ in range(2):
            server.vote("Identical", server.token, stamp=stamp)
        reloads(server)
    if server.platform == "bungee":
        previous = server.port
        server.port += 1
        server.reload()
        with socket.socket() as check:
            check.settimeout(3)
            if check.connect_ex((server.host, previous)) == 0:
                raise AssertionError("Retired listener still open")
        server.vote("NewPort", server.token)


def exercise(server):
    server.sites = {"Alpha": secrets.token_hex(24), "Beta": secrets.token_hex(24)}
    server.configure()
    with server.running():
        basic(server)
    with server.running():
        server.vote("RestartRSA")
        server.vote("RestartToken", server.token)
    server.strict = True
    server.configure()
    with server.running():
        server.submit("DisabledLegacy", reject=True)
        server.submit("InvalidToken", secrets.token_hex(24), reject=True)
        server.vote("ValidAfter", server.token)
        listener_recovery(server)
        if server.platform == "paper":
            command_burst(server)
        burst(server)
        if server.platform == "folia":
            sustained(server)
    if server.platform == "bungee":
        with server.running():
            server.vote("ThirdRestart", server.token)
        shutdown_vote(server)
    print("Verified strict V2, invalid vote recovery, commands, diagnostics and persistence", flush=True)


def main(platform, version):
    from scenarios import paper, proxies
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as directory:
        root = Path(directory)
        prepare(root, platform, version)
        server = Server(root, platform)
        if platform == "spigot":
            if os.getenv("GITHUB_ACTIONS") != "true" and os.getenv("ALLOW_FRESH_VOTIFIER") != "true":
                raise RuntimeError("Fresh install uses the plugin default bind address. Use an isolated host.")
            server.data.rmdir()
            with server.running(fresh=True):
                server.vote("FirstInstall")
            server.legacy = True
            server.configure()
            with server.running():
                server.vote("Defaults")
            server.legacy = False
        exercise(server)
        if platform == "paper":
            paper(server)
        if platform in ("velocity", "bungee"):
            proxies(server)


if __name__ == "__main__":
    main(*sys.argv[1:])
