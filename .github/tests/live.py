"""Run in a disposable directory containing only plugins/VotifierPlus.jar."""
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

HOST = "127.0.0.1"
TOKEN = secrets.token_hex(24)
FORWARD = secrets.token_hex(24)
VERSIONS = {"paper": "26.4.1", "folia": "1.21.11", "velocity": "3.5.0-SNAPSHOT"}


def download(url):
    return subprocess.check_output([
        "curl", "-fsSL", "--retry", "3", "--max-time", "120", "-A",
        "VotifierPlus-CI/1.0 (https://github.com/BenCodez/VotifierPlus)", url])


def install(platform, port):
    proxy = platform in ("velocity", "bungee")
    folder = Path("plugins") / ("votifierplus" if platform == "velocity" else "VotifierPlus")
    folder.mkdir()
    config = folder / ("bungeeconfig.yml" if proxy else "config.yml")
    config.write_text(f"""host: {HOST}
port: 8192
TokenSupport: true
DisableV1: false
tokens:
  default: '{TOKEN}'
Forwarding:
  capture:
    Enabled: true
    Host: {HOST}
    Port: {port}
    Key: ''
    Token: '{FORWARD}'
""")
    if platform == "bungee":
        jar = download("https://ci.md-5.net/job/BungeeCord/lastSuccessfulBuild/artifact/"
                       "bootstrap/target/BungeeCord.jar")
        Path("config.yml").write_text("""online_mode: false
listeners:
  - host: 127.0.0.1:25565
    priorities: [alpha]
    forced_hosts: {}
    query_enabled: false
servers:
  alpha:
    address: 127.0.0.1:25566
    motd: CI
    restricted: false
""")
    else:
        url = f"https://fill.papermc.io/v3/projects/{platform}/versions/{VERSIONS[platform]}/builds"
        builds = json.loads(download(url))
        build = next((b for b in builds if b["channel"] == "STABLE"), builds[0])
        item = build["downloads"]["server:default"]
        jar = download(item["url"])
        if hashlib.sha256(jar).hexdigest() != item["checksums"]["sha256"]:
            raise RuntimeError("Server checksum mismatch")
        print(platform, VERSIONS[platform], build["id"])
    print("Server SHA256", hashlib.sha256(jar).hexdigest())
    Path("server.jar").write_bytes(jar)
    if platform == "velocity":
        Path("velocity.toml").write_text("""config-version = "2.7"
bind = "127.0.0.1:25565"
online-mode = false
force-key-authentication = false
player-info-forwarding-mode = "NONE"
[servers]
alpha = "127.0.0.1:25566"
try = ["alpha"]
[forced-hosts]
""")
    elif not proxy:
        if os.getenv("MINECRAFT_EULA_ACCEPTED") != "true":
            raise RuntimeError("Minecraft EULA acceptance required")
        Path("eula.txt").write_text("eula=true\n")
        Path("server.properties").write_text(
            "server-ip=127.0.0.1\nonline-mode=false\nview-distance=3\nsimulation-distance=3\n")
    return folder / "rsa/public.key"


@contextmanager
def server(platform, run):
    proxy = platform in ("velocity", "bungee")
    stop = {"velocity": "shutdown", "bungee": "end"}.get(platform, "stop")
    command = ["java", "-Xmx2G", "-XX:ActiveProcessorCount=2", "-Dterminal.jline=false",
               "-Dterminal.ansi=false", "-jar", "server.jar"]
    log = Path(f"console-{run}.log")
    with log.open("w") as output, subprocess.Popen(
            command if proxy else command + ["nogui"], stdin=subprocess.PIPE,
            stdout=output, stderr=subprocess.STDOUT, text=True) as process:
        def send(line):
            process.stdin.write(line + "\n")
            process.stdin.flush()

        def expect(pattern, timeout=45):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and process.poll() is None:
                if re.search(pattern, log.read_text(errors="replace"), re.I):
                    return
                time.sleep(.25)
            raise RuntimeError(f"Missing {pattern}, exit={process.poll()}")

        try:
            expect("Listening on" if proxy else r"Done \(", 360)
            yield send, expect
        finally:
            if process.poll() is None:
                try:
                    send(stop)
                    process.wait(timeout=60)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
        if process.returncode:
            raise RuntimeError(f"Exit {process.returncode}")
    console = log.read_text(errors="replace")
    if re.search(r"Error processing vote connection|Could not pass event|Exception in thread", console):
        raise AssertionError("Server reported an event or worker failure")


def signature(token, payload):
    return base64.b64encode(hmac.digest(token.encode(), payload.encode(), "sha256")).decode()


def submit(key, user, legacy=False, token=TOKEN):
    site = "LegacySite" if legacy else "TokenSite"
    stamp = str(int(time.time()))
    with socket.create_connection((HOST, 8192), timeout=10) as sock, sock.makefile("rb") as stream:
        greeting = stream.readline(512).decode().strip().split()
        if len(greeting) != 3 or greeting[:2] != ["VOTIFIER", "2"]:
            raise AssertionError("Expected V2 greeting")
        if legacy:
            packet = subprocess.check_output(
                ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", key, "-keyform", "DER"],
                input=f"VOTE\n{site}\n{user}\n{HOST}\n{stamp}\n".encode(), timeout=5)
        else:
            payload = json.dumps(dict(serviceName=site, username=user, address=HOST,
                                      timestamp=stamp, challenge=greeting[2]))
            packet = (json.dumps(dict(payload=payload, signature=signature(token, payload))) + "\r\n").encode()
        sock.sendall(packet)
        if json.loads(stream.readline(512)) != {"status": "ok"}:
            raise AssertionError(f"Missing acknowledgement for {user}")
    return site, user, HOST, stamp


def receive(listener, count):
    records = Counter()
    for _ in range(count):
        conn, _ = listener.accept()
        with conn, conn.makefile("rb") as stream:
            conn.settimeout(5)
            challenge = secrets.token_hex(16)
            conn.sendall(f"VOTIFIER 2 {challenge}\r\n".encode())
            envelope = json.loads(stream.readline(8192))
            if stream.read(1):
                raise AssertionError("Additional data after forwarded vote")
            if not hmac.compare_digest(signature(FORWARD, envelope["payload"]), envelope["signature"]):
                raise AssertionError("Wrong forwarding signature")
            vote = json.loads(envelope["payload"])
            if vote["challenge"] != challenge:
                raise AssertionError("Wrong forwarding challenge")
            records[tuple(vote[k] for k in ("serviceName", "username", "address", "timestamp"))] += 1
    return records


@contextmanager
def deliveries(listener, count=1):
    # Answer the forwarding handshake immediately, even during a burst.
    with ThreadPoolExecutor(1) as worker:
        future = worker.submit(receive, listener, count)
        expected = []
        yield expected
        records = future.result()
    if records != Counter(expected):
        raise AssertionError("Forwarding lost, duplicated or changed a vote")
    print("Verified forwarding for", [row[1] for row in expected])


def main(platform):
    root = "votifierplusbungee" if platform in ("velocity", "bungee") else "votifierplus"
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(15)
        public = install(platform, listener.getsockname()[1])
        key = Path("public.der")
        with server(platform, 1) as (send, expect):
            key.write_bytes(base64.b64decode(public.read_bytes()))
            with deliveries(listener) as expected:
                send(f"{root} test ConsoleUser CommandSite")
                expect("Test vote received")
                expected.append(("CommandSite", "ConsoleUser", "Address", "TestVote"))
            with deliveries(listener) as expected:
                expected.append(submit(key, "LegacyUser", True))
            with deliveries(listener, 4) as expected, ThreadPoolExecutor(4) as pool:
                expected.extend(pool.map(lambda i: submit(key, f"TokenUser{i}"), range(4)))
            config = public.parents[1] / ("config.yml" if root == "votifierplus" else "bungeeconfig.yml")
            rotated = secrets.token_hex(24)
            config.write_text(config.read_text().replace(TOKEN, rotated))
            send(f"{root} reload")
            expect(r"Reload(?:ed|ing) VotifierPlus|VotifierPlus .* reloaded")
            with deliveries(listener) as expected:
                expected.append(submit(key, "AfterReload", token=rotated))
        with server(platform, 2):
            # Retain the original key and rotated token across a complete JVM restart.
            with deliveries(listener, 2) as expected:
                expected.append(submit(key, "RestartV1", True))
                expected.append(submit(key, "RestartV2", token=rotated))
        listener.settimeout(1)
        try:
            extra, _ = listener.accept()
        except socket.timeout:
            return
        extra.close()
        raise AssertionError("Unexpected additional forwarding connection")


if __name__ == "__main__":
    main(sys.argv[1])
