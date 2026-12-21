"""Exercise the packaged plugin through TCP and observe public platform events."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from prepare import prepare

ADDRESS = ("127.0.0.1", 18192)
PLUGINS = Path("VotifierPlus/target/live")


def send(user, public_key, token=None, reject=False):
    fields = ["LiveCI", user, "192.0.2.1", str(int(time.time() * 1000))]
    with socket.create_connection(ADDRESS, timeout=8) as conn, conn.makefile("rb") as reader:
        greeting = reader.readline(512).decode().split()
        if len(greeting) != 3 or greeting[:2] != ["VOTIFIER", "2"]:
            raise AssertionError("Expected V2 greeting and challenge")
        if token is None:
            body = ("VOTE\n" + "\n".join(fields) + "\n").encode()
            packet = subprocess.check_output(
                ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", str(public_key),
                 "-keyform", "DER", "-pkeyopt", "rsa_padding_mode:pkcs1"], input=body)
        else:
            data = dict(zip(("serviceName", "username", "address", "timestamp"), fields))
            payload = json.dumps(dict(data, challenge=greeting[2]), separators=(",", ":"))
            signature = hmac.digest(token.encode(), payload.encode(), "sha256")
            packet = json.dumps(dict(payload=payload, signature=base64.b64encode(signature).decode()))
            packet = (packet + "\r\n").encode()
        conn.sendall(packet)
        reply = reader.readline(512)
        if reject:
            if reply:
                raise AssertionError("Stale token received a response")
        elif not reply or json.loads(reply).get("status") != "ok":
            raise AssertionError(f"No success response for {user}")
    return " ".join(fields)


def wait(process, condition, description, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Server exited waiting for {description}")
        if condition():
            return
        time.sleep(0.2)
    raise TimeoutError(description)


def exercise(root, platform):
    kind = {"velocity": "Velocity", "bungee": "Bungee"}.get(platform, "Bukkit")
    plugins = root / "plugins"
    data = plugins / ("votifierplus" if kind == "Velocity" else "VotifierPlus")
    data.mkdir(parents=True)
    for jar in ("VotifierPlus.jar", kind + "Probe.jar"):
        shutil.copy(PLUGINS / jar, plugins)
    config = data / ("config.yml" if kind == "Bukkit" else "bungeeconfig.yml")
    template = (Path("VotifierPlus/src/main/resources") / config.name).read_text()
    template = template.replace("host: 0.0.0.0", "host: 127.0.0.1").replace("port: 8192", "port: 18192")
    template = template.replace("TokenSupport: false", "TokenSupport: true")

    secrets_used = []

    def configure():
        token = secrets.token_hex(24)
        secrets_used.append(token)
        config.write_text(template + f"\ntokens:\n  default: '{token}'\n")
        return token

    def receipts():
        path = root / "votes.txt"
        return path.read_text().splitlines() if path.exists() else []

    token = configure()
    expected = []
    key = root / "public.der"
    ready = {"Velocity": "Done (", "Bungee": "Listening on"}.get(kind, "Done (")
    for boot in (1, 2):
        log = root / f"boot-{boot}.log"
        command = ["java", "-Xmx2G", "-jar", "server.jar"]
        if kind == "Bukkit":
            command.append("nogui")
        with log.open("w") as output:
            process = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE,
                                       stdout=output, stderr=subprocess.STDOUT, text=True)
            try:
                def console(line):
                    print(line, file=process.stdin, flush=True)

                def logged(marker, offset=0):
                    with log.open("rb") as stream:
                        stream.seek(offset)
                        return marker.encode() in stream.read()

                def vote(user, secret=None):
                    expected.append(send(user, key, secret))
                    wait(process, lambda: receipts() == expected, f"event for {user}")
                    print("Verified", user, flush=True)

                wait(process, lambda: logged(ready), "startup", 300)
                public = base64.b64decode((data / "rsa/public.key").read_bytes())
                if boot == 1:
                    key.write_bytes(public)
                    vote("LegacyVote")
                    vote("TokenVote", token)
                    old, token = token, configure()
                    offset = log.stat().st_size
                    console("votifierplusbungee reload" if kind == "Bungee" else "votifierplus reload")
                    marker = {"Velocity": "Reloaded VotifierPlus", "Bungee": "Reloading VotifierPlus"}.get(
                        kind, "reloaded")
                    wait(process, lambda: logged(marker, offset), "plugin reload")
                    send("ExpiredToken", key, old, reject=True)
                    vote("ReloadVote", token)
                else:
                    if key.read_bytes() != public:
                        raise AssertionError("RSA key changed on restart")
                    vote("RestartRSA")
                    vote("RestartToken", token)
                console("stop" if kind == "Bukkit" else "end")
                if process.wait(timeout=90) != 0 or receipts() != expected:
                    raise AssertionError("Unclean shutdown or unexpected events")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdin.close()
                tail = "\n".join(log.read_text(errors="replace").splitlines()[-60:])
                for secret in secrets_used:
                    tail = tail.replace(secret, "[redacted]")
                print(tail, flush=True)


if __name__ == "__main__":
    platform, version = sys.argv[1:]
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as directory:
        root = Path(directory)
        prepare(root, platform, version)
        exercise(root, platform)
