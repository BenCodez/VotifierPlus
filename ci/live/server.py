"""Exercise the packaged plugin through TCP and observe public platform events."""
import base64
from collections import Counter
from contextlib import contextmanager
import hmac
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import time

ADDRESS = ("127.0.0.1", 18192)
PLUGINS = Path("VotifierPlus/target/live")


def send(user, public_key, token=None, reject=False, *, address=ADDRESS, site="LiveCI",
         stamp=None, proxy=False, legacy=False, attempted=None):
    fields = [site, user, "192.0.2.1", stamp or str(int(time.time() * 1000))]
    with socket.create_connection(address, timeout=8) as conn, conn.makefile("rb") as reader:
        greeting = reader.readline(512).decode().split()
        if not greeting:
            raise EOFError("Listener closed before greeting")
        if legacy:
            if greeting != ["VOTIFIER", "1"]:
                raise AssertionError("Expected default V1 greeting")
        elif len(greeting) != 3 or greeting[:2] != ["VOTIFIER", "2"]:
            raise AssertionError("Expected V2 greeting and challenge")
        if token is None:
            body = ("VOTE\n" + "\n".join(fields) + "\n").encode()
            packet = subprocess.check_output(
                ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", str(public_key),
                 "-keyform", "DER", "-pkeyopt", "rsa_padding_mode:pkcs1"], input=body, timeout=8)
        else:
            data = dict(zip(("serviceName", "username", "address", "timestamp"), fields))
            payload = json.dumps(dict(data, challenge=greeting[2]), separators=(",", ":"))
            signature = hmac.digest(token.encode(), payload.encode(), "sha256")
            packet = json.dumps(dict(payload=payload, signature=base64.b64encode(signature).decode()))
            packet = (packet + "\r\n").encode()
        if proxy:
            packet = b"PROXY TCP4 203.0.113.10 127.0.0.1 1234 18192\r\n" + packet
        if attempted is not None:
            attempted.append(" ".join(fields))
        conn.sendall(packet)
        try:
            reply = reader.readline(512)
        except ConnectionResetError:
            if not reject:
                raise
            reply = b""
        if reject:
            if reply:
                raise AssertionError("Rejected vote received a response")
        elif stamp == "TestVote":
            if reply:
                raise AssertionError("TestVote must not send an ACK")
        elif not reply:
            raise EOFError("Listener closed before acknowledgement")
        elif json.loads(reply).get("status") != "ok":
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


class Server:
    def __init__(self, root, platform, port=18192):
        self.root = root
        self.platform = platform
        self.kind = {"velocity": "Velocity", "bungee": "Bungee"}.get(platform, "Bukkit")
        self.host, self.port = ADDRESS[0], port
        self.plugins = root / "plugins"
        self.data = self.plugins / ("votifierplus" if self.kind == "Velocity" else "VotifierPlus")
        self.data.mkdir(parents=True)
        for jar in ("VotifierPlus.jar", self.kind + "Probe.jar"):
            shutil.copy(PLUGINS / jar, self.plugins)
        self.config = self.data / ("config.yml" if self.kind == "Bukkit" else "bungeeconfig.yml")
        self.template = (Path("VotifierPlus/src/main/resources") / self.config.name).read_text()
        self.token = secrets.token_hex(24)
        self.sites = {}
        self.targets = {}
        self.retry_limits = {}
        self.private = [self.token]
        self.expected = []
        self.uncertain = []
        self.key = root / "public.der"
        self.public = self.data / "rsa/public.key"
        self.boot = 0
        self.strict = False
        self.debug = "NONE"
        self.trusted = False
        self.throttle = False
        self.legacy = False
        self.command = "votifierplusbungee" if self.kind == "Bungee" else "votifierplus"

    def configure(self):
        text = self.template.replace("host: 0.0.0.0", f"host: '{self.host}'").replace(
            "port: 8192", f"port: {self.port}")
        if self.legacy:
            self.config.write_text(f"host: '{self.host}'\nport: {self.port}\n")
            return
        text = text.replace("TokenSupport: false", "TokenSupport: true")
        if self.strict:
            text = text.replace("DisableV1: false", "DisableV1: true")
        if self.trusted:
            text = text.replace("TrustedProxyIps: []", "TrustedProxyIps: ['127.0.0.1']")
        if self.throttle:
            text = text.replace("Enabled: false", "Enabled: true", 1).replace(
                "TunnelFailures: 8", "TunnelFailures: 2").replace('TunnelThrottleFor: "10m"',
                                                                  'TunnelThrottleFor: "3s"')
        text = text.replace("DebugLevel: NONE", "DebugLevel: " + self.debug)
        if self.targets:
            text = text.split("\nForwarding:\n")[0] + "\nForwarding:\n"
            for name, (server, protocol, enabled) in self.targets.items():
                token = server.token if protocol == 2 else ""
                key = server.public.read_text().strip() if protocol == 1 else ""
                self.private.append(server.token)
                text += (f"  {name}:\n    Enabled: {str(enabled).lower()}\n    Host: '{server.host}'\n"
                         f"    Port: {server.port}\n    Key: '{key}'\n    Token: '{token}'\n")
                if name in self.retry_limits:
                    text += (f"    ForwardingRetry:\n      RetryIntervalSeconds: 2\n      MaxRetries: {self.retry_limits[name]}\n"
                             "      RequirePreviousSuccessBeforeRetry: false\n")
        text += "\ntokens:\n"
        for name, secret in {"default": self.token, **self.sites}.items():
            self.private.append(secret)
            text += f"  {name}: '{secret}'\n"
        self.config.write_text(text)

    def console(self, command, marker):
        offset = self.log.stat().st_size
        print(command, file=self.process.stdin, flush=True)

        def logged():
            with self.log.open("rb") as stream:
                stream.seek(offset)
                return marker.lower().encode() in stream.read().lower()

        wait(self.process, logged, command, 35)

    def reload(self):
        self.configure()
        marker = {"Velocity": "Reloaded VotifierPlus", "Bungee": "Reloading VotifierPlus"}.get(
            self.kind, "reloaded")
        self.console(self.command + " reload", marker)

    def record(self, fields, source=None, *, uncertain=False):
        targets = ",".join(sorted(name for name, (_, _, active) in self.targets.items() if active))
        source = source or ("0:0:0:0:0:0:0:1" if self.host == "::1" else self.host)
        records = self.uncertain if uncertain else self.expected
        records.append(f"{fields} {source} [{targets}]")

    def receipts(self):
        path = self.root / "votes.txt"
        return path.read_text().splitlines() if path.exists() else []

    def matches(self):
        # A lost reply can leave one legitimate event. Never allow an
        # unattempted, mismatched or duplicate event, even at shutdown.
        actual = Counter(self.receipts())
        required = Counter(self.expected)
        return required <= actual <= required + Counter(self.uncertain)

    def verify(self, timeout=20):
        expected = Counter(self.expected)
        try:
            wait(self.process, self.matches,
                 f"{self.root.name} expected {len(self.expected)} exact events", timeout)
        except TimeoutError:
            actual = Counter(self.receipts())
            print("Missing", expected - actual, "unexpected", actual - expected - Counter(self.uncertain), flush=True)
            raise

    def submit(self, user, token=None, **options):
        return send(user, self.key, token, address=(self.host, self.port), legacy=self.legacy, **options)

    def vote(self, user, token=None, **options):
        fields = self.submit(user, token, **options)
        self.record(fields, "203.0.113.10" if options.get("proxy") else None)
        self.verify()
        print("Verified", user, flush=True)
        return fields

    @contextmanager
    def running(self, fresh=False, old=False):
        self.boot += 1
        self.log = self.root / f"boot-{self.boot}.log"
        command = ["java", "-XX:ActiveProcessorCount=2", "-Xmx2G", "-Dterminal.jline=false",
                   "-Dterminal.ansi=false", f"-Dci.folia={str(self.platform == 'folia').lower()}",
                   "-jar", "server.jar"]
        if self.kind == "Bukkit":
            command.append("nogui")
        ready = "Listening on" if self.kind == "Bungee" else "Done ("
        with self.log.open("w") as output, subprocess.Popen(
                command, cwd=self.root, stdin=subprocess.PIPE, text=True,
                stdout=output, stderr=subprocess.STDOUT) as process:
            self.process = process
            try:
                wait(process, lambda: ready in self.log.read_text(errors="replace"), "startup", 300)
                if fresh:
                    config = self.config.read_text()
                    self.port = int(re.search(r"^port: (\d+)", config, re.M)[1])
                    self.legacy = True
                    match = re.search(r"^\s+default: (.+)", config, re.M)
                    if not match:
                        raise AssertionError("Missing generated token")
                    self.private.append(match[1].strip(" '\""))
                self.private.append((self.data / "rsa/private.key").read_text().strip())
                public = base64.b64decode(self.public.read_bytes())
                if self.key.exists() and self.key.read_bytes() != public:
                    raise AssertionError("RSA key changed on restart")
                self.key.write_bytes(public)
                yield
                print("stop" if self.kind == "Bukkit" else "end", file=process.stdin, flush=True)
                if process.wait(timeout=90) != 0 or not self.matches():
                    raise AssertionError("Unclean shutdown or unexpected events")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                console = self.log.read_text(errors="replace")
                if any(secret in console for secret in self.private) or "PRIVATE KEY-----" in console:
                    raise AssertionError("Credential in server log")
                if not old and "Could not pass event" in console:
                    raise AssertionError("Event handoff failed")
                if not old and self.debug == "NONE" and "Accepted connection from:" in console:
                    raise AssertionError("Debug logging unexpectedly enabled")
                print(self.platform, self.boot, "events", len(self.receipts()), flush=True)
