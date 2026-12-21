"""Install one disposable server. Only plugin jars cross job boundaries."""
import hashlib
import json
import shutil
import subprocess


def download(url, target=None):
    command = ["curl", "--proto", "=https", "-fsSL", "--retry", "3", "--max-time", "180",
               "-A", "VotifierPlus-CI/1.0 (https://github.com/BenCodez/VotifierPlus)", url]
    if target is None:
        return json.loads(subprocess.check_output(command))
    subprocess.run(command + ["-o", str(target)], check=True)


def prepare(root, platform, version):
    jar = root / "server.jar"
    if platform == "bungee":
        download(f"https://ci.md-5.net/job/BungeeCord/{version}/artifact/bootstrap/target/BungeeCord.jar", jar)
    elif platform == "spigot":
        tools = root / "tools"
        tools.mkdir()
        download("https://hub.spigotmc.org/jenkins/job/BuildTools/lastSuccessfulBuild/"
                 "artifact/target/BuildTools.jar", tools / "BuildTools.jar")
        subprocess.run(["java", "-jar", "BuildTools.jar", "--rev", version, "--compile", "SPIGOT"],
                       cwd=tools, timeout=1500, check=True)
        shutil.copy(tools / f"spigot-{version}.jar", jar)
    else:
        builds = download(f"https://fill.papermc.io/v3/projects/{platform}/versions/{version}/builds")
        build = next((b for b in builds if b["channel"] == "STABLE"), builds[0])
        print(platform, version, build["id"], flush=True)
        asset = build["downloads"]["server:default"]
        download(asset["url"], jar)
        with jar.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != asset["checksums"]["sha256"]:
                raise ValueError("Server checksum mismatch")

    if platform == "velocity":
        (root / "velocity.toml").write_text('bind = "127.0.0.1:25565"\n')
    elif platform == "bungee":
        (root / "config.yml").write_text("listeners:\n  - host: 127.0.0.1:25577\n    priorities: [lobby]\n")
    else:
        (root / "eula.txt").write_text("eula=true\n")
        (root / "server.properties").write_text(
            "server-ip=127.0.0.1\nview-distance=3\nsimulation-distance=3\nlevel-type=minecraft:flat\n")
