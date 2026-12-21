# Live vote tests

The Maven workflow packages VotifierPlus once on Java 21. Each Java 25 job
installs that JAR and one external event listener on a disposable server.
No player, voting site account or production credentials are required.

Run from the repository root on Linux with Maven, Python 3.11+, curl and
OpenSSL. Running a Minecraft server here writes eula=true in its temporary
directory. Only run it if you accept the Minecraft EULA.

```sh
mvn -B -f VotifierPlus/pom.xml package
bash ci/live/compile.sh
# Switch to Java 25 for the server.
python3 ci/live/run.py paper 26.4.1
```

Other arguments are listed in the workflow matrix. Run one platform at a
time locally because all listeners use loopback port 18192. Spigot uses
BuildTools and also needs Git.

The test submits synthetic V1 and V2 votes over TCP, checks acknowledgements
and exact event fields, rotates the token by console reload, checks the old
token produces no event, then restarts with the same data directory and checks
the RSA key and both vote types again. Each proxy is tested as a receiver.
The suite does not test proxy-to-backend forwarding. Only plugin JARs are
uploaded. Server files and test credentials are temporary.
