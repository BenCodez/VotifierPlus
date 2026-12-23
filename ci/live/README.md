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
Only plugin JARs are uploaded. Server files and test credentials are temporary.

Paper, Folia, Velocity and BungeeCord also run `.github/tests/live.py` in a
second directory containing only `plugins/VotifierPlus.jar`. This separate
run uses the versions in that script. It verifies the console test command,
V1 and concurrent V2 submissions, token rotation and restart against a local
signed forwarding receiver. Each connection must contain exactly one vote.

## Live regression coverage

The five platform jobs share the Maven artifact. The event probes compare
the complete vote multiset, including source address and enabled destination
names, and require the diagnostics API to report a healthy listener.

| Job | Cases |
| --- | --- |
| All | H1, H8, H12, H13, M1, M2, M14. Exercise commands, regenerate keys, rotate tokens, restart, reject legacy votes in V2-only mode, recover from failed authentication and submit 32 votes across four sites with eight workers. |
| Paper | H2, H7, H11, M6, M7, M13, M15. Upgrade 1.4.3 on 1.21.8, test named tokens, throttle expiry, trusted source attribution, debug settings and IPv6 delivery when available. |
| Folia | M8, M16. Test mixed-case, maximum-length and prefixed users and require global-region event dispatch. |
| Spigot | H14, M9, M10, M17. Start without plugin files, exercise minimal configuration and check site names and timestamp formats. |
| Velocity | H2, H9, M3, M4, M11, M18. Submit votes during reload, check receiver and worker counts after ten reloads, send identical votes and reconfigure forwarding targets. |
| BungeeCord | H5, H10, M12. Move the listener, restart three times and recover a missed vote after a real backend outage. |
| Both proxies | H3, H4, H6, M5. Deliver the same vote to two Paper servers over RSA and token-authenticated forwarding. Check both event histories after shutdown. |

The Spigot first-start check uses the default wildcard listener on an
automatically selected port. Run it only on an isolated disposable host.
Outside GitHub Actions, set ALLOW_FRESH_VOTIFIER=true to enable it.
All synthetic traffic uses loopback. Allow enough memory for three JVMs
when running the proxy scenarios. BungeeCord waits for the real first retry.

Paper also upgrades a checksum-pinned 1.3 installation with its original
RSA credentials. On upgraded 1.4.3 data, offline Mineflayer clients
check the Test, Help and Reload permissions individually on loopback.
GenerateKeys must remain console-only even with its permission granted.
Local Paper runs require Node.js 22+ and npm.
Folia checks Unicode usernames and schedules two votes per second over
three minutes. Velocity recovers from invalid and occupied ports and checks
for more than 32 MiB of retained JVM heap growth over ten reloads. This
threshold catches large regressions but cannot rule out small leaks.
BungeeCord closes the listener during an active event and checks that
in-memory retries expire on restart. With both destinations offline, only
the destination allowing one cold retry should receive the post-restart vote.

All five live servers submit votes during key regeneration, reject the old
RSA key, rotate one named token independently and verify strict delivery
after invalid ports, port conflicts and missing, empty or malformed files.
BungeeCord also queues votes before reload and destination removal, counts
failed TCP attempts until retry exhaustion and verifies fresh delivery.

Paper submits six reload commands together and checks for one open receiver
and one event after the batch. Velocity rotates Alpha during signed traffic.
Every acknowledged vote must produce exactly one event. A packet sent
before a lost reply may produce zero or one. Both proxies attempt to disable
two routes on a busy port, then verify the original destinations in diagnostics
and the actual deliveries on both Paper servers.
