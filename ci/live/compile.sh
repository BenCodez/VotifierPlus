#!/usr/bin/env bash
set -euo pipefail
target="$PWD/VotifierPlus/target"
mvn -B -ntp -f VotifierPlus/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.8.1:build-classpath \
    -Dmdep.outputFile="$target/live.cp"
mkdir -p "$target/live"
cp "$target/VotifierPlus.jar" "$target/live/"
package=com.bencodez.votifierplus.tests.live
src=ci/live/src/${package//.//}
for kind in Bukkit Bungee Velocity; do
    out="$target/probe-$kind"
    mkdir -p "$out"
    javac -proc:none -cp "$target/VotifierPlus.jar:$(cat "$target/live.cp")" -d "$out" \
        "$src/Receipt.java" "$src/${kind}Probe.java"
    main="$package.${kind}Probe"
    case "$kind" in
        Bukkit) cat > "$out/plugin.yml" <<YAML
name: VoteProbe
version: '1.0'
main: $main
depend: [VotifierPlus]
api-version: '1.13'
folia-supported: true
YAML
        ;;
        Bungee) cat > "$out/bungee.yml" <<YAML
name: VoteProbe
version: '1.0'
main: $main
depends: [VotifierPlus]
YAML
        ;;
        Velocity) cat > "$out/velocity-plugin.json" <<JSON
{"id":"voteprobe","name":"VoteProbe","version":"1.0","main":"$main","dependencies":[{"id":"votifierplus","optional":false}]}
JSON
        ;;
    esac
    jar cf "$target/live/${kind}Probe.jar" -C "$out" .
done
