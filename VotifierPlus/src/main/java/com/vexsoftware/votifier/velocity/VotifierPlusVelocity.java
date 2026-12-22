package com.vexsoftware.votifier.velocity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.Key;
import java.security.KeyPair;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bstats.charts.SimplePie;
import org.bstats.velocity.Metrics;
import org.slf4j.Logger;
import org.spongepowered.configurate.ConfigurationNode;
import org.spongepowered.configurate.yaml.YamlConfigurationLoader;

import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import com.vexsoftware.votifier.ForwardServer;
import com.vexsoftware.votifier.crypto.RSAIO;
import com.vexsoftware.votifier.crypto.RSAKeygen;
import com.vexsoftware.votifier.crypto.TokenUtil;
import com.vexsoftware.votifier.diagnostic.VotifierDiagnostics;
import com.vexsoftware.votifier.diagnostic.VotifierDiagnosticsSnapshot;
import com.vexsoftware.votifier.model.Vote;
import com.vexsoftware.votifier.net.ForwardRetryConfig;
import com.vexsoftware.votifier.net.ThrottleConfig;
import com.vexsoftware.votifier.net.ReceiverReload;
import com.vexsoftware.votifier.net.VoteProtocolPolicy;
import com.vexsoftware.votifier.net.VoteReceiver;
import com.vexsoftware.votifier.util.ZipResourceReader;

import lombok.Getter;
import lombok.Setter;

@Plugin(id = "votifierplus", name = "VotifierPlus", version = "1.0", url = "https://www.spigotmc.org/resources/votifierplus.74040", description = "Votifier Velocity Version", authors = {
		"BenCodez" })
public class VotifierPlusVelocity {

	/** Optional read-only management-plane snapshot; never participates in vote processing. */
	public VotifierDiagnosticsSnapshot getNetworkHealthSnapshot() {
		return VotifierDiagnostics.snapshot(voteReceiver);
	}
	@Getter
	private volatile VoteReceiver voteReceiver;
	private boolean stopped;
	@Getter
	private volatile Config config;
	@Getter
	@Setter
	private volatile KeyPair keyPair;
	private ProxyServer server;
	private Logger logger;
	@Getter
	private Path dataDirectory;
	private final Metrics.Factory metricsFactory;
	private Object buildNumber = "NOTSET";
	private String version;
	private File versionFile;

	@Inject
	public VotifierPlusVelocity(ProxyServer server, Logger logger, Metrics.Factory metricsFactory,
			@DataDirectory Path dataDirectory) {
		this.server = server;
		this.logger = logger;
		this.dataDirectory = dataDirectory;
		this.metricsFactory = metricsFactory;
	}

	@Subscribe
	public synchronized void onProxyDisable(ProxyShutdownEvent event) {
		stopped = true;
		if (voteReceiver != null) {
			voteReceiver.shutdown();
			voteReceiver = null;
		}
	}

	private Map<String, Key> tokens;

	private Map<String, Key> readTokens(Config config) {
		Map<String, Key> tokens = new HashMap<>();
		for (ConfigurationNode key : config.getTokens()) {
			String tokenId = String.valueOf(key.key());
			String token = config.getToken(tokenId);

			if (token == null || token.trim().isEmpty()) {
				logger.warn("Skipping empty token for token id: " + tokenId);
				continue;
			}

			tokens.put(tokenId, TokenUtil.createKeyFrom(token));
		}
		return tokens;
	}

	private void getVersionFile() {
		try {
			CodeSource src = this.getClass().getProtectionDomain().getCodeSource();
			byte[] versionData = ZipResourceReader.read(src == null ? null : src.getLocation(), "votifierplusversion.yml");
			if (versionData == null) {
				return;
			}

			versionFile = new File(dataDirectory.toFile(), "tmp" + File.separator + "votifierplusversion.yml");
			Files.createDirectories(versionFile.toPath().getParent());
			Files.write(versionFile.toPath(), versionData);

			// Configurate 4 YAML loader
			YamlConfigurationLoader loader = YamlConfigurationLoader.builder().path(versionFile.toPath()).build();
			ConfigurationNode node = loader.load();
			if (node != null) {
				version = node.node("version").getString("");
				buildNumber = node.node("buildnumber").getString("NOTSET");
			}
		} catch (Exception ignored) {
			// Optional build metadata must not interfere with plugin startup.
		}
	}

	@Subscribe
	public synchronized void onProxyInitialization(ProxyInitializeEvent event) {
		stopped = false;
		File configFile = new File(dataDirectory.toFile(), "bungeeconfig.yml");
		configFile.getParentFile().mkdirs();
		if (!configFile.exists()) {
			try {
				configFile.createNewFile();
			} catch (IOException e) {
				e.printStackTrace();
			}

			InputStream toCopyStream = VotifierPlusVelocity.class.getClassLoader()
					.getResourceAsStream("bungeeconfig.yml");

			try (FileOutputStream fos = new FileOutputStream(configFile)) {
				byte[] buf = new byte[2048];
				int r;
				while (-1 != (r = toCopyStream.read(buf))) {
					fos.write(buf, 0, r);
				}
			} catch (IOException e) {
				e.printStackTrace();
			}
		}
		config = new Config(configFile);

		if (!config.containsTokens()) {
			config.setToken("default", TokenUtil.newToken());
		}
		tokens = readTokens(config);

		CommandMeta meta = server.getCommandManager().metaBuilder("votifierplusbungee")
				// Specify other aliases (optional)
				.aliases("votifierplus", "votifierplusvelocity").build();
		server.getCommandManager().register(meta, new VotifierPlusVelocityCommand(this));
		File rsaDirectory = new File(dataDirectory.toFile(), "rsa");
		/*
		 * Create RSA directory and keys if it does not exist; otherwise, read keys.
		 */
		try {
			if (!rsaDirectory.exists()) {
				rsaDirectory.mkdir();
				keyPair = RSAKeygen.generate(2048);
				RSAIO.save(rsaDirectory, keyPair);
			} else {
				keyPair = RSAIO.load(rsaDirectory);
			}
		} catch (Exception ex) {
			logger.error("Error reading configuration file or RSA keys");
			return;
		}
		loadVoteReceiver();

		try {
			getVersionFile();
			if (versionFile != null) {
				versionFile.delete();
				versionFile.getParentFile().delete();
			}
		} catch (Exception e) {
			e.printStackTrace();
		}
		Metrics metrics = metricsFactory.make(this, 20282);
		metrics.addCustomChart(new SimplePie("plugin_version", () -> "" + version));
		if (!buildNumber.equals("NOTSET")) {
			metrics.addCustomChart(new SimplePie("dev_build_number", () -> "" + buildNumber));
		}

		logger.info("VotingPlugin velocity loaded, " + "Internal Jar Version: " + version);
		if (!buildNumber.equals("NOTSET")) {
			logger.info("Detected using dev build number: " + buildNumber);
		}

	}

	private VoteReceiver bindReceiver(Config config, Map<String, Key> tokens) throws Exception {
		return new VoteReceiver(config.getHost(), config.getPort()) {

				@Override
				public void logWarning(String warn) {
					logger.warn(warn);
				}

				@Override
				public void logSevere(String msg) {
					logger.error(msg);
				}

				@Override
				public void log(String msg) {
					logger.info(msg);
				}

				@Override
				public String getVersion() {
					return version;
				}

				@Override
				public Set<String> getServers() {
					Set<String> servers = new HashSet<String>();
					for (ConfigurationNode node : config.getServers()) {
						// Configurate 4: key() replaces getKey()
						servers.add(String.valueOf(node.key()));
					}
					return servers;
				}

				@Override
				public ForwardServer getServerData(String s) {
					ConfigurationNode d = config.getServersData(s);

					// Configurate 4: node("x") replaces getNode("x")
					String token = d.node("Token").getString("");
					Key tokenKey = null;
					if (!token.isEmpty()) {
						tokenKey = TokenUtil.createKeyFrom(token);
					}
					return new ForwardServer(d.node("Enabled").getBoolean(), d.node("Host").getString(),
							d.node("Port").getInt(), d.node("Key").getString(), tokenKey,
							getForwardRetryConfig().withOverrides(
									d.node("ForwardingRetry", "RetryIntervalSeconds").raw(),
									d.node("ForwardingRetry", "MaxRetries").raw(),
									d.node("ForwardingRetry", "RequirePreviousSuccessBeforeRetry").raw()));
				}

				@Override
				public KeyPair getKeyPair() {
					return keyPair;
				}

				@Override
				public void debug(Exception e) {
					if (config.getDebug()) {
						e.printStackTrace();
					}
				}

				@Override
				public void debug(String debug) {
					if (config.getDebug()) {
						logger.info("Debug: " + debug);
					}
				}

				@Override
				public void callEvent(Vote vote) {
					server.getEventManager().fire(new com.vexsoftware.votifier.velocity.event.VotifierEvent(vote));
				}

				@Override
				public Map<String, Key> getTokens() {
					return tokens;
				}

				@Override
				public boolean isDisableV1() {
					return config.getDisableV1();
				}

				@Override
				public boolean isUseTokens() {
					return config.getTokenSupport();
				}

				@Override
				public java.util.Set<String> getTrustedProxyIps() {
				Set<String> ips = new HashSet<String>();
				ConfigurationNode node = config.getNode("TrustedProxyIps");
				if (node != null && !node.virtual()) {
				for (ConfigurationNode item : node.childrenList()) {
				Object raw = item.raw();
				if (raw instanceof String) ips.add((String) raw);
				}
				}
				return ips;
				}

				@Override
				protected ForwardRetryConfig getForwardRetryConfig() {
					return ForwardRetryConfig.parse(
							config.getNode("ForwardingRetry", "RetryIntervalSeconds").raw(),
							config.getNode("ForwardingRetry", "MaxRetries").raw(),
							config.getNode("ForwardingRetry", "RequirePreviousSuccessBeforeRetry").raw());
				}

				@Override
				public ThrottleConfig getThrottleConfig() {
					ConfigurationNode root = config.getNode("ConnectionThrottle");
					if (root == null || root.virtual()) {
						return new ThrottleConfig(false, Collections.<String>emptySet(), "2m", 20, "5m", 8, "10m", true,
								6, "15m", "60s");
					}

					boolean enabled = root.node("Enabled").getBoolean(true);

					Set<String> tunnelIps = new HashSet<String>();
					ConfigurationNode ipsNode = root.node("TunnelRemoteIps");
					if (!ipsNode.virtual()) {
						List<? extends ConfigurationNode> list = ipsNode.childrenList();
						for (ConfigurationNode n : list) {
							Object raw = n.raw();
							if (raw != null) {
								String s = String.valueOf(raw).trim();
								if (!s.isEmpty())
									tunnelIps.add(s);
							}
						}
					}
					if (tunnelIps.isEmpty())
						tunnelIps = Collections.<String>emptySet();
					else
						tunnelIps = Collections.unmodifiableSet(tunnelIps);

					String window = root.node("Window").getString("2m");
					int failures = root.node("Failures").getInt(20);
					String throttleFor = root.node("ThrottleFor").getString("5m");

					int tunnelFailures = root.node("TunnelFailures").getInt(Math.max(3, failures / 2));
					String tunnelThrottleFor = root.node("TunnelThrottleFor").getString("10m");

					ConfigurationNode ban = root.node("PerClientBan");
					boolean banEnabled = ban.node("Enabled").getBoolean(true);
					int banFailures = ban.node("Failures").getInt(6);
					String banFor = ban.node("BanFor").getString("15m");

					String logWindow = root.node("LogWindow").getString("60s");

					return new ThrottleConfig(enabled, tunnelIps, window, failures, throttleFor, tunnelFailures,
							tunnelThrottleFor, banEnabled, banFailures, banFor, logWindow);
				}

			};
	}

	private boolean loadVoteReceiver() {
		try {
			VoteReceiver receiver = bindReceiver(config, tokens);
			receiver.start();
			voteReceiver = receiver;

			logger.info("Votifier enabled.");
			return true;
		} catch (Exception ex) {
			logger.error("Unable to start Votifier vote receiver.", ex);
			return false;
		}
	}

	public synchronized boolean reload() {
		if (stopped) {
			return false;
		}
		try {
			File file = new File(dataDirectory.toFile(), "bungeeconfig.yml");
			if (!file.isFile()) {
				throw new IllegalArgumentException("Missing configuration");
			}
			// Reject malformed YAML before the convenience loader can log parser input or use defaults.
			YamlConfigurationLoader.builder().path(file.toPath()).build().load();
			Config candidate = new Config(file, false);
			Map<String, Key> candidateTokens = readTokens(candidate);
			if (candidateTokens.isEmpty() && (candidate.getTokenSupport() || candidate.getDisableV1())) {
				throw new IllegalArgumentException("Missing vote tokens");
			}
			VoteReceiver next = ReceiverReload.replace(voteReceiver, candidate.getHost(), candidate.getPort(),
					() -> bindReceiver(candidate, candidateTokens), () -> bindReceiver(config, tokens),
					previous -> voteReceiver = previous, this, () -> stopped ? null : voteReceiver);
			config = candidate;
			tokens = candidateTokens;
			VoteProtocolPolicy.setDisableV1(candidate.getDisableV1());
			voteReceiver = next;
			return true;
		} catch (Exception ex) {
			logger.error("Vote receiver reload failed (" + ex.getClass().getSimpleName() + ")");
			return false;
		}
	}
}
