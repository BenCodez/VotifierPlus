package com.vexsoftware.votifier.bungee;

import java.io.File;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.security.CodeSource;
import java.security.Key;
import java.security.KeyPair;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.config.Configuration;
import net.md_5.bungee.config.ConfigurationProvider;

public class VotifierPlusBungee extends Plugin {

	/** Optional read-only management-plane snapshot; never participates in vote processing. */
	public VotifierDiagnosticsSnapshot getNetworkHealthSnapshot() {
		return VotifierDiagnostics.snapshot(voteReceiver);
	}
	private VotifierPlusBungee instance;
	@Getter
	private volatile VoteReceiver voteReceiver;
	private boolean stopped;
	@Getter
	private volatile Config config;
	@Getter
	@Setter
	private volatile KeyPair keyPair;
	private String buildNumber = "NOTSET";
	private Map<String, Key> tokens;

	private Map<String, Key> readTokens(Config config) {
		Map<String, Key> tokens = new HashMap<>();
		for (String key : config.getTokens()) {
			tokens.put(key, TokenUtil.createKeyFrom(config.getToken(key)));
		}
		return tokens;
	}

	@Override
	public synchronized void onEnable() {
		stopped = false;
		instance = this;
		config = new Config(this);
		config.load();
		if (!config.containsTokens()) {
			config.setToken("default", TokenUtil.newToken());
		}
		tokens = readTokens(config);
		getProxy().getPluginManager().registerCommand(this, new VotifierPlusCommand(this));
		File rsaDirectory = new File(getDataFolder() + "/rsa");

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
			getLogger().severe("Error reading configuration file or RSA keys");
			return;
		}

		BStatsMetricsBungee metrics = new BStatsMetricsBungee(this, 20283);
		loadVersionFile();
		if (!buildNumber.equals("NOTSET")) {
			metrics.addCustomChart(new BStatsMetricsBungee.SimplePie("dev_build_number", () -> "" + buildNumber));
		}

		loadVoteReceiver();
	}

	private Configuration getVersionFile() {
		CodeSource src;
		try {
			src = this.getClass().getProtectionDomain().getCodeSource();
		} catch (Exception ignored) {
			return null;
		}
		byte[] versionData = ZipResourceReader.read(src == null ? null : src.getLocation(), "votifierplusversion.yml");
		if (versionData == null) {
			return null;
		}
		try (Reader versionReader = new InputStreamReader(new ByteArrayInputStream(versionData), StandardCharsets.UTF_8)) {
			return ConfigurationProvider.getProvider(net.md_5.bungee.config.YamlConfiguration.class)
					.load(versionReader);
		} catch (Exception ignored) {
			// Optional build metadata must not interfere with plugin startup.
		}
		return null;
	}

	public void loadVersionFile() {
		Configuration conf = getVersionFile();
		if (conf != null) {
			buildNumber = conf.get("buildnumber", "NOTSET");
		}
	}

	public void reload() {
		tryReload();
	}

	public synchronized boolean tryReload() {
		if (stopped) {
			return false;
		}
		try {
			Config candidate = new Config(this);
			candidate.loadExisting();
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
			getLogger().warning("Vote receiver reload failed (" + ex.getClass().getSimpleName() + ")");
			return false;
		}
	}

	@Override
	public synchronized void onDisable() {
		stopped = true;
		if (voteReceiver != null) {
			voteReceiver.shutdown();
			voteReceiver = null;
		}
	}

	private VoteReceiver bindReceiver(Config config, Map<String, Key> tokens) throws Exception {
		return new VoteReceiver(config.getHost(), config.getPort()) {

				@Override
				public void logWarning(String warn) {
					getLogger().warning(warn);
				}

				@Override
				public void logSevere(String msg) {
					getLogger().severe(msg);
				}

				@Override
				public void log(String msg) {
					getLogger().info(msg);
				}

				@Override
				public String getVersion() {
					return getDescription().getVersion();
				}

				@Override
				public Set<String> getServers() {
					return config.getServers();
				}

				@Override
				public ForwardServer getServerData(String s) {
					Configuration d = config.getServerData(s);
					String token = d.getString("Token", "");
					Key tokenKey = null;
					if (!token.isEmpty()) {
						tokenKey = TokenUtil.createKeyFrom(token);
					}
					return new ForwardServer(d.getBoolean("Enabled"), d.getString("Host", ""), d.getInt("Port"),
							d.getString("Key", ""), tokenKey,
							getForwardRetryConfig().withOverrides(
									d.get("ForwardingRetry.RetryIntervalSeconds"),
									d.get("ForwardingRetry.MaxRetries"),
									d.get("ForwardingRetry.RequirePreviousSuccessBeforeRetry")));
				}

				@Override
				public KeyPair getKeyPair() {
					return instance.getKeyPair();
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
						getLogger().info("Debug: " + debug);
					}
				}

				@Override
				public void callEvent(Vote vote) {
					getProxy().getPluginManager()
							.callEvent(new com.vexsoftware.votifier.bungee.events.VotifierEvent(vote));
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
				List<String> ips = config.getData().getStringList("TrustedProxyIps");
				return ips == null ? Collections.<String>emptySet() : new HashSet<String>(ips);
				}

				@Override
				protected ForwardRetryConfig getForwardRetryConfig() {
					return ForwardRetryConfig.parse(
							config.getData().get("ForwardingRetry.RetryIntervalSeconds"),
							config.getData().get("ForwardingRetry.MaxRetries"),
							config.getData().get("ForwardingRetry.RequirePreviousSuccessBeforeRetry"));
				}

				@Override
				public ThrottleConfig getThrottleConfig() {
				  Configuration root = config.getData().getSection("ConnectionThrottle");

				  if (root == null) {
				    return new ThrottleConfig(
				        false,
				        Collections.<String>emptySet(),
				        "2m", 20, "5m",
				        8, "10m",
				        true, 6, "15m",
				        "60s"
				    );
				  }

				  boolean enabled = root.getBoolean("Enabled", true);

				  List<String> ips = root.getStringList("TunnelRemoteIps");
				  Set<String> tunnelIps = new HashSet<String>();
				  if (ips != null) {
				    for (String s : ips) {
				      if (s != null) {
				        s = s.trim();
				        if (!s.isEmpty()) tunnelIps.add(s);
				      }
				    }
				  }
				  if (tunnelIps.isEmpty()) tunnelIps = Collections.<String>emptySet();
				  else tunnelIps = Collections.unmodifiableSet(tunnelIps);

				  String window = root.getString("Window", "2m");
				  int failures = root.getInt("Failures", 20);
				  String throttleFor = root.getString("ThrottleFor", "5m");

				  int tunnelFailures = root.getInt("TunnelFailures", Math.max(3, failures / 2));
				  String tunnelThrottleFor = root.getString("TunnelThrottleFor", "10m");

				 Configuration ban = root.getSection("PerClientBan");
				  boolean banEnabled = ban == null ? true : ban.getBoolean("Enabled", true);
				  int banFailures = ban == null ? 6 : ban.getInt("Failures", 6);
				  String banFor = ban == null ? "15m" : ban.getString("BanFor", "15m");

				  String logWindow = root.getString("LogWindow", "60s");

				  return new ThrottleConfig(
				      enabled,
				      tunnelIps,
				      window, failures, throttleFor,
				      tunnelFailures, tunnelThrottleFor,
				      banEnabled, banFailures, banFor,
				      logWindow
				  );
				}

			};
	}

	private void loadVoteReceiver() {
		try {
			voteReceiver = bindReceiver(config, tokens);
			voteReceiver.start();

			getLogger().info("Votifier enabled.");
		} catch (Exception ex) {
			return;
		}
	}

}
