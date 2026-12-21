package com.bencodez.votifierplus.tests.live;

import com.google.inject.Inject;
import com.vexsoftware.votifier.net.VoteReceiver;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.event.Subscribe;
import com.vexsoftware.votifier.velocity.VotifierPlusVelocity;
import com.vexsoftware.votifier.velocity.event.VotifierEvent;

public final class VelocityProbe {
	private final ProxyServer proxy;
	private volatile long warmHeap;

	@Inject
	public VelocityProbe(ProxyServer proxy) {
		this.proxy = proxy;
	}

	@Subscribe
	public void onVote(VotifierEvent event) {
		VotifierPlusVelocity plugin = (VotifierPlusVelocity) proxy.getPluginManager()
				.getPlugin("votifierplus").orElseThrow().getInstance().orElseThrow();
		// Exactly one vote has been submitted since this reload.
		String user = event.getVote().getUsername();
		// Async delivery may overlap a temporarily absent receiver during reload.
		if (user.startsWith("During")) {
			Receipt.recordFields(event.getVote(), "");
			return;
		}
		if ("Warm".equals(user) || user.startsWith("Cycle")) {
			if ("Warm".equals(user) || "Cycle9".equals(user)) {
				// Compare like-for-like retained heap on this disposable JVM only.
				System.gc();
				Runtime runtime = Runtime.getRuntime();
				long used = runtime.totalMemory() - runtime.freeMemory();
				if ("Warm".equals(user)) {
					warmHeap = used;
				} else {
					System.out.println("CI heap delta after ten reloads: " + (used - warmHeap));
					if (warmHeap == 0 || used - warmHeap > 32L * 1024 * 1024) {
						throw new IllegalStateException("Reload heap growth exceeded 32 MiB");
					}
				}
			}
			int receivers = 0;
			int workers = 0;
			for (Thread thread : Thread.getAllStackTraces().keySet()) {
				// Shutdown closes the socket before the accept thread exits.
				if (thread instanceof VoteReceiver receiver && receiver.getServer() != null
						&& !receiver.getServer().isClosed()) {
					receivers++;
				}
				if (thread.getName().startsWith("Votifier-Connection-")) {
					workers++;
				}
			}
			if (receivers != 1 || workers != 1) {
				throw new IllegalStateException("Unexpected receiver/worker counts " + receivers + "/" + workers);
			}
		}
		Receipt.record(event.getVote(), plugin.getNetworkHealthSnapshot());
	}
}
