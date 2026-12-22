package com.bencodez.votifierplus.tests.live;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import com.vexsoftware.votifier.net.VoteReceiver;

import net.md_5.bungee.api.plugin.Listener;
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.event.EventHandler;

import com.vexsoftware.votifier.bungee.events.VotifierEvent;

public final class BungeeProbe extends Plugin implements Listener {
	@Override
	public void onEnable() {
		getProxy().getPluginManager().registerListener(this, this);
	}

	@EventHandler
	public void onVote(VotifierEvent event) {
		com.vexsoftware.votifier.bungee.VotifierPlusBungee plugin =
				(com.vexsoftware.votifier.bungee.VotifierPlusBungee) getProxy().getPluginManager().getPlugin("VotifierPlus");
		String name = event.getVote().getUsername();
		VoteReceiver receiver = plugin.getVoteReceiver();
		if ("DrainVote".equals(name)) {
			mark("draining");
			long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(12);
			while (!receiver.getServer().isClosed()) {
				if (System.nanoTime() >= deadline) {
					throw new IllegalStateException("Listener did not close during vote delivery");
				}
				pause();
			}
			Receipt.recordFields(event.getVote(), "");
			return;
		}
		Receipt.record(event.getVote(), plugin.getNetworkHealthSnapshot());
		if ("QueuedBefore".equals(name) || "QueuedAfter".equals(name)) {
			getProxy().getScheduler().runAsync(this, () -> observeRetry(receiver, name));
		}
	}

	private static void mark(String name) {
		try {
			Files.createFile(Path.of(name));
		} catch (IOException error) {
			throw new IllegalStateException(error);
		}
	}

	private static void pause() {
		try {
			Thread.sleep(20);
		} catch (InterruptedException error) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException(error);
		}
	}

	// Test-only observation under the same lock used by queueRetry.
	private static void observeRetry(VoteReceiver receiver, String name) {
		try {
			Field field = VoteReceiver.class.getDeclaredField("voteForwarder");
			field.setAccessible(true);
			Object forwarder = field.get(receiver);
			Field lock = forwarder.getClass().getDeclaredField("lifecycleLock");
			Field pending = forwarder.getClass().getDeclaredField("pendingRetries");
			lock.setAccessible(true);
			pending.setAccessible(true);
			long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
			while (System.nanoTime() < deadline) {
				int count;
				synchronized (lock.get(forwarder)) {
					count = pending.getInt(forwarder);
				}
				if (count == 1) {
					mark(name);
					return;
				}
				pause();
			}
			throw new IllegalStateException("No pending retry observed");
		} catch (ReflectiveOperationException error) {
			throw new IllegalStateException(error);
		}
	}
}
