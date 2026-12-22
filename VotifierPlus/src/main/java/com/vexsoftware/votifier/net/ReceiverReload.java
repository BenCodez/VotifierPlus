package com.vexsoftware.votifier.net;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Switches platform listeners without starting a second accept loop during retirement. */
public final class ReceiverReload {
	private ReceiverReload() {
	}

	/** A different endpoint can be reserved while the old receiver is still serving votes.
	 * An overlapping bind must retire first, so keep a factory for the last working settings. */
	public static VoteReceiver replace(VoteReceiver current, String host, int port, Callable<VoteReceiver> bind,
			Callable<VoteReceiver> rollback, Consumer<VoteReceiver> restore) throws Exception {
		if (port < 1 || port > 65535) {
			throw new IllegalArgumentException("Invalid listener port");
		}
		if (Thread.currentThread().isInterrupted()) {
			throw new IllegalStateException("Reload interrupted");
		}
		InetAddress address = InetAddress.getByName(host);
		ServerSocket socket = current == null ? null : current.getServer();
		boolean live = socket != null && !socket.isClosed();
		boolean overlap = live && socket.getLocalPort() == port && (address.equals(socket.getInetAddress())
				|| address.isAnyLocalAddress() || socket.getInetAddress().isAnyLocalAddress());
		VoteReceiver next = null;
		boolean retired = false;
		try {
			if (!overlap) {
				next = bind.call();
			}
			if (current != null) {
				retire(current);
				retired = true;
			}
			if (next == null) {
				next = bind.call();
			}
			next.startAndAwaitReady();
			return next;
		} catch (Exception failure) {
			// An interrupted startup must not cancel its own cleanup or rollback.
			boolean interrupted = Thread.interrupted();
			try {
				if (next != null) {
					retire(next);
				}
				if (retired && live) {
					VoteReceiver previous = rollback.call();
					try {
						previous.startAndAwaitReady();
						restore.accept(previous);
					} catch (RuntimeException restoreFailure) {
						previous.shutdown();
						throw restoreFailure;
					}
				}
			} catch (Exception cleanupFailure) {
				cleanupFailure.addSuppressed(failure);
				throw cleanupFailure;
			} finally {
				if (interrupted) {
					Thread.currentThread().interrupt();
				}
			}
			throw failure;
		}
	}

	private static void retire(VoteReceiver receiver) {
		receiver.shutdown();
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
		boolean interrupted = Thread.interrupted();
		try {
			while (!receiver.isRetired()) {
				if (System.nanoTime() >= deadline) {
					throw new IllegalStateException("Receiver retirement incomplete");
				}
				try {
					Thread.sleep(5);
				} catch (InterruptedException ex) {
					interrupted = true;
				}
			}
		} finally {
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}
}
