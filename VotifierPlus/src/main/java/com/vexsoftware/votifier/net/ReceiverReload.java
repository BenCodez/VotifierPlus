package com.vexsoftware.votifier.net;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Switches platform listeners without starting a second accept loop during retirement. */
public final class ReceiverReload {
	private ReceiverReload() {
	}

	/** A different endpoint can be reserved while the old receiver is still serving votes.
	 * An overlapping bind must retire first, so keep a factory for the last working settings. */
	public static VoteReceiver replace(VoteReceiver current, String host, int port, Callable<VoteReceiver> bind,
			Callable<VoteReceiver> rollback, Consumer<VoteReceiver> restore,
			Object lifecycleLock, Supplier<VoteReceiver> active) throws Exception {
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
		boolean retiring = false;
		try {
			if (!overlap) {
				next = bind.call();
			}
			if (current != null) {
				retiring = true;
				retire(current);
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
				if (retiring && live && socket.isClosed()) {
					if (current.isRetired()) {
						restorePrevious(rollback, restore);
					} else {
						restoreAfterRetirement(current, rollback, restore, lifecycleLock, active);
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

	private static void restorePrevious(Callable<VoteReceiver> rollback, Consumer<VoteReceiver> restore) throws Exception {
		VoteReceiver previous = rollback.call();
		try {
			previous.startAndAwaitReady();
			restore.accept(previous);
		} catch (RuntimeException failure) {
			previous.shutdown();
			throw failure;
		}
	}

	// Only the reload that closed a live listener can schedule recovery. A later
	// successful reload or disable invalidates it under the same platform lock.
	private static void restoreAfterRetirement(VoteReceiver current, Callable<VoteReceiver> rollback,
			Consumer<VoteReceiver> restore, Object lifecycleLock, Supplier<VoteReceiver> active) {
		Thread recovery = new Thread(() -> {
			try {
				while (true) {
					synchronized (lifecycleLock) {
						if (active.get() != current) {
							return;
						}
						if (current.retirementFailed()) {
							current.logWarning("Cannot restore vote listener after failed socket cleanup");
							return;
						}
						if (current.isRetired()) {
							restorePrevious(rollback, restore);
							return;
						}
					}
					Thread.sleep(100);
				}
			} catch (InterruptedException interrupted) {
				Thread.currentThread().interrupt();
			} catch (Exception failure) {
				current.logWarning("Delayed vote listener recovery failed (" + failure.getClass().getSimpleName() + ")");
			}
		}, "Votifier-ReloadRecovery");
		recovery.setDaemon(true);
		recovery.start();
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
