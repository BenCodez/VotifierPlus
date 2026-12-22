package com.bencodez.votifierplus.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.security.Key;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

import javax.crypto.KeyGenerator;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.vexsoftware.votifier.model.Vote;
import com.vexsoftware.votifier.net.ReceiverReload;
import com.vexsoftware.votifier.net.VoteReceiver;

class ReceiverReloadTest {
	private static final String LOCAL = "127.0.0.1";
	private final LinkedBlockingQueue<Vote> events = new LinkedBlockingQueue<>();
	private Key key;
	private VoteReceiver active;
	private int port;

	@BeforeEach
	void start() throws Exception {
		key = KeyGenerator.getInstance("HmacSHA256").generateKey();
		active = bind(LOCAL);
		port = active.getServer().getLocalPort();
		active.start();
		checkVote();
	}

	@AfterEach
	void stop() throws Exception {
		if (active != null) {
			active.shutdown();
			active.join(3000);
			assertTrue(active.isRetired());
		}
		assertTrue(events.isEmpty());
	}

	private VoteReceiver bind(String host) throws Exception {
		var settings = new VoteReceiver.Settings(host, port, "test", true, true,
				null, Map.of("example.test", key), Set.of(), null, Map.of());
		return VoteReceiver.bind(settings, Logger.getAnonymousLogger(), events::add);
	}

	private void checkVote() throws Exception {
		VoteReceiverBindingTest.assertVoteAccepted(port, key);
		assertNotNull(events.poll(3, TimeUnit.SECONDS));
	}

	private synchronized void replace(String host, Callable<VoteReceiver> candidate) throws Exception {
		active = ReceiverReload.replace(active, host, port, candidate, () -> bind(LOCAL),
				previous -> active = previous, this, () -> active);
	}

	@Test
	void wildcardAndSpecificAddressOverlapInBothDirections() throws Exception {
		for (String host : new String[] {"0.0.0.0", LOCAL}) {
			VoteReceiver previous = active;
			replace(host, () -> {
				assertTrue(previous.isRetired());
				return bind(host);
			});
			assertEquals(host.equals("0.0.0.0"), active.getServer().getInetAddress().isAnyLocalAddress());
			checkVote();
		}
	}

	@Test
	void occupiedRollbackPortPreservesBothFailuresAndAllowsLaterReload() throws Exception {
		BindException failure = new BindException("candidate failed");
		try (ServerSocket owner = new ServerSocket()) {
			Exception rollback = assertThrows(Exception.class, () -> replace(LOCAL, () -> {
				owner.bind(new InetSocketAddress(LOCAL, port));
				throw failure;
			}));
			assertInstanceOf(BindException.class, rollback.getCause());
			assertArrayEquals(new Throwable[] {failure}, rollback.getSuppressed());
			assertTrue(active.isRetired());
			assertFalse(owner.isClosed());
		}
		replace(LOCAL, () -> bind(LOCAL));
		checkVote();
	}

	@Test
	void repeatedFailedReloadsReleaseEveryOldListenerAndWorker() throws Exception {
		for (int cycle = 0; cycle < 10; cycle++) {
			VoteReceiver previous = active;
			BindException failure = new BindException("failed replacement");
			assertSame(failure, assertThrows(BindException.class, () -> replace(LOCAL, () -> {
				throw failure;
			})));
			assertNotSame(previous, active);
			assertTrue(previous.getServer().isClosed());
			assertTrue(previous.isRetired());
			checkVote();
		}
	}
}
