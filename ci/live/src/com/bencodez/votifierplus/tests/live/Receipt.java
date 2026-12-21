package com.bencodez.votifierplus.tests.live;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.TreeSet;

import com.vexsoftware.votifier.diagnostic.VotifierDiagnosticsSnapshot;
import com.vexsoftware.votifier.model.Vote;

final class Receipt {
	static synchronized void record(Vote vote, VotifierDiagnosticsSnapshot health) {
		if (!Boolean.TRUE.equals(health.getProviderPresent())
				|| !Boolean.TRUE.equals(health.getListenerInitialized())
				|| !Boolean.TRUE.equals(health.getForwardingKnown())) {
			throw new IllegalStateException("Incomplete VotifierPlus diagnostics");
		}
		String targets = String.join(",", new TreeSet<>(health.getForwardingDestinations()));
		recordFields(vote, targets);
	}

	static synchronized void recordFields(Vote vote, String targets) {
		String line = String.join(" ", vote.getServiceName(), vote.getUsername(), vote.getAddress(),
				vote.getTimeStamp(), vote.getSourceAddress(), "[" + targets + "]");
		try {
			Files.writeString(Path.of("votes.txt"), line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
		} catch (IOException ex) {
			throw new UncheckedIOException(ex);
		}
	}
}
