package com.bencodez.votifierplus.tests.live;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import com.vexsoftware.votifier.model.Vote;

final class Receipt {
	static synchronized void record(Vote vote) {
		String line = String.join(" ", vote.getServiceName(), vote.getUsername(), vote.getAddress(),
				vote.getTimeStamp());
		try {
			Files.writeString(Path.of("votes.txt"), line + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
		} catch (IOException ex) {
			throw new UncheckedIOException(ex);
		}
	}
}
