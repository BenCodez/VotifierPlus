package com.bencodez.votifierplus.tests.live;

import com.velocitypowered.api.event.Subscribe;
import com.vexsoftware.votifier.velocity.event.VotifierEvent;

public final class VelocityProbe {
	@Subscribe
	public void onVote(VotifierEvent event) {
		Receipt.record(event.getVote());
	}
}
