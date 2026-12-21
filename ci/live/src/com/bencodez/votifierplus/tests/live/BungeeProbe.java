package com.bencodez.votifierplus.tests.live;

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
		Receipt.record(event.getVote());
	}
}
