package com.bencodez.votifierplus.tests.live;

import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.plugin.java.JavaPlugin;

import com.vexsoftware.votifier.model.VotifierEvent;
import com.vexsoftware.votifier.net.VoteReceiver;

public final class BukkitProbe extends JavaPlugin implements Listener {
	@Override
	public void onEnable() {
		getServer().getPluginManager().registerEvents(this, this);
	}

	@EventHandler
	public void onJoin(PlayerJoinEvent event) {
		String permission = switch (event.getPlayer().getName()) {
		case "AllowedCI" -> "Test";
		case "HelpCI" -> "Help";
		case "ReloadCI" -> "Reload";
		case "KeysCI" -> "GenerateKeys";
		default -> null;
		};
		if (permission != null && !event.getPlayer().isOp()) {
			event.getPlayer().addAttachment(this, "VotifierPlus." + permission, true);
		}
	}

	@EventHandler
	public void onVote(VotifierEvent event) {
		if (Boolean.getBoolean("ci.folia")) {
			try {
				if (!Boolean.TRUE.equals(org.bukkit.Bukkit.class.getMethod("isGlobalTickThread").invoke(null))) {
					throw new IllegalStateException("Vote outside the Folia global region");
				}
			} catch (ReflectiveOperationException error) {
				throw new IllegalStateException(error);
			}
		}
		if ("AfterBurst".equals(event.getVote().getUsername())) {
			long listeners = Thread.getAllStackTraces().keySet().stream()
					.filter(thread -> thread instanceof VoteReceiver receiver && receiver.getServer() != null
							&& !receiver.getServer().isClosed()).count();
			if (listeners != 1) {
				throw new IllegalStateException("Expected one vote listener, found " + listeners);
			}
		}
		Receipt.record(event.getVote(), com.vexsoftware.votifier.VotifierPlus.getInstance().getNetworkHealthSnapshot());
	}
}
