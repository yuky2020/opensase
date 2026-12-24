package eu.opensase.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import eu.opensase.android.graph
import kotlin.concurrent.thread

/**
 * Decides whether [BootReceiver] should reconnect the VPN. After an app update
 * (`MY_PACKAGE_REPLACED`) it reconnects whenever the VPN was on, even with "connect at boot"
 * off. After a device boot the setting still decides. Both paths skip always-on VPN and check
 * consent and enrollment.
 */
internal fun shouldReconnect(
    isPackageReplaced: Boolean,
    connectOnBoot: Boolean,
    wantConnected: Boolean,
    alwaysOnSeen: Boolean,
    vpnPrepared: Boolean,
    enrolled: Boolean,
): Boolean = (isPackageReplaced || connectOnBoot) && wantConnected && !alwaysOnSeen && vpnPrepared && enrolled

/**
 * Reconnects after boot or an app update if the user left the VPN on. Skipped when always-on
 * VPN is set: then the system starts the service itself and a second start would race with it.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val pending = goAsync()
        thread(name = "boot-connect") {
            try {
                val g = context.graph
                g.updates.checkPendingOutcome()
                if (shouldReconnect(
                        isPackageReplaced = action == Intent.ACTION_MY_PACKAGE_REPLACED,
                        connectOnBoot = g.prefs.connectOnBoot,
                        wantConnected = g.prefs.wantConnected,
                        alwaysOnSeen = g.prefs.alwaysOnSeen,
                        vpnPrepared = VpnService.prepare(context) == null,
                        enrolled = g.engine.isEnrolled(),
                    )
                ) {
                    OpenSaseVpnService.connect(context)
                }
            } catch (_: Exception) {
            } finally {
                pending.finish()
            }
        }
    }
}
