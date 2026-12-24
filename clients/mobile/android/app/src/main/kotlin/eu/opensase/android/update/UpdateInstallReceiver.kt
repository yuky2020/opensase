package eu.opensase.android.update

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import eu.opensase.android.graph

/** Receives PackageInstaller session outcomes for self-updates. Non-exported. */
class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        context.graph.updates.onInstallResult(intent)
    }
}
