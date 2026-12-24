package eu.opensase.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class BootReceiverTest {

    @Test
    fun shouldReconnect_table() {
        data class Case(
            val name: String,
            val isPackageReplaced: Boolean,
            val connectOnBoot: Boolean,
            val wantConnected: Boolean,
            val alwaysOnSeen: Boolean,
            val vpnPrepared: Boolean,
            val enrolled: Boolean,
            val want: Boolean,
        )

        val cases = listOf(
            Case(
                name = "package replaced reconnects even with connectOnBoot off",
                isPackageReplaced = true,
                connectOnBoot = false,
                wantConnected = true,
                alwaysOnSeen = false,
                vpnPrepared = true,
                enrolled = true,
                want = true,
            ),
            Case(
                name = "package replaced skips when VPN was off",
                isPackageReplaced = true,
                connectOnBoot = true,
                wantConnected = false,
                alwaysOnSeen = false,
                vpnPrepared = true,
                enrolled = true,
                want = false,
            ),
            Case(
                name = "package replaced skips when always-on is enabled",
                isPackageReplaced = true,
                connectOnBoot = true,
                wantConnected = true,
                alwaysOnSeen = true,
                vpnPrepared = true,
                enrolled = true,
                want = false,
            ),
            Case(
                name = "package replaced skips without VPN consent",
                isPackageReplaced = true,
                connectOnBoot = true,
                wantConnected = true,
                alwaysOnSeen = false,
                vpnPrepared = false,
                enrolled = true,
                want = false,
            ),
            Case(
                name = "package replaced skips when not enrolled",
                isPackageReplaced = true,
                connectOnBoot = true,
                wantConnected = true,
                alwaysOnSeen = false,
                vpnPrepared = true,
                enrolled = false,
                want = false,
            ),
            Case(
                name = "boot respects connectOnBoot off",
                isPackageReplaced = false,
                connectOnBoot = false,
                wantConnected = true,
                alwaysOnSeen = false,
                vpnPrepared = true,
                enrolled = true,
                want = false,
            ),
            Case(
                name = "boot reconnects when connectOnBoot on and checks pass",
                isPackageReplaced = false,
                connectOnBoot = true,
                wantConnected = true,
                alwaysOnSeen = false,
                vpnPrepared = true,
                enrolled = true,
                want = true,
            ),
            Case(
                name = "boot skips when always-on is enabled",
                isPackageReplaced = false,
                connectOnBoot = true,
                wantConnected = true,
                alwaysOnSeen = true,
                vpnPrepared = true,
                enrolled = true,
                want = false,
            ),
            Case(
                name = "boot skips without VPN consent",
                isPackageReplaced = false,
                connectOnBoot = true,
                wantConnected = true,
                alwaysOnSeen = false,
                vpnPrepared = false,
                enrolled = true,
                want = false,
            ),
        )

        for (c in cases) {
            assertEquals(
                c.name,
                c.want,
                shouldReconnect(
                    isPackageReplaced = c.isPackageReplaced,
                    connectOnBoot = c.connectOnBoot,
                    wantConnected = c.wantConnected,
                    alwaysOnSeen = c.alwaysOnSeen,
                    vpnPrepared = c.vpnPrepared,
                    enrolled = c.enrolled,
                ),
            )
        }
    }
}
