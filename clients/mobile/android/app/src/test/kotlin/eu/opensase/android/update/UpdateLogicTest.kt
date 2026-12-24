package eu.opensase.android.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateLogicTest {

    @Test
    fun compareSemver_table() {
        data class Case(val a: String, val b: String, val wantSign: Int?)

        val cases = listOf(
            Case("1.0.0", "1.0.0", 0),
            Case("v1.0.0", "1.0.0", 0),
            Case("1.0.0", "v1.0.0", 0),
            Case("1.0.1", "1.0.0", 1),
            Case("1.0.0", "1.0.1", -1),
            Case("1.2.0", "1.10.0", -1),
            Case("1.10.0", "1.2.0", 1),
            Case("2.0.0", "1.9.9", 1),
            Case("1.0.0", "1.0.0-rc.1", 1),
            Case("1.0.0-rc.1", "1.0.0", -1),
            Case("1.0.0-rc.1", "1.0.0-rc.1", 0),
            Case("1.0.0-rc.2", "1.0.0-rc.1", 1),
            Case("1.0.0-rc.10", "1.0.0-rc.2", 1),
            Case("1.0.0-alpha", "1.0.0-beta", -1),
            Case("1.0.0-alpha.1", "1.0.0-alpha", 1),
            Case("1.0.0-1", "1.0.0-alpha", -1),
            Case("1.0.0-alpha-1", "1.0.0-alpha-2", -1),
            Case("0.0.1", "0.0.0", 1),
            Case("dev", "1.0.0", null),
            Case("1.0.0", "dev", null),
            Case("", "1.0.0", null),
            Case("1.0", "1.0.0", null),
            Case("01.0.0", "1.0.0", null),
            Case("1.0.0-01", "1.0.0", null),
            Case("1.0.0-", "1.0.0", null),
            Case("vv1.0.0", "1.0.0", null),
            Case("1.0.0+1", "1.0.0", null),
        )

        for (c in cases) {
            val got = compareSemver(c.a, c.b)
            val gotSign = got?.let {
                when {
                    it < 0 -> -1
                    it > 0 -> 1
                    else -> 0
                }
            }
            assertEquals("compareSemver(${c.a}, ${c.b})", c.wantSign, gotSign)
        }
    }

    @Test
    fun versionHelpers_handleValidAndInvalidInputs() {
        assertTrue(isNewerVersion("1.4.0", "1.3.0"))
        assertTrue(isNewerVersion("1.4.0", "1.4.0-rc.2"))
        assertFalse(isNewerVersion("1.4.0", "1.4.0"))
        assertFalse(isNewerVersion("1.3.0", "1.4.0"))
        assertFalse(isNewerVersion("1.4.0", "dev"))

        assertTrue(isVersionAtLeast("1.4.0", "1.4.0"))
        assertTrue(isVersionAtLeast("1.4.1", "1.4.0"))
        assertTrue(isVersionAtLeast("1.4.0", "1.4.0-rc.1"))
        assertFalse(isVersionAtLeast("1.4.0-rc.1", "1.4.0"))
        assertFalse(isVersionAtLeast("1.3.9", "1.4.0"))
        assertFalse(isVersionAtLeast("dev", "1.4.0"))

        assertEquals("1.4.0-rc.1", normalizeSemver("v1.4.0-rc.1"))
        assertNull(normalizeSemver("../1.4.0"))
    }

    @Test
    fun sanitizeUpdateError_stripsControlsCollapsesWhitespaceAndCapsLength() {
        assertEquals("", sanitizeUpdateError(null))
        assertEquals("", sanitizeUpdateError("   \n\t  "))
        assertEquals("bad signature here", sanitizeUpdateError("bad\u0000\nsignature\t\r  here"))

        val longAscii = "a".repeat(300)
        val trimmed = sanitizeUpdateError(longAscii)
        assertEquals(200, trimmed.length)
        assertTrue(trimmed.encodeToByteArray().size <= 200)

        // Multi-byte UTF-8 characters stay within 200 bytes and 200 characters.
        val longUtf8 = "è".repeat(150)
        val trimmedUtf8 = sanitizeUpdateError(longUtf8)
        assertTrue(trimmedUtf8.length <= 200)
        assertTrue(trimmedUtf8.encodeToByteArray().size <= 200)
        assertEquals(100, trimmedUtf8.length)
    }

    @Test
    fun decideOnStatus_initialNoRequestReportsIdleOnce() {
        val first = decideOnStatus(
            offered = null,
            runningVersion = "1.3.0",
            trackedRequestKey = null,
            lastNotifiedRequestId = "",
            isBusy = false,
        )
        assertEquals(UpdateReport(phase = UpdatePhase.IDLE, canInstall = true), first.report)
        assertFalse(first.shouldNotify)
        assertEquals("", first.nextTrackedRequestKey)

        // Second tick with the same empty state reports nothing.
        val second = decideOnStatus(
            offered = null,
            runningVersion = "1.3.0",
            trackedRequestKey = first.nextTrackedRequestKey,
            lastNotifiedRequestId = "",
            isBusy = false,
        )
        assertNull(second.report)
        assertFalse(second.shouldNotify)
    }

    @Test
    fun decideOnStatus_newRequestReportsWaitingAndNotifiesOncePerRequestId() {
        val offered = OfferedUpdate(version = "1.4.0", releaseUrl = "https://example.com/", requestId = "req-1")

        val first = decideOnStatus(
            offered = offered,
            runningVersion = "1.3.0",
            trackedRequestKey = "",
            lastNotifiedRequestId = "",
            isBusy = false,
        )
        assertEquals(
            UpdateReport(requestId = "req-1", version = "1.4.0", phase = UpdatePhase.WAITING, canInstall = true),
            first.report,
        )
        assertTrue(first.shouldNotify)
        assertEquals("req-1", first.notifyRequestId)
        assertEquals("1.4.0", first.notifyVersion)
        assertEquals("req-1:1.4.0", first.nextTrackedRequestKey)

        // Next tick with the same request already notified: no report and no notification.
        val repeat = decideOnStatus(
            offered = offered,
            runningVersion = "1.3.0",
            trackedRequestKey = first.nextTrackedRequestKey,
            lastNotifiedRequestId = "req-1",
            isBusy = false,
        )
        assertNull(repeat.report)
        assertFalse(repeat.shouldNotify)

        // After a process restart with the same request ID stored in prefs: reports waiting again
        // but does not show a second notification.
        val afterRestart = decideOnStatus(
            offered = offered,
            runningVersion = "1.3.0",
            trackedRequestKey = null,
            lastNotifiedRequestId = "req-1",
            isBusy = false,
        )
        assertEquals(UpdatePhase.WAITING, afterRestart.report?.phase)
        assertFalse(afterRestart.shouldNotify)

        // A new request ID reports waiting and notifies again.
        val nextReq = offered.copy(requestId = "req-2")
        val replaced = decideOnStatus(
            offered = nextReq,
            runningVersion = "1.3.0",
            trackedRequestKey = first.nextTrackedRequestKey,
            lastNotifiedRequestId = "req-1",
            isBusy = false,
        )
        assertEquals("req-2", replaced.report?.requestId)
        assertEquals(UpdatePhase.WAITING, replaced.report?.phase)
        assertTrue(replaced.shouldNotify)
        assertEquals("req-2", replaced.notifyRequestId)
    }

    @Test
    fun decideOnStatus_cancelledRequestReportsIdleAndAlreadyUpdatedDoesNotNotify() {
        val cancelled = decideOnStatus(
            offered = OfferedUpdate(version = "1.4.0", releaseUrl = "https://example.com/", requestId = ""),
            runningVersion = "1.3.0",
            trackedRequestKey = "req-1:1.4.0",
            lastNotifiedRequestId = "req-1",
            isBusy = false,
        )
        assertEquals(UpdateReport(phase = UpdatePhase.IDLE, canInstall = true), cancelled.report)
        assertFalse(cancelled.shouldNotify)
        assertEquals("", cancelled.nextTrackedRequestKey)

        // Already running target version: stale request is ignored and does not overwrite done.
        val upToDate = decideOnStatus(
            offered = OfferedUpdate(version = "1.4.0", releaseUrl = "https://example.com/", requestId = "req-1"),
            runningVersion = "1.4.0",
            trackedRequestKey = "",
            lastNotifiedRequestId = "",
            isBusy = false,
        )
        assertNull(upToDate.report)
        assertFalse(upToDate.shouldNotify)
    }

    @Test
    fun decideOnStatus_busySkipsReportsAndNotifications() {
        val busy = decideOnStatus(
            offered = OfferedUpdate(version = "1.4.0", requestId = "req-9"),
            runningVersion = "1.3.0",
            trackedRequestKey = "",
            lastNotifiedRequestId = "",
            isBusy = true,
        )
        assertNull(busy.report)
        assertFalse(busy.shouldNotify)
        assertEquals("", busy.nextTrackedRequestKey)
    }

    @Test
    fun decidePostRestartOutcome_reportsDoneOrFailedAndPreservesReportAcrossStatusTicks() {
        assertNull(decidePostRestartOutcome(null, "1.4.0"))
        assertNull(decidePostRestartOutcome(PendingInstall("", ""), "1.4.0"))

        val pending = PendingInstall(requestId = "req-1", targetVersion = "1.4.0")

        // Equal version -> done.
        val equal = decidePostRestartOutcome(pending, "1.4.0")
        assertNotNull(equal)
        assertEquals(
            UpdateReport(requestId = "req-1", version = "1.4.0", phase = UpdatePhase.DONE, canInstall = true),
            equal!!.report,
        )
        assertEquals(UpdatePhase.IDLE, equal.localState.phase)
        assertEquals("", equal.trackedRequestKey)

        // A follow-up status tick with stale req-1 must not clobber the done report.
        val afterDone = decideOnStatus(
            offered = OfferedUpdate(version = "1.4.0", requestId = "req-1"),
            runningVersion = "1.4.0",
            trackedRequestKey = equal.trackedRequestKey,
            lastNotifiedRequestId = "req-1",
            isBusy = false,
        )
        assertNull(afterDone.report)

        // Newer version -> done.
        val newer = decidePostRestartOutcome(pending, "1.5.0")
        assertEquals(UpdatePhase.DONE, newer!!.report.phase)

        // Older version -> failed.
        val older = decidePostRestartOutcome(pending, "1.3.0")
        assertNotNull(older)
        assertEquals(UpdatePhase.FAILED, older!!.report.phase)
        assertEquals("req-1", older.report.requestId)
        assertEquals("1.4.0", older.report.version)
        assertTrue(older.report.error.isNotEmpty())
        assertTrue(older.report.canInstall)
        assertEquals(UpdatePhase.FAILED, older.localState.phase)
        assertEquals("req-1:1.4.0", older.trackedRequestKey)

        // A follow-up status tick for the same req-1 must not overwrite the failed report.
        val afterFail = decideOnStatus(
            offered = OfferedUpdate(version = "1.4.0", requestId = "req-1"),
            runningVersion = "1.3.0",
            trackedRequestKey = older.trackedRequestKey,
            lastNotifiedRequestId = "req-1",
            isBusy = false,
        )
        assertNull(afterFail.report)

        // Prerelease running when final release was requested -> failed.
        val pre = decidePostRestartOutcome(pending, "1.4.0-rc.1")
        assertEquals(UpdatePhase.FAILED, pre!!.report.phase)
    }

    @Test
    fun decideInstallOutcome_abortedAndFailures() {
        val abortedWithReq = decideInstallOutcome(
            kind = InstallOutcomeKind.ABORTED,
            statusMessage = "User cancelled",
            requestId = "req-5",
            version = "1.4.0",
        )
        assertEquals(LocalUpdateState(phase = UpdatePhase.IDLE), abortedWithReq.localState)
        assertEquals(
            UpdateReport(requestId = "req-5", version = "1.4.0", phase = UpdatePhase.WAITING, canInstall = true),
            abortedWithReq.report,
        )
        assertEquals("req-5:1.4.0", abortedWithReq.trackedRequestKey)

        val abortedNoReq = decideInstallOutcome(
            kind = InstallOutcomeKind.ABORTED,
            statusMessage = null,
            requestId = "",
            version = "1.4.0",
        )
        assertEquals(LocalUpdateState(phase = UpdatePhase.IDLE), abortedNoReq.localState)
        assertEquals(UpdateReport(phase = UpdatePhase.IDLE, canInstall = true), abortedNoReq.report)

        val storage = decideInstallOutcome(
            kind = InstallOutcomeKind.STORAGE,
            statusMessage = "INSTALL_FAILED_INSUFFICIENT_STORAGE",
            requestId = "req-5",
            version = "1.4.0",
        )
        assertEquals(UpdatePhase.FAILED, storage.localState.phase)
        assertEquals("not enough storage space", storage.localState.error)
        assertEquals(storage.localState.error, storage.report.error)
        assertEquals(UpdatePhase.FAILED, storage.report.phase)
        assertTrue(storage.report.canInstall)

        val longMsg = "x".repeat(300)
        val other = decideInstallOutcome(
            kind = InstallOutcomeKind.OTHER_FAILURE,
            statusMessage = longMsg,
            requestId = "req-5",
            version = "1.4.0",
        )
        assertEquals(200, other.localState.error.length)
        assertEquals(200, other.report.error.length)
    }
}
