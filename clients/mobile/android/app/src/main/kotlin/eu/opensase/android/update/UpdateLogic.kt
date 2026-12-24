package eu.opensase.android.update

/** Phases reported to the Control Plane and exposed to the Flutter UI. */
object UpdatePhase {
    const val IDLE = "idle"
    const val WAITING = "waiting"
    const val DOWNLOADING = "downloading"
    const val INSTALLING = "installing"
    const val DONE = "done"
    const val FAILED = "failed"
}

/** Parsed update offer extracted from Engine.status(). */
data class OfferedUpdate(
    val version: String,
    val releaseUrl: String = "",
    val requestId: String = "",
)

/** Status report sent to the Control Plane via CoreEngine.reportUpdate. */
data class UpdateReport(
    val requestId: String = "",
    val version: String = "",
    val phase: String,
    val error: String = "",
    val canInstall: Boolean = true,
)

/** Local update state returned to the Flutter UI. */
data class LocalUpdateState(
    val phase: String = UpdatePhase.IDLE,
    val version: String = "",
    val error: String = "",
) {
    val isBusy: Boolean
        get() = phase == UpdatePhase.DOWNLOADING || phase == UpdatePhase.INSTALLING
}

/** Pending install saved in NativePrefs before committing a PackageInstaller session. */
data class PendingInstall(
    val requestId: String,
    val targetVersion: String,
)

/** Result of processing one status snapshot from the Go core. */
data class StatusDecision(
    val report: UpdateReport?,
    val shouldNotify: Boolean,
    val notifyRequestId: String = "",
    val notifyVersion: String = "",
    val nextTrackedRequestKey: String?,
)

/** Outcome decided on process start or after MY_PACKAGE_REPLACED for a saved install. */
data class RestartOutcome(
    val report: UpdateReport,
    val localState: LocalUpdateState,
    val trackedRequestKey: String,
)

/** Final PackageInstaller outcome mapped away from Android status codes. */
enum class InstallOutcomeKind {
    SUCCESS,
    ABORTED,
    STORAGE,
    BLOCKED,
    CONFLICT,
    INCOMPATIBLE,
    INVALID,
    TIMEOUT,
    OTHER_FAILURE,
}

/** State and report update for a final PackageInstaller broadcast. */
data class InstallOutcomeDecision(
    val localState: LocalUpdateState,
    val report: UpdateReport,
    val trackedRequestKey: String,
)

private data class SemVer(
    val major: ULong,
    val minor: ULong,
    val patch: ULong,
    val pre: List<String>,
)

/**
 * Normalizes a release SemVer (MAJOR.MINOR.PATCH with optional -prerelease, optional single
 * leading "v"). Returns the version without "v", or null when invalid.
 */
fun normalizeSemver(raw: String): String? {
    val s = raw.removePrefix("v")
    return if (parseSemver(s) != null) s else null
}

/**
 * Compares two SemVer strings the same way the server does (pkg/version/version.go):
 * MAJOR.MINOR.PATCH with an optional -prerelease that sorts before the matching release.
 * Returns negative if a < b, 0 if equal, positive if a > b, or null if either is invalid.
 */
fun compareSemver(a: String, b: String): Int? {
    val sa = parseSemver(a.removePrefix("v")) ?: return null
    val sb = parseSemver(b.removePrefix("v")) ?: return null
    if (sa.major != sb.major) return sa.major.compareTo(sb.major)
    if (sa.minor != sb.minor) return sa.minor.compareTo(sb.minor)
    if (sa.patch != sb.patch) return sa.patch.compareTo(sb.patch)
    if (sa.pre.isEmpty() && sb.pre.isEmpty()) return 0
    if (sa.pre.isEmpty()) return 1
    if (sb.pre.isEmpty()) return -1
    val len = minOf(sa.pre.size, sb.pre.size)
    for (i in 0 until len) {
        val pa = sa.pre[i]
        val pb = sb.pre[i]
        if (pa == pb) continue
        val aNum = isAsciiDigits(pa)
        val bNum = isAsciiDigits(pb)
        return when {
            aNum && bNum -> if (pa.length != pb.length) pa.length.compareTo(pb.length) else pa.compareTo(pb)
            aNum != bNum -> if (aNum) -1 else 1
            else -> pa.compareTo(pb)
        }
    }
    return sa.pre.size.compareTo(sb.pre.size)
}

/** True when [candidate] is a valid SemVer strictly newer than [current]. */
fun isNewerVersion(candidate: String, current: String): Boolean =
    (compareSemver(candidate, current) ?: return false) > 0

/** True when [running] is a valid SemVer equal to or newer than [target]. */
fun isVersionAtLeast(running: String, target: String): Boolean =
    (compareSemver(running, target) ?: return false) >= 0

private fun parseSemver(s: String): SemVer? {
    if (s.isEmpty()) return null
    val dash = s.indexOf('-')
    val core: String
    val preRaw: String?
    if (dash >= 0) {
        core = s.substring(0, dash)
        preRaw = s.substring(dash + 1)
        if (preRaw.isEmpty()) return null
    } else {
        core = s
        preRaw = null
    }
    val parts = core.split('.')
    if (parts.size != 3) return null
    val major = parseUintNoLeadingZero(parts[0]) ?: return null
    val minor = parseUintNoLeadingZero(parts[1]) ?: return null
    val patch = parseUintNoLeadingZero(parts[2]) ?: return null
    val preParts = if (preRaw != null) {
        val ids = preRaw.split('.')
        if (ids.any { !validPreId(it) }) return null
        ids
    } else {
        emptyList()
    }
    return SemVer(major, minor, patch, preParts)
}

private fun parseUintNoLeadingZero(s: String): ULong? {
    if (!isAsciiDigits(s)) return null
    if (s.length > 1 && s[0] == '0') return null
    return s.toULongOrNull()
}

private fun isAsciiDigits(s: String): Boolean {
    if (s.isEmpty()) return false
    for (ch in s) {
        if (ch < '0' || ch > '9') return false
    }
    return true
}

private fun validPreId(s: String): Boolean {
    if (s.isEmpty()) return false
    var allDigits = true
    for (ch in s) {
        when {
            ch in '0'..'9' -> {}
            ch in 'a'..'z' || ch in 'A'..'Z' || ch == '-' -> allDigits = false
            else -> return false
        }
    }
    if (allDigits && s.length > 1 && s[0] == '0') return false
    return true
}

/**
 * Formats an error string as a single line without control characters, capped at [maxLen]
 * characters and UTF-8 bytes.
 */
fun sanitizeUpdateError(raw: String?, maxLen: Int = 200): String {
    if (raw.isNullOrBlank() || maxLen <= 0) return ""
    val sb = StringBuilder()
    var prevSpace = true
    for (ch in raw) {
        if (ch.isWhitespace() || ch.isISOControl()) {
            if (!prevSpace) {
                sb.append(' ')
                prevSpace = true
            }
        } else {
            sb.append(ch)
            prevSpace = false
        }
    }
    val cleaned = sb.toString().trimEnd()
    if (cleaned.length <= maxLen && cleaned.encodeToByteArray().size <= maxLen) return cleaned
    val out = StringBuilder()
    var bytes = 0
    var i = 0
    while (i < cleaned.length && out.length < maxLen) {
        val ch = cleaned[i]
        if (ch.isHighSurrogate() && i + 1 < cleaned.length && cleaned[i + 1].isLowSurrogate()) {
            if (out.length + 2 > maxLen || bytes + 4 > maxLen) break
            out.append(ch).append(cleaned[i + 1])
            bytes += 4
            i += 2
            continue
        }
        val charBytes = when {
            ch.code <= 0x7F -> 1
            ch.code <= 0x7FF -> 2
            else -> 3
        }
        if (bytes + charBytes > maxLen) break
        out.append(ch)
        bytes += charBytes
        i++
    }
    return out.toString().trimEnd()
}

/** Builds a short user-facing error for a failed PackageInstaller outcome. */
fun formatInstallFailure(kind: InstallOutcomeKind, statusMessage: String?): String {
    val fallback = when (kind) {
        InstallOutcomeKind.STORAGE -> "not enough storage space"
        InstallOutcomeKind.BLOCKED -> "installation was blocked"
        InstallOutcomeKind.CONFLICT -> "package conflicts with installed app"
        InstallOutcomeKind.INCOMPATIBLE -> "update is not compatible with this device"
        InstallOutcomeKind.INVALID -> "update package is invalid"
        InstallOutcomeKind.TIMEOUT -> "installation timed out"
        InstallOutcomeKind.OTHER_FAILURE,
        InstallOutcomeKind.SUCCESS,
        InstallOutcomeKind.ABORTED,
        -> "installation failed"
    }
    if (kind == InstallOutcomeKind.STORAGE) return fallback
    val clean = sanitizeUpdateError(statusMessage)
    return clean.ifEmpty { fallback }
}

/** Builds a stable tracking key for an active request (empty when there is none). */
fun requestKey(requestId: String, version: String): String =
    if (requestId.isNotEmpty()) "$requestId:$version" else ""

/**
 * Decides what to report to the Control Plane and whether to show a notification for one
 * status snapshot. When an installation is already running, status ticks do not override
 * its reports or show duplicate notifications.
 */
fun decideOnStatus(
    offered: OfferedUpdate?,
    runningVersion: String,
    trackedRequestKey: String?,
    lastNotifiedRequestId: String,
    isBusy: Boolean,
): StatusDecision {
    if (isBusy) {
        return StatusDecision(
            report = null,
            shouldNotify = false,
            nextTrackedRequestKey = trackedRequestKey,
        )
    }
    val activeRequest = offered?.takeIf {
        it.requestId.isNotEmpty() && isNewerVersion(it.version, runningVersion)
    }
    val currentKey = if (activeRequest != null) {
        requestKey(activeRequest.requestId, activeRequest.version)
    } else {
        ""
    }
    val shouldNotify = activeRequest != null && activeRequest.requestId != lastNotifiedRequestId
    val report = if (currentKey == trackedRequestKey) {
        null
    } else if (activeRequest != null) {
        UpdateReport(
            requestId = activeRequest.requestId,
            version = activeRequest.version,
            phase = UpdatePhase.WAITING,
            error = "",
            canInstall = true,
        )
    } else {
        UpdateReport(
            requestId = "",
            version = "",
            phase = UpdatePhase.IDLE,
            error = "",
            canInstall = true,
        )
    }
    return StatusDecision(
        report = report,
        shouldNotify = shouldNotify,
        notifyRequestId = if (shouldNotify) activeRequest?.requestId.orEmpty() else "",
        notifyVersion = if (shouldNotify) activeRequest?.version.orEmpty() else "",
        nextTrackedRequestKey = currentKey,
    )
}

/**
 * Decides the outcome of an update that was committed before the process restarted.
 * Returns null when no pending install was recorded.
 */
fun decidePostRestartOutcome(pending: PendingInstall?, runningVersion: String): RestartOutcome? {
    if (pending == null || pending.targetVersion.isEmpty()) return null
    return if (isVersionAtLeast(runningVersion, pending.targetVersion)) {
        RestartOutcome(
            report = UpdateReport(
                requestId = pending.requestId,
                version = pending.targetVersion,
                phase = UpdatePhase.DONE,
                error = "",
                canInstall = true,
            ),
            localState = LocalUpdateState(phase = UpdatePhase.IDLE),
            trackedRequestKey = "",
        )
    } else {
        val err = "update did not install"
        RestartOutcome(
            report = UpdateReport(
                requestId = pending.requestId,
                version = pending.targetVersion,
                phase = UpdatePhase.FAILED,
                error = err,
                canInstall = true,
            ),
            localState = LocalUpdateState(
                phase = UpdatePhase.FAILED,
                version = pending.targetVersion,
                error = err,
            ),
            trackedRequestKey = requestKey(pending.requestId, pending.targetVersion),
        )
    }
}

/**
 * Decides the next local state and Control Plane report after a final PackageInstaller
 * broadcast (success, user cancellation, or failure).
 */
fun decideInstallOutcome(
    kind: InstallOutcomeKind,
    statusMessage: String?,
    requestId: String,
    version: String,
): InstallOutcomeDecision = when (kind) {
    InstallOutcomeKind.SUCCESS -> InstallOutcomeDecision(
        localState = LocalUpdateState(phase = UpdatePhase.IDLE),
        report = UpdateReport(
            requestId = requestId,
            version = version,
            phase = UpdatePhase.DONE,
            error = "",
            canInstall = true,
        ),
        trackedRequestKey = "",
    )
    InstallOutcomeKind.ABORTED -> {
        // User cancelled the system dialog: back to idle without an error, and report waiting
        // again when an administrator request is active.
        val hasRequest = requestId.isNotEmpty()
        InstallOutcomeDecision(
            localState = LocalUpdateState(phase = UpdatePhase.IDLE),
            report = UpdateReport(
                requestId = if (hasRequest) requestId else "",
                version = if (hasRequest) version else "",
                phase = if (hasRequest) UpdatePhase.WAITING else UpdatePhase.IDLE,
                error = "",
                canInstall = true,
            ),
            trackedRequestKey = requestKey(requestId, version),
        )
    }
    else -> {
        val err = formatInstallFailure(kind, statusMessage)
        InstallOutcomeDecision(
            localState = LocalUpdateState(
                phase = UpdatePhase.FAILED,
                version = version,
                error = err,
            ),
            report = UpdateReport(
                requestId = requestId,
                version = version,
                phase = UpdatePhase.FAILED,
                error = err,
                canInstall = true,
            ),
            trackedRequestKey = requestKey(requestId, version),
        )
    }
}
