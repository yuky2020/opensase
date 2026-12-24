package eu.opensase.android.update

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import eu.opensase.android.MainActivity
import eu.opensase.android.NativePrefs
import eu.opensase.android.R
import eu.opensase.android.core.CoreEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File

/** Thrown by [UpdateController.install] when "Install unknown apps" is not granted. */
class InstallPermissionRequiredException :
    Exception("Allow OpenSASE to install apps to continue")

/**
 * Coordinates Android self-updates (ADR-0065): tracks administrator requests, downloads and
 * verifies the APK through [CoreEngine.downloadUpdate], commits a [PackageInstaller] session,
 * shows notifications, and reports progress to the Control Plane.
 *
 * One instance lives in [eu.opensase.android.NativeGraph] per process.
 */
class UpdateController(
    private val context: Context,
    private val engine: CoreEngine,
    private val prefs: NativePrefs,
    private val scope: CoroutineScope,
) {
    private val lock = Any()
    private var localState = LocalUpdateState()
    private var busy = false
    private var trackedRequestKey: String? = null
    private var lastOffered: OfferedUpdate? = null
    private var activeSessionId = -1
    private var activeSessionRequestId = ""
    private var activeSessionVersion = ""

    // The system's confirmation for the active session, until its outcome arrives. The user can
    // leave it without an answer, and then opens it again with the same button.
    private var pendingConfirm: Intent? = null
    private var confirmShown = false
    private var activityResumed = false

    private val _offeredUpdateJson = MutableStateFlow<String?>(null)

    /** Latest raw "update" JSON object from Engine.status(), or null when none is offered. */
    val offeredUpdateJson: StateFlow<String?> = _offeredUpdateJson.asStateFlow()

    /** Called by [MainActivity] in onResume/onPause so confirmation dialogs open when visible. */
    fun setActivityResumed(resumed: Boolean) {
        val confirm = synchronized(lock) {
            activityResumed = resumed
            // Without the notification permission this is the only way to reach the confirmation.
            pendingConfirm.takeIf { resumed && !confirmShown }
        }
        confirm?.let(::openConfirm)
    }

    /**
     * Returns the current update state JSON matching the desktop daemon format. An update that
     * needs the user's confirmation is `waiting`, so the button works again.
     */
    fun state(): String {
        val st = synchronized(lock) {
            if (pendingConfirm != null) localState.copy(phase = UpdatePhase.WAITING) else localState
        }
        return encodeStateJson(st)
    }

    /**
     * Checks whether a committed update finished before this process started and reports
     * `done` or `failed`. Idempotent: safe to call at process start and from BootReceiver.
     */
    fun checkPendingOutcome() {
        val outcome = synchronized(lock) {
            val reqId = prefs.pendingUpdateRequestId
            val targetVersion = prefs.pendingUpdateVersion
            if (targetVersion.isEmpty()) return@synchronized null
            prefs.clearPendingUpdate()
            val decided = decidePostRestartOutcome(
                pending = PendingInstall(requestId = reqId, targetVersion = targetVersion),
                runningVersion = runningVersion(),
            )
            if (decided != null) {
                localState = decided.localState
                trackedRequestKey = decided.trackedRequestKey
            }
            decided
        }
        if (outcome != null) {
            safeReportUpdate(outcome.report)
        }
        scope.launch(Dispatchers.IO) { cleanupStaleVersionDirs() }
    }

    /**
     * Called from the VPN service status loop with the JSON it already read from
     * [CoreEngine.status]. Updates the offered update stream, reports waiting/idle on request
     * changes, and shows at most one notification per request ID.
     */
    fun onStatus(statusJson: String) {
        val rawUpdate = extractUpdateJson(statusJson)
        _offeredUpdateJson.value = rawUpdate
        val offered = parseOfferedUpdate(statusJson)
        val decision = synchronized(lock) {
            lastOffered = offered
            val d = decideOnStatus(
                offered = offered,
                runningVersion = runningVersion(),
                trackedRequestKey = trackedRequestKey,
                lastNotifiedRequestId = prefs.notifiedUpdateRequestId,
                isBusy = busy,
            )
            trackedRequestKey = d.nextTrackedRequestKey
            d
        }
        decision.report?.let { safeReportUpdate(it) }
        if (decision.shouldNotify && showRequestNotification(decision.notifyVersion)) {
            prefs.notifiedUpdateRequestId = decision.notifyRequestId
        }
    }

    /**
     * Starts downloading and installing the offered update.
     *
     * Throws [InstallPermissionRequiredException] when the app cannot install packages yet.
     * A second call while an update is already running does nothing, or opens the system's
     * confirmation again when the update waits for it.
     */
    fun install() {
        synchronized(lock) { pendingConfirm }?.let {
            openConfirm(it)
            return
        }
        val offered = synchronized(lock) {
            if (busy) return
            if (!context.packageManager.canRequestPackageInstalls()) {
                throw InstallPermissionRequiredException()
            }
            busy = true
            val cur = lastOffered
            localState = LocalUpdateState(
                phase = UpdatePhase.DOWNLOADING,
                version = cur?.version.orEmpty(),
                error = "",
            )
            cur
        }
        scope.launch(Dispatchers.IO) {
            runInstall(offered)
        }
    }

    /** Handles broadcasts from [UpdateInstallReceiver] for the active PackageInstaller session. */
    fun onInstallResult(intent: Intent) {
        val sessionId = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        val (reqId, ver) = synchronized(lock) {
            if (sessionId == -1 || sessionId != activeSessionId) return
            activeSessionRequestId to activeSessionVersion
        }

        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            val confirmIntent: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
            }
            if (confirmIntent != null) {
                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                val visible = synchronized(lock) {
                    pendingConfirm = confirmIntent
                    confirmShown = false
                    activityResumed
                }
                if (visible) openConfirm(confirmIntent) else showConfirmNotification(confirmIntent)
                return
            }
        }

        val kind = mapInstallStatus(status)
        val statusMsg = if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            "missing installer confirmation"
        } else {
            intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        }
        val decision = decideInstallOutcome(kind, statusMsg, reqId, ver)

        synchronized(lock) {
            if (activeSessionId != sessionId) return
            activeSessionId = -1
            activeSessionRequestId = ""
            activeSessionVersion = ""
            pendingConfirm = null
            localState = decision.localState
            trackedRequestKey = decision.trackedRequestKey
            busy = false
        }
        prefs.clearPendingUpdate()
        cancelNotification(NOTIF_ID_CONFIRM)
        scope.launch(Dispatchers.IO) {
            safeReportUpdate(decision.report)
        }
    }

    private fun openConfirm(confirm: Intent) {
        synchronized(lock) { confirmShown = true }
        try {
            context.startActivity(confirm)
        } catch (_: Exception) {
            synchronized(lock) { confirmShown = false }
            showConfirmNotification(confirm)
        }
    }

    private fun runInstall(initialOffered: OfferedUpdate?) {
        val offered = initialOffered ?: try {
            parseOfferedUpdate(engine.status())
        } catch (_: Throwable) {
            null
        }
        val requestId = offered?.requestId.orEmpty()
        var targetVersion = offered?.version.orEmpty()

        synchronized(lock) {
            if (targetVersion.isNotEmpty()) {
                localState = LocalUpdateState(phase = UpdatePhase.DOWNLOADING, version = targetVersion, error = "")
            }
        }
        safeReportUpdate(
            UpdateReport(
                requestId = requestId,
                version = targetVersion,
                phase = UpdatePhase.DOWNLOADING,
                error = "",
                canInstall = true,
            ),
        )

        val updatesDir = File(context.noBackupFilesDir, UPDATES_DIR_NAME).apply { mkdirs() }
        val apkPath = try {
            engine.downloadUpdate(updatesDir.absolutePath)
        } catch (t: Throwable) {
            if (t is CancellationException) throw t
            deleteVersionDirByName(updatesDir, targetVersion)
            failInstall(requestId, targetVersion, t.message ?: "download failed")
            return
        }

        val apkFile = File(apkPath)
        if (targetVersion.isEmpty()) {
            targetVersion = apkFile.parentFile?.name?.let(::normalizeSemver).orEmpty()
        }
        if (!apkFile.isFile || apkFile.length() <= 0L) {
            deleteApkVersionDir(updatesDir, apkFile)
            failInstall(requestId, targetVersion, "downloaded package is missing")
            return
        }

        synchronized(lock) {
            localState = LocalUpdateState(phase = UpdatePhase.INSTALLING, version = targetVersion, error = "")
        }
        safeReportUpdate(
            UpdateReport(
                requestId = requestId,
                version = targetVersion,
                phase = UpdatePhase.INSTALLING,
                error = "",
                canInstall = true,
            ),
        )

        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(apkFile.length())
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }

        var sessionId = -1
        var session: PackageInstaller.Session? = null
        try {
            // Sessions of an earlier process that nobody confirmed still hold a copy of the APK.
            installer.mySessions.forEach { abandonSessionQuietly(installer, it.sessionId, null) }
            sessionId = installer.createSession(params)
            session = installer.openSession(sessionId)
            apkFile.inputStream().use { input ->
                session.openWrite("base.apk", 0L, apkFile.length()).use { out ->
                    input.copyTo(out)
                    session.fsync(out)
                }
            }
            // The session now owns its own copy of the APK: remove the downloaded version directory.
            deleteApkVersionDir(updatesDir, apkFile)

            synchronized(lock) {
                activeSessionId = sessionId
                activeSessionRequestId = requestId
                activeSessionVersion = targetVersion
            }
            // Persist before commit so a process kill on replacement still knows what was installed.
            prefs.setPendingUpdate(requestId, targetVersion)

            val receiverIntent = Intent(context, UpdateInstallReceiver::class.java)
            val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(context, sessionId, receiverIntent, piFlags)
            session.commit(pendingIntent.intentSender)
            val committedSession = session
            session = null
            try {
                committedSession.close()
            } catch (_: Throwable) {
            }
        } catch (t: Throwable) {
            if (t is CancellationException) throw t
            abandonSessionQuietly(installer, sessionId, session)
            deleteApkVersionDir(updatesDir, apkFile)
            prefs.clearPendingUpdate()
            failInstall(requestId, targetVersion, t.message ?: "installation failed")
        }
    }

    private fun abandonSessionQuietly(
        installer: PackageInstaller,
        sessionId: Int,
        session: PackageInstaller.Session?,
    ) {
        if (session != null) {
            try {
                session.abandon()
            } catch (_: Throwable) {
            }
            try {
                session.close()
            } catch (_: Throwable) {
            }
        } else if (sessionId != -1) {
            try {
                installer.abandonSession(sessionId)
            } catch (_: Throwable) {
            }
        }
    }

    private fun failInstall(requestId: String, version: String, rawError: String) {
        val err = sanitizeUpdateError(rawError).ifEmpty { "update failed" }
        synchronized(lock) {
            activeSessionId = -1
            activeSessionRequestId = ""
            activeSessionVersion = ""
            pendingConfirm = null
            localState = LocalUpdateState(phase = UpdatePhase.FAILED, version = version, error = err)
            trackedRequestKey = requestKey(requestId, version)
            busy = false
        }
        safeReportUpdate(
            UpdateReport(
                requestId = requestId,
                version = version,
                phase = UpdatePhase.FAILED,
                error = err,
                canInstall = true,
            ),
        )
    }

    private fun safeReportUpdate(report: UpdateReport) {
        try {
            engine.reportUpdate(encodeReportJson(report))
        } catch (t: Throwable) {
            if (t is CancellationException) throw t
            // Never log the payload or crash if the core lacks the method or rejects the call.
            Log.w(TAG, "reportUpdate failed: ${t.javaClass.simpleName}")
        }
    }

    private fun runningVersion(): String = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.PackageInfoFlags.of(0),
            ).versionName ?: ""
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""
        }
    } catch (_: Exception) {
        ""
    }

    private fun deleteApkVersionDir(updatesDir: File, apkFile: File) {
        try {
            val root = updatesDir.canonicalFile
            val parent = apkFile.parentFile?.canonicalFile
            if (parent != null && parent.parentFile == root && parent.name != TUF_DIR_NAME) {
                parent.deleteRecursively()
            } else if (apkFile.canonicalFile.parentFile == root) {
                apkFile.delete()
            }
        } catch (_: Exception) {
        }
    }

    private fun deleteVersionDirByName(updatesDir: File, version: String) {
        val normalized = normalizeSemver(version) ?: return
        try {
            val dir = File(updatesDir, normalized)
            if (dir.exists() && dir.canonicalFile.parentFile == updatesDir.canonicalFile) {
                dir.deleteRecursively()
            }
        } catch (_: Exception) {
        }
    }

    private fun cleanupStaleVersionDirs() {
        if (synchronized(lock) { busy }) return
        try {
            val updatesDir = File(context.noBackupFilesDir, UPDATES_DIR_NAME)
            val entries = updatesDir.listFiles() ?: return
            for (entry in entries) {
                if (entry.name == TUF_DIR_NAME) continue
                if (synchronized(lock) { busy }) return
                entry.deleteRecursively()
            }
        } catch (_: Exception) {
        }
    }

    // ---- notifications ----

    private fun canPostNotifications(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun ensureChannel(nm: NotificationManager) {
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.update_channel_name),
                NotificationManager.IMPORTANCE_DEFAULT,
            ),
        )
    }

    private fun showRequestNotification(version: String): Boolean {
        if (!canPostNotifications()) return false
        return try {
            val nm = context.getSystemService(NotificationManager::class.java)
            ensureChannel(nm)
            val tap = PendingIntent.getActivity(
                context,
                REQ_OPEN_APP,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val n = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle(context.getString(R.string.update_notif_request_title, version))
                .setContentText(context.getString(R.string.update_notif_request_body))
                .setAutoCancel(true)
                .setContentIntent(tap)
                .build()
            nm.notify(NOTIF_ID_REQUEST, n)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun showConfirmNotification(confirmIntent: Intent) {
        if (!canPostNotifications()) return
        try {
            val nm = context.getSystemService(NotificationManager::class.java)
            ensureChannel(nm)
            val tap = PendingIntent.getActivity(
                context,
                REQ_CONFIRM_INSTALL,
                confirmIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val n = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle(context.getString(R.string.update_notif_confirm_title))
                .setContentText(context.getString(R.string.update_notif_confirm_body))
                .setAutoCancel(true)
                .setContentIntent(tap)
                .build()
            nm.notify(NOTIF_ID_CONFIRM, n)
        } catch (_: Exception) {
        }
    }

    private fun cancelNotification(id: Int) {
        try {
            context.getSystemService(NotificationManager::class.java).cancel(id)
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val TAG = "OpenSaseUpdate"
        private const val CHANNEL_ID = "updates"
        private const val UPDATES_DIR_NAME = "updates"
        private const val TUF_DIR_NAME = "tuf"
        private const val NOTIF_ID_REQUEST = 2
        private const val NOTIF_ID_CONFIRM = 3
        private const val REQ_OPEN_APP = 100
        private const val REQ_CONFIRM_INSTALL = 101

        /** Opens the "Install unknown apps" screen for this app, or security settings as fallback. */
        fun openInstallPermission(context: Context) {
            val manage = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val fallback = Intent(Settings.ACTION_SECURITY_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            // Not resolveActivity: package visibility can hide a screen that opens fine.
            try {
                context.startActivity(manage)
            } catch (_: ActivityNotFoundException) {
                context.startActivity(fallback)
            }
        }

        private fun mapInstallStatus(status: Int): InstallOutcomeKind = when {
            status == PackageInstaller.STATUS_SUCCESS -> InstallOutcomeKind.SUCCESS
            status == PackageInstaller.STATUS_FAILURE_ABORTED -> InstallOutcomeKind.ABORTED
            status == PackageInstaller.STATUS_FAILURE_STORAGE -> InstallOutcomeKind.STORAGE
            status == PackageInstaller.STATUS_FAILURE_BLOCKED -> InstallOutcomeKind.BLOCKED
            status == PackageInstaller.STATUS_FAILURE_CONFLICT -> InstallOutcomeKind.CONFLICT
            status == PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> InstallOutcomeKind.INCOMPATIBLE
            status == PackageInstaller.STATUS_FAILURE_INVALID -> InstallOutcomeKind.INVALID
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
                status == PackageInstaller.STATUS_FAILURE_TIMEOUT -> InstallOutcomeKind.TIMEOUT
            else -> InstallOutcomeKind.OTHER_FAILURE
        }
    }
}

internal fun encodeStateJson(st: LocalUpdateState): String = JSONObject()
    .put(
        "state",
        JSONObject()
            .put("phase", st.phase)
            .put("version", st.version)
            .put("error", st.error),
    )
    .toString()

internal fun encodeReportJson(r: UpdateReport): String = JSONObject()
    .put("requestId", r.requestId)
    .put("version", r.version)
    .put("phase", r.phase)
    .put("error", r.error)
    .put("canInstall", r.canInstall)
    .toString()

internal fun extractUpdateJson(statusJson: String): String? {
    if (statusJson.isBlank()) return null
    return try {
        val root = JSONObject(statusJson)
        val update = root.optJSONObject("update") ?: return null
        val version = if (update.isNull("version")) "" else update.optString("version", "")
        if (version.isEmpty()) return null
        update.toString()
    } catch (_: Exception) {
        null
    }
}

internal fun parseOfferedUpdate(statusJson: String): OfferedUpdate? {
    if (statusJson.isBlank()) return null
    return try {
        val root = JSONObject(statusJson)
        val update = root.optJSONObject("update") ?: return null
        val version = if (update.isNull("version")) "" else update.optString("version", "")
        if (version.isEmpty()) return null
        val releaseUrl = if (update.isNull("releaseUrl")) "" else update.optString("releaseUrl", "")
        val req = update.optJSONObject("request")
        val requestId = if (req == null || req.isNull("id")) "" else req.optString("id", "")
        OfferedUpdate(version = version, releaseUrl = releaseUrl, requestId = requestId)
    } catch (_: Exception) {
        null
    }
}
