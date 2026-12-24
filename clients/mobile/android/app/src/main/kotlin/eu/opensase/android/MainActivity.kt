package eu.opensase.android

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import com.journeyapps.barcodescanner.ScanIntentResult
import com.journeyapps.barcodescanner.ScanOptions
import eu.opensase.android.channel.EngineChannel
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow

class MainActivity : FlutterActivity() {
    private var channel: EngineChannel? = null
    private var vpnConsent: CompletableDeferred<Boolean>? = null
    private var scanRequest: CompletableDeferred<String?>? = null
    private var saveRequest: Pair<String, CompletableDeferred<Boolean>>? = null

    /** Deep link that launched the activity, until Dart takes it. */
    private var pendingEnrollLink: String? = null
    private val _enrollLinks = MutableSharedFlow<String>(extraBufferCapacity = 4)
    /** Deep links received while running. */
    val enrollLinks: SharedFlow<String> = _enrollLinks

    /** Step-up re-auth callback link that launched the activity, until Dart takes it. */
    private var pendingReauthLink: String? = null
    private val _reauthLinks = MutableSharedFlow<String>(extraBufferCapacity = 4)
    /** Step-up re-auth callback links received while running. */
    val reauthLinks: SharedFlow<String> = _reauthLinks

    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        pendingEnrollLink = enrollLinkOf(intent)
        pendingReauthLink = reauthLinkOf(intent)
        super.onCreate(savedInstanceState)
    }

    override fun onResume() {
        super.onResume()
        graph.updates.setActivityResumed(true)
    }

    override fun onPause() {
        graph.updates.setActivityResumed(false)
        super.onPause()
    }

    fun takeEnrollLink(): String? = pendingEnrollLink.also { pendingEnrollLink = null }

    fun takeReauthLink(): String? = pendingReauthLink.also { pendingReauthLink = null }

    private fun enrollLinkOf(i: Intent?): String? {
        val uri = i?.data ?: return null
        return if (i.action == Intent.ACTION_VIEW && uri.scheme == "opensase" && uri.host == "enroll") uri.toString() else null
    }

    private fun reauthLinkOf(i: Intent?): String? {
        val uri = i?.data ?: return null
        return if (i.action == Intent.ACTION_VIEW && uri.scheme == "opensase" && uri.host == "reauth") uri.toString() else null
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        channel = EngineChannel(this, graph, flutterEngine.dartExecutor.binaryMessenger)
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        channel?.dispose()
        channel = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    /** Shows the system VPN consent dialog; true if the user accepted. */
    suspend fun requestVpnConsent(intent: Intent): Boolean {
        vpnConsent?.cancel()
        val d = CompletableDeferred<Boolean>()
        vpnConsent = d
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_VPN)
        return d.await()
    }

    /** Lets the user pick a location (Storage Access Framework) and writes [content]. */
    suspend fun saveFile(fileName: String, content: String): Boolean {
        val d = CompletableDeferred<Boolean>()
        saveRequest = content to d
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/json")
            .putExtra(Intent.EXTRA_TITLE, fileName)
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_SAVE)
        return d.await()
    }

    /** Scans one QR code with the camera; null if the user went back or refused the camera. */
    suspend fun scanQr(): String? {
        scanRequest?.cancel()
        val d = CompletableDeferred<String?>()
        scanRequest = d
        val options = ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setPrompt("")
            .setBeepEnabled(false)
            .setBarcodeImageEnabled(false) // the code holds a key: no picture of it on disk
            .setOrientationLocked(false)
        @Suppress("DEPRECATION")
        startActivityForResult(options.createScanIntent(this), REQ_SCAN)
        return d.await()
    }

    fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF)
        }
    }

    @Deprecated("Activity result API is not available on FlutterActivity")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_VPN -> {
                vpnConsent?.complete(resultCode == Activity.RESULT_OK)
                vpnConsent = null
            }
            REQ_SCAN -> {
                scanRequest?.complete(ScanIntentResult.parseActivityResult(resultCode, data).contents)
                scanRequest = null
            }
            REQ_SAVE -> {
                val req = saveRequest ?: return
                saveRequest = null
                val uri = data?.data
                if (resultCode != Activity.RESULT_OK || uri == null) {
                    req.second.complete(false)
                    return
                }
                val ok = try {
                    contentResolver.openOutputStream(uri)?.use { it.write(req.first.toByteArray()) } != null
                } catch (_: Exception) {
                    false
                }
                req.second.complete(ok)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        enrollLinkOf(intent)?.let { link ->
            pendingEnrollLink = link
            _enrollLinks.tryEmit(link)
        }
        reauthLinkOf(intent)?.let { link ->
            pendingReauthLink = link
            _reauthLinks.tryEmit(link)
        }
    }

    companion object {
        const val EXTRA_CONNECT = "connect"
        private const val REQ_VPN = 4201
        private const val REQ_SAVE = 4202
        private const val REQ_NOTIF = 4203
        private const val REQ_SCAN = 4204
    }
}
