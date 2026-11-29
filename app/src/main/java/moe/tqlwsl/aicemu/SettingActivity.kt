package moe.tqlwsl.aicemu

import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import java.util.concurrent.Executors

class SettingActivity : AppCompatActivity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var pmmtoolStatusView: TextView
    private lateinit var pmmtoolSwitch: SwitchCompat
    private val tag = "AICEmu"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_setting)

        val hcefSupported = packageManager.hasSystemFeature(
            PackageManager.FEATURE_NFC_HOST_CARD_EMULATION_NFCF
        )
        Log.d(tag, "[Setting] isHCEFSupported: $hcefSupported")

        findViewById<TextView>(R.id.hcef_support_text).apply {
            setText(if (hcefSupported) R.string.HCEF_support_true else R.string.HCEF_support_false)
            setTextColor(if (hcefSupported) Color.GREEN else Color.RED)
        }
        findViewById<TextView>(R.id.unlocker_work_text).apply {
            val unlocked = (applicationContext as? GlobalVar)?.isHCEFUnlocked == true
            setText(if (unlocked) R.string.Unlocker_work_true else R.string.Unlocker_work_false)
            setTextColor(if (unlocked) Color.GREEN else Color.RED)
        }

        pmmtoolStatusView = findViewById(R.id.pmmtool_work_text)
        pmmtoolSwitch = findViewById(R.id.pmmtool_switch)
        pmmtoolSwitch.isEnabled = false
        pmmtoolStatusView.setText(R.string.Pmmtool_status_checking)
        pmmtoolStatusView.setTextColor(Color.GRAY)

        if (hcefSupported) {
            worker.execute {
                val enabled = readRootProperty("tmp.AICEmu.loadPmmtool") == "true"
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    pmmtoolSwitch.setOnCheckedChangeListener(null)
                    pmmtoolSwitch.isChecked = enabled
                    pmmtoolSwitch.isEnabled = true
                    pmmtoolSwitch.setOnCheckedChangeListener { _, isChecked -> changePmmtoolEnabled(isChecked) }
                }
                refreshPmmtoolStatus(enabled)
            }
        }
    }

    private fun changePmmtoolEnabled(enabled: Boolean) {
        pmmtoolSwitch.isEnabled = false
        pmmtoolStatusView.setText(R.string.Pmmtool_restarting_nfc)
        pmmtoolStatusView.setTextColor(Color.GRAY)
        worker.execute {
            val value = if (enabled) "true" else "false"
            val result = runRoot("setprop tmp.AICEmu.loadPmmtool $value || exit 1; killall -9 com.android.nfc 2>/dev/null || true")
            if (result.exitCode == 0) {
                Thread.sleep(1_500)
            }
            val currentValue = readRootProperty("tmp.AICEmu.loadPmmtool") == "true"
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                pmmtoolSwitch.setOnCheckedChangeListener(null)
                pmmtoolSwitch.isChecked = currentValue
                pmmtoolSwitch.isEnabled = true
                pmmtoolSwitch.setOnCheckedChangeListener { _, isChecked -> changePmmtoolEnabled(isChecked) }
                if (result.exitCode != 0) {
                    pmmtoolStatusView.text = getString(R.string.Pmmtool_root_command_failed, result.output.trim())
                    pmmtoolStatusView.setTextColor(Color.RED)
                }
            }
            refreshPmmtoolStatus(currentValue)
        }
    }

    private fun refreshPmmtoolStatus(enabled: Boolean) {
        val logs = runRoot("logcat -d -t 300 -s AICEmu-pmmtool").output
        val moduleLogs = runRoot("logcat -d -t 300 -s AICEmu-Xposed").output
        val loadIndex = logs.lastIndexOf("JNI_OnLoad entered")
        val currentLoadLogs = if (loadIndex >= 0) logs.substring(loadIndex) else logs
        val appCreateIndex = moduleLogs.lastIndexOf("NfcApplication#onCreate before NFC initialization")
        val currentModuleLogs = if (appCreateIndex >= 0) moduleLogs.substring(appCreateIndex) else moduleLogs
        val (messageId, color) = when {
            enabled && currentLoadLogs.contains("Set Pmm Found") -> R.string.Pmmtool_work_true to Color.GREEN
            currentLoadLogs.contains("Native set_config hook installed") && !enabled ->
                R.string.Pmmtool_hook_disabled to Color.GRAY
            currentLoadLogs.contains("Native set_config hook installed") &&
                currentLoadLogs.contains("No supported PMm field found") ->
                R.string.Pmmtool_hook_no_field to Color.YELLOW
            currentLoadLogs.contains("Native set_config hook installed") ->
                R.string.Pmmtool_hook_waiting to Color.YELLOW
            currentLoadLogs.contains("DobbyHook failed") ||
                currentLoadLogs.contains("Target symbol was not hooked within") ->
                R.string.Pmmtool_work_false to Color.RED
            currentLoadLogs.contains("JNI_OnLoad entered") ->
                R.string.Pmmtool_symbol_waiting to Color.YELLOW
            currentModuleLogs.contains("System.load failed for") ->
                R.string.Pmmtool_native_load_failed to Color.RED
            currentModuleLogs.contains("NfcApplication#onCreate before NFC initialization") ->
                R.string.Pmmtool_native_log_missing to Color.RED
            moduleLogs.contains("Hook installed: NfcApplication#onCreate") ->
                R.string.Pmmtool_restart_nfc to Color.YELLOW
            else -> R.string.Pmmtool_no_logs to Color.RED
        }
        runOnUiThread {
            if (!isFinishing && !isDestroyed) {
                pmmtoolStatusView.setText(messageId)
                pmmtoolStatusView.setTextColor(color)
            }
        }
    }

    private fun readRootProperty(key: String): String = runRoot("getprop $key").output.trim()

    private data class RootResult(val exitCode: Int, val output: String)

    private fun runRoot(command: String): RootResult {
        return try {
            val process = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            RootResult(process.waitFor(), output)
        } catch (error: Exception) {
            Log.e(tag, "Root command failed: $command", error)
            RootResult(-1, error.message ?: error.javaClass.simpleName)
        }
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }
}
