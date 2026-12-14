package com.droidspaces.app.util

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Discoverable target architecture for the container architecture picker.
 *
 * [state] is one of native / ready / no-qemu / no-binfmt, matching the
 * backend's `arches` command. Only [canRun] entries can actually be started
 * with --arch; the rest are shown greyed out with their reason.
 */
data class RunnableArch(
    val name: String,
    val state: String,
    val canRun: Boolean,
    val native: Boolean,
    val interpreter: String?,
)

/**
 * Reads the backend's `arches --json` once per request so the app can offer a
 * real choice of run-time architecture instead of a hardcoded list. A phone
 * may have aarch64's QEMU bundle missing or a kernel without binfmt_misc; the
 * backend knows that, this just surfaces it.
 */
object ArchManager {
    private const val TAG = "ArchManager"

    suspend fun discover(context: Context): List<RunnableArch> = withContext(Dispatchers.IO) {
        val ds = Constants.getDroidspacesCommand()
        try {
            val result = Root.read("$ds arches --json")
            if (!result.isSuccess) {
                Log.w(TAG, "arches --json failed: ${result.errorText()}")
                return@withContext emptyList()
            }
            val root = JSONObject(result.out.joinToString(""))
            val arr = root.getJSONArray("arches")
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                RunnableArch(
                    name = o.getString("arch"),
                    state = o.optString("state", ""),
                    canRun = o.optBoolean("can_run", false),
                    native = o.optBoolean("native", false),
                    interpreter = o.optString("interpreter").takeIf { it.isNotEmpty() },
                )
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to parse arches --json", e)
            emptyList()
        }
    }

    /** Human-readable reason shown next to an architecture that cannot run. */
    fun reason(arch: RunnableArch): String = when (arch.state) {
        "ready" -> "QEMU ready"
        "native" -> "Native"
        "no-qemu" -> "QEMU not installed"
        "no-binfmt" -> "Kernel binfmt_misc unavailable"
        else -> arch.state
    }
}
