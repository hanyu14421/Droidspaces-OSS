package com.droidspaces.app.util

import android.content.Context
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

object BinaryInstaller {
    private const val INSTALL_PATH = Constants.INSTALL_PATH

    /**
     * Install the droidspaces and busybox binaries for this device's arch.
     */
    suspend fun install(context: Context): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val droidspacesBinaryName = "droidspaces-${DeviceArch.suffix(context)}"
            val busyboxBinaryName = "busybox-${DeviceArch.suffix(context)}"

            // Always install to the canonical path. The daemon's g_self_path fix
            // means this is safe even while the daemon is running - the mv is
            // atomic and the daemon automatically re-execs the new binary.
            val droidspacesTargetPath = Constants.DROIDSPACES_BINARY_PATH
            val busyboxTargetPath = Constants.BUSYBOX_BINARY_PATH

            // Step 2: Create directories
            val mkdirResult = Root.change("mkdir -p $INSTALL_PATH")
            if (!mkdirResult.isSuccess) {
                return@withContext Result.failure(
                    Exception("Failed to create directory: ${mkdirResult.err.joinToString()}")
                )
            }

            // Helper function to install a binary
            // Uses atomic move operation to avoid "text file busy" error when binary is running.
            // Strategy: Copy to temp file in same directory, then use mv (atomic on same filesystem).
            // This works even if the target binary is currently executing.
            suspend fun installBinary(assetName: String, targetPath: String, displayName: String): Result<Unit> {
                val assetManager = context.assets
                val inputStream = assetManager.open("binaries/$assetName")

                // Write to a temp file in app cache first (we can write here without root).
                // Use only the leaf name: QEMU assets arrive as "qemu/<host>/<file>"
                // and the intermediate directories do not exist in cacheDir.
                val tempFile = File(context.cacheDir, assetName.substringAfterLast('/'))
                FileOutputStream(tempFile).use { output ->
                    inputStream.copyTo(output)
                }
                inputStream.close()

                // The rename inside installFileDurably also dodges "text file busy" while the
                // daemon is running the old binary.
                val installResult = ContainerManager.installFileDurably(tempFile.absolutePath, targetPath, "755")
                tempFile.delete()
                if (!installResult.isSuccess) {
                    return Result.failure(
                        Exception("Failed to install $displayName: ${(installResult.out + installResult.err).joinToString()}")
                    )
                }

                return Result.success(Unit)
            }

            // Step 3: Install droidspaces binary
            installBinary(droidspacesBinaryName, droidspacesTargetPath, "droidspaces")
                .getOrElse { error -> return@withContext Result.failure(error) }

            // Step 4: Install busybox binary
            installBinary(busyboxBinaryName, busyboxTargetPath, "busybox")
                .getOrElse { error -> return@withContext Result.failure(error) }

            // Step 5: Install the static QEMU interpreters bundled for this
            // host arch into <workspace>/bin/. The backend's install_qemu()
            // looks for <workspace>/bin/qemu-<name>-static there, copies it
            // into its Multiarch/ cache and registers the binfmt handler.
            // A host we did not bundle (or an APK built without the QEMU
            // task) simply has no directory here: skip it, since native
            // containers must still install fine.
            installQemuBinaries(context)

            // Step 6: Verification (scripts are handled by ModuleInstaller)

            if (!Shell.cmd("test -x $droidspacesTargetPath").exec().isSuccess)
                return@withContext Result.failure(Exception("Droidspaces binary verification failed: file is not executable"))
            if (!Shell.cmd("test -x $busyboxTargetPath").exec().isSuccess)
                return@withContext Result.failure(Exception("Busybox binary verification failed: file is not executable"))

            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Deploy the static QEMU user-mode interpreters that this APK bundles for
     * the device's host architecture.
     *
     * The Gradle build stages them under assets/binaries/qemu/<host>/ (host is
     * aarch64 on phones, x86_64 on tablets/emulators). install_qemu() in the
     * backend looks for <workspace>/bin/qemu-<name>-static, so each file is
     * copied there verbatim. Only qemu-*-static files are installed; the
     * licence text and the build stamp stay in assets.
     *
     * This is deliberately best-effort: a missing or unreadable directory is
     * not a hard failure. Cross-architecture containers need these binaries,
     * but native ones do not, and a failed QEMU copy must not block installing
     * the droidspaces/busybox binaries the app cannot run without.
     */
    private suspend fun installQemuBinaries(context: Context) {
        val hostArch = DeviceArch.suffix(context)
        val assetDir = "binaries/qemu/$hostArch"
        val names = try {
            context.assets.list(assetDir)
        } catch (_: Exception) {
            null
        }
        if (names.isNullOrEmpty()) return

        for (name in names) {
            if (!name.startsWith("qemu-") || !name.endsWith("-static")) continue
            val targetPath = "$INSTALL_PATH/$name"
            // installBinary prepends "binaries/" to its asset argument, so
            // pass the path relative to binaries/ (i.e. drop that prefix from
            // the assetDir used for listing above). It reports failure in its
            // Result rather than by throwing; a QEMU copy that fails must not
            // abort the whole install (native containers do not need it).
            installBinary("qemu/$hostArch/$name", targetPath, "QEMU $name")
        }
    }

    /**
     * After a live binary swap, send SIGUSR2 to the running daemon
     * so it acknowledges the update (used for logging).
     */
    suspend fun signalDaemon(): Unit = withContext(Dispatchers.IO) {
        val pidResult = Shell.cmd("cat ${Constants.DAEMON_PID_FILE} 2>/dev/null").exec()
        if (pidResult.isSuccess && pidResult.out.isNotEmpty()) {
            val pid = pidResult.out[0].trim()
            if (pid.isNotEmpty()) {
                Root.change("kill -USR2 $pid 2>/dev/null")
            }
        }
    }

}

