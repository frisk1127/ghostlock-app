package org.lsposed.lsprivilege

import android.app.Application
import org.lsposed.lsprivilege.data.AndroidLSPrivilegeRepository
import org.lsposed.lsprivilege.data.EnvironmentProbe
import org.lsposed.lsprivilege.domain.repository.LSPrivilegeRepository
import java.io.File
import java.io.FileOutputStream

/** Application composition root. It is the only place that binds data implementations to domain ports. */
class LSPrivilegeApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        EnvironmentProbe.warmUp()
        stageOw19w2Payload()
    }

    /**
     * OW19W2 POC payload: assets/magisk is the live-Magisk bring-up toolkit
     * (busybox, magisk, magisk-adb.sh, ...) consumed by liblsprivilege.so.
     */
    private fun stageOw19w2Payload() {
        val dest = File(filesDir, "magisk-adb")
        if (File(dest, "magisk-adb.sh").isFile) return
        runCatching {
            fun copyDir(assetPath: String, outDir: File) {
                outDir.mkdirs()
                assets.list(assetPath).orEmpty().forEach { name ->
                    val child = "$assetPath/$name"
                    val nested = assets.list(child)
                    if (nested != null && nested.isNotEmpty()) {
                        copyDir(child, File(outDir, name))
                    } else {
                        assets.open(child).use { input ->
                            FileOutputStream(File(outDir, name)).use { output ->
                                input.copyTo(output)
                            }
                        }
                    }
                }
            }
            copyDir("magisk", dest)
        }
    }

    fun createRepository(): LSPrivilegeRepository = AndroidLSPrivilegeRepository(this)
}
