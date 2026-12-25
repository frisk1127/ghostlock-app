package org.lsposed.lsprivilege

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import org.lsposed.lsprivilege.ui.MainActivity

/**
 * OW19W2 boot automation: after a reboot the live Magisk/Zygisk Next/LSPosed
 * state is gone, so start the main activity with the auto-run extra to bring
 * it back (exploit -> live Magisk -> LSPosed -> adb tcp 5555).
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val start = Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putExtra("ow19w2_autorun", true)
        }
        context.startActivity(start)
    }
}
