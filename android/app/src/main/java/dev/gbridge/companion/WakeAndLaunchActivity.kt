package dev.gbridge.companion

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity

/**
 * 1-frame translucent wake-and-launch trampoline started from [CompanionControlAccessibilityService]
 * (exempt from Android 14–16 background activity restrictions) when the display is off/dozing so
 * clicking an app on the paired Windows PC wakes the window subsystem and launches every app type
 * (including games, activity-aliases, WebAPKs, and non-default launcher activities) with 0 prompts.
 */
class WakeAndLaunchActivity : ComponentActivity() {
    private var launched = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        @Suppress("DEPRECATION")
        overridePendingTransition(0, 0)
    }

    override fun onResume() {
        super.onResume()
        if (launched) return
        launched = true
        val pkg = intent?.getStringExtra(EXTRA_TARGET_PACKAGE)?.trim().orEmpty()
        window.decorView.post {
            if (pkg.isNotEmpty()) {
                val launchIntent = resolveBestLaunchIntent(packageManager, pkg)
                if (launchIntent != null) {
                    runCatching { startActivity(launchIntent) }
                }
            }
            finish()
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
    }

    companion object {
        const val EXTRA_TARGET_PACKAGE: String = "dev.gbridge.companion.EXTRA_WAKE_TARGET_PACKAGE"

        fun createIntent(
            context: Context,
            targetPackage: String,
        ): Intent =
            Intent(context, WakeAndLaunchActivity::class.java).apply {
                putExtra(EXTRA_TARGET_PACKAGE, targetPackage)
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                )
            }

        /**
         * Resolves the launch [Intent] for ANY app returned by [AndroidAppCatalogProvider],
         * including games (`Headhunter`, Unity/Unreal), `<activity-alias>` entries, WebAPKs,
         * and Leanback/Info activities where `PackageManager.getLaunchIntentForPackage` returns `null`.
         */
        fun resolveBestLaunchIntent(
            pm: PackageManager,
            targetPackage: String,
        ): Intent? {
            val clean = targetPackage.trim()
            if (clean.isEmpty()) return null

            pm.getLaunchIntentForPackage(clean)?.let { direct ->
                return direct.apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED)
                }
            }

            val categories =
                listOf(
                    Intent.CATEGORY_LAUNCHER,
                    Intent.CATEGORY_INFO,
                    Intent.CATEGORY_LEANBACK_LAUNCHER,
                    null,
                )
            for (cat in categories) {
                val probe =
                    Intent(Intent.ACTION_MAIN).apply {
                        if (cat != null) addCategory(cat)
                        setPackage(clean)
                    }
                val resolved =
                    runCatching {
                        pm.queryIntentActivities(
                            probe,
                            PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
                        )
                    }.getOrNull().orEmpty()
                val actInfo =
                    resolved.firstOrNull { it.activityInfo?.exported == true }?.activityInfo
                        ?: resolved.firstOrNull()?.activityInfo
                if (actInfo != null && !actInfo.name.isNullOrBlank()) {
                    return Intent(Intent.ACTION_MAIN).apply {
                        if (cat != null) addCategory(cat)
                        component = ComponentName(clean, actInfo.name)
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED)
                    }
                }
            }
            return null
        }
    }
}
