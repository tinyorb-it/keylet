package app.tuck.platform

import android.app.Activity
import android.os.Build
import android.view.WindowManager
import app.tuck.BuildConfig

/** Screen, recents and overlay protection (ADR 0004 section 6). Call from onCreate, before content is shown. */
object SecureWindow {
    fun apply(activity: Activity, allowScreenshots: Boolean = false) {
        val window = activity.window
        if (!(allowScreenshots && BuildConfig.DEBUG)) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        if (Build.VERSION.SDK_INT >= 33) activity.setRecentsScreenshotEnabled(false)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true
    }
}
