package app.keylet.platform

import android.app.Activity
import android.os.Build
import android.view.View
import android.view.WindowManager
import app.keylet.BuildConfig

/** Screen, recents, overlay and autofill protection (ADR 0004 sections 6 and 8). Call from onCreate, before content is shown. */
object SecureWindow {
    fun apply(activity: Activity, allowScreenshots: Boolean = false) {
        val window = activity.window
        if (!(allowScreenshots && BuildConfig.DEBUG)) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        if (Build.VERSION.SDK_INT >= 33) activity.setRecentsScreenshotEnabled(false)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true
        // No autofill service (Google's included) may see or offer to save the master password or vault fields.
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    }
}
