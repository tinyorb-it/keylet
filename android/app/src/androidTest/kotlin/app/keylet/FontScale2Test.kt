package app.keylet

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.runner.RunWith

/** The accessibility flows at font scale 2.0 (set through the debug launch extra; screenshots go to `screens-fontscale2/`). */
@RunWith(AndroidJUnit4::class)
class FontScale2Test : AccessibilityTest() {
    override val fontScale = 2f
}
