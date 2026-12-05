package app.keylet.policy

/** Auto-lock choices in minutes (ADR 0004 section 7). */
object AutoLockChoices {
    val values = listOf(1, 5, 15, 60)
    const val DEFAULT = 15
    fun normalize(v: Int?): Int = if (v != null && v in values) v else DEFAULT
}

/** Clipboard clear choices in seconds; 0 means never (ADR 0004 section 5). */
object ClipboardClearChoices {
    val values = listOf(30, 90, 0)
    const val DEFAULT = 90
    fun normalize(v: Int?): Int = if (v != null && v in values) v else DEFAULT
}
