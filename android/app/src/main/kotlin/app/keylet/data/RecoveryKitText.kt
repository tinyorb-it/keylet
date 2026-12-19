package app.keylet.data

/** Crockford clean-up of Recovery Kit text (port of Apple's RecoveryKit.normalized). */
object RecoveryKitText {
    fun normalized(text: String): String {
        val out = StringBuilder()
        for (ch in text.uppercase()) {
            when (ch) {
                ' ', '\t', '\n', '\r', '-', '–', '—', ' ' -> {}
                'O' -> out.append('0')
                'I', 'L' -> out.append('1')
                else -> out.append(ch)
            }
        }
        return out.toString()
    }

    const val SYMBOL_COUNT = 29
    const val GROUP_SIZE = 4
    const val EXAMPLE = "7KQ2-9WXM-\u2026"

    /** The kit split into groups of four (the last group has one symbol). */
    fun groups(text: String): List<String> = normalized(text).chunked(GROUP_SIZE)

    /** Hyphen-separated groups, for showing a kit or formatting a field as the person types. */
    fun formatted(text: String): String = groups(text).joinToString("-")

    /** Indexes of full four-symbol groups; the confirmation never asks for the short last group. */
    fun confirmableGroupIndexes(kit: String): List<Int> =
        groups(kit).withIndex().filter { it.value.length == GROUP_SIZE }.map { it.index }

    fun randomConfirmIndex(kit: String, random: kotlin.random.Random = kotlin.random.Random.Default): Int =
        confirmableGroupIndexes(kit).randomOrNull(random) ?: 0

    /** True when [entry] is group [index] of [kit], ignoring case, spaces, hyphens and look-alikes. */
    fun confirms(entry: String, index: Int, kit: String): Boolean {
        val all = groups(kit)
        if (index !in all.indices) return false
        val typed = normalized(entry)
        return typed.isNotEmpty() && typed == all[index]
    }
}
