package app.keylet.policy

/** How a one-time code is shown and spoken (port of Apple's groupedCode and spokenCode). */
object CodeFormat {
    /** "123456" shown as "123 456"; any other length is left alone. */
    fun grouped(code: String): String = if (code.length == 6) "${code.take(3)} ${code.drop(3)}" else code

    /** Digits read one at a time: "1 2 2 7 1 0". */
    fun spelled(code: String): String = code.toList().joinToString(" ")
}
