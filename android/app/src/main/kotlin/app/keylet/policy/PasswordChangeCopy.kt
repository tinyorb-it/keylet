package app.keylet.policy

/** The words around changing the master password (port of Apple's PasswordChangeCopy). */
object PasswordChangeCopy {
    fun summary(sent: Boolean, delivered: Int, skipped: Int): String {
        if (!sent) {
            return "Password changed on this device only. Your other devices keep the old password. Your Recovery Kit still works."
        }
        var text = when (delivered) {
            0 -> "Password changed."
            1 -> "Password changed. Your other device switches to it after its next unlock, which still uses the old password."
            else -> "Password changed. Your $delivered other devices switch to it after their next unlock, which still uses the old password."
        }
        text += when (skipped) {
            0 -> ""
            1 -> " One device couldn't get the new password and keeps the old one. Change the password on it too."
            else -> " $skipped devices couldn't get the new password and keep the old one. Change the password on each of them too."
        }
        return "$text Your Recovery Kit still works."
    }
}
