package app.keylet.data

import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.PasswordChangeReport
import app.keylet.core.ffi.RecoveryKitCheck
import app.keylet.core.ffi.TotpCode

/** The vault as the app model sees it; [VaultRepository] is the real one, tests use fakes. */
interface VaultGateway {
    suspend fun vaultExists(): Boolean
    suspend fun create(password: String): String
    suspend fun unlock(password: String)
    suspend fun unlockWithSecret(secret: ByteArray)
    suspend fun unlockSecret(): ByteArray
    /** The vault id (32 hex characters); works while locked. */
    suspend fun vaultId(): String
    suspend fun lock()
    suspend fun canEdit(): Boolean
    suspend fun hasRecovery(): Boolean
    suspend fun items(): List<ItemSummary>
    suspend fun search(query: String): List<ItemSummary>
    suspend fun login(id: String): LoginRecord
    /** The core's host index (a prefilter: it strips URL schemes). */
    suspend fun matchesForHost(host: String): List<ItemSummary>
    suspend fun add(input: LoginInput): String
    suspend fun update(id: String, input: LoginInput)
    suspend fun trash(id: String)
    suspend fun restore(id: String)
    suspend fun deleteForever(id: String)
    suspend fun totp(id: String, unixSecs: Long): TotpCode?
    suspend fun changePassword(old: String, new: String): PasswordChangeReport
    suspend fun verifyPassword(password: String): Boolean
    suspend fun recover(kit: String, newPassword: String)
    suspend fun beginRecoveryRotation(password: String?): String
    suspend fun commitRecoveryRotation()
    suspend fun cancelRecoveryRotation()
    fun checkKit(text: String): RecoveryKitCheck
    suspend fun close()
}
