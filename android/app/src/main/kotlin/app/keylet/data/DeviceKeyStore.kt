package app.keylet.data

/** Where this device's secret keys live at rest (ADR 0004 section 2). */
interface DeviceKeyStore {
    /** The stored keys, or null when none exist or they cannot be opened. The caller zero-fills the array. */
    fun load(): ByteArray?

    /** Stores [keys]; the caller keeps ownership of the array. */
    fun save(keys: ByteArray)

    fun delete()

    /** True when a stored blob exists, even one that can't be opened right now. */
    fun exists(): Boolean
}
