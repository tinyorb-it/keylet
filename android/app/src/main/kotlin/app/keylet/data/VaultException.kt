package app.keylet.data

/** Failures the repository raises itself; everything else from the core is a `KeyletException`. */
sealed class VaultException(message: String) : Exception(message) {
    class NoVault : VaultException("no vault")
    class AlreadyExists : VaultException("vault already exists")
    class Storage(detail: String) : VaultException(detail)
    class PairingStopped : VaultException("pairing stopped")

    /** Admitting a device failed, but [ids] were added to the vault (or, if empty, that can't be ruled out). */
    class DeviceMaybeAdded(val ids: Set<String>) : VaultException("device may have been added")
}
