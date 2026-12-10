package app.keylet

/** Where Keylet Sync stands. Only [Off] exists until networking lands (PLAN 6.3). */
sealed interface SyncStatus {
    data object Off : SyncStatus
}
