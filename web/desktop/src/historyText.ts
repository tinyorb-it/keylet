// The words of ADR 0010 C/D on the desktop: "Delete existing history…" and "Remove this and older values". The same
// sentences as the Mac's `AccountHistory` (AccountHistory.swift). Plain constants, so the wording can be tested.
// Never "all devices": devices that haven't updated, removed devices and backups keep their copies.

/** What the app says after history was deleted (ADR 0010 section 5). */
export const DELETED_NOTICE =
  "Deleted from this device's history. Your other devices delete it when they next sync, if they run this version or later. Until every device has synced, and on removed devices, older copies can remain.";

/** What "Delete existing history…" removes, and the limits of it. */
export const DELETE_ALL_BODY =
  "This deletes every earlier username, password, website, note and one-time-code secret kept for your logins. Current values stay. It can't be undone. Copies on devices that haven't updated Keylet, in Recovery Kit backups and in Keylet Sync data the server hasn't expired remain until they update or expire.";

/** What "Remove this and older values" removes (ADR 0010 D). */
export const REMOVE_VALUE_BODY =
  "This removes this value and every older value of this field, including earlier copies of it from a restore. The same value in other fields or logins, and the current value, aren't touched. To remove the current value, change it first. It can't be undone.";

export const deleteAllTitle = "Delete existing history?";
/** "Remove this password and older ones?" */
export const removeValueTitle = (field: string): string => `Remove this ${field.toLowerCase()} and older ones?`;
