//! Encrypted persistence on SQLite (WAL) through rusqlite.
//!
//! This crate stores opaque blobs only. Per CRYPTO §5.5 the only plaintext columns are
//! `item_id`, `epoch` and `hlc` (plus the device header in `meta`); titles, usernames, URLs,
//! trash flags and timestamps live inside the encrypted payload.

#![forbid(unsafe_code)]

use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// Current schema version.
pub const SCHEMA_VERSION: u32 = 2;

/// Store errors. Messages never include blob contents.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// SQLite reported an error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// `create` was called on a database that already holds a vault.
    #[error("a vault already exists in this database")]
    AlreadyExists,
    /// The database has no vault header.
    #[error("no vault in this database")]
    NotAVault,
    /// The database was written by a newer schema than this build understands.
    #[error("unsupported schema version {0}")]
    UnsupportedSchema(u32),
    /// A stored value has the wrong size or range.
    #[error("malformed stored value")]
    Malformed,
}

/// The single-row device/vault header. Nothing here is secret; `wrap_pw` is an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Vault identifier.
    pub vault_id: [u8; 16],
    /// This device's identifier.
    pub device_id: [u8; 16],
    /// Current key epoch.
    pub epoch: u32,
    /// Argon2id salt for this device.
    pub salt_pw: [u8; 16],
    /// Argon2id memory in KiB.
    pub kdf_m: u32,
    /// Argon2id iterations.
    pub kdf_t: u32,
    /// Argon2id lanes.
    pub kdf_p: u32,
    /// Envelope (kind 0x05) wrapping the vault key under the password-derived key.
    pub wrap_pw: Vec<u8>,
    /// The Recovery public key `RPK` (X-Wing, 1216 bytes). `None` until a Recovery Key exists
    /// (vaults created before schema v2 have none).
    pub rpk: Option<Vec<u8>>,
    /// Sealed box (kind 0x13) of `VK ‖ epoch` to `rpk`, bound to this device (CRYPTO §7.1).
    pub recovery_wrap: Option<Vec<u8>>,
}

/// One stored item: plaintext routing columns plus two envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRow {
    /// Item identifier.
    pub item_id: [u8; 16],
    /// Key epoch of both envelopes.
    pub epoch: u32,
    /// Hybrid logical clock (0 until sync exists).
    pub hlc: i64,
    /// Envelope (kind 0x02) wrapping the item key under KWK.
    pub ik: Vec<u8>,
    /// Envelope (kind 0x01) holding the padded item payload under the item key.
    pub payload: Vec<u8>,
}

/// An `items` row as SQLite returns it, before range checks.
struct RawRow {
    id: Vec<u8>,
    epoch: i64,
    hlc: i64,
    ik: Vec<u8>,
    payload: Vec<u8>,
}

/// An open vault database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

fn arr<const N: usize>(v: Vec<u8>) -> Result<[u8; N], Error> {
    v.try_into().map_err(|_| Error::Malformed)
}

fn u32_of(v: i64) -> Result<u32, Error> {
    u32::try_from(v).map_err(|_| Error::Malformed)
}

impl Store {
    fn configure(conn: &Connection) -> Result<(), Error> {
        // `journal_mode` returns a row, so it must be read, not executed.
        conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        // Overwrite deleted content so removed items don't linger in free pages.
        conn.execute_batch("PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;")?;
        Ok(())
    }

    /// Creates a new database at `path` holding `meta`. Fails if one already exists there.
    pub fn create(path: &Path, meta: &Meta) -> Result<Self, Error> {
        let mut conn = Connection::open(path)?;
        Self::configure(&conn)?;
        let tx = conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'meta')",
            [],
            |r| r.get(0),
        )?;
        if exists {
            return Err(Error::AlreadyExists);
        }
        tx.execute_batch(
            "CREATE TABLE meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                schema_version INTEGER NOT NULL,
                vault_id BLOB NOT NULL,
                device_id BLOB NOT NULL,
                epoch INTEGER NOT NULL,
                salt_pw BLOB NOT NULL,
                kdf_m INTEGER NOT NULL,
                kdf_t INTEGER NOT NULL,
                kdf_p INTEGER NOT NULL,
                wrap_pw BLOB NOT NULL,
                rpk BLOB,
                recovery_wrap BLOB
            );
            CREATE TABLE items (
                item_id BLOB PRIMARY KEY,
                epoch INTEGER NOT NULL,
                hlc INTEGER NOT NULL DEFAULT 0,
                ik BLOB NOT NULL,
                payload BLOB NOT NULL
            );",
        )?;
        tx.execute(
            "INSERT INTO meta (id, schema_version, vault_id, device_id, epoch, salt_pw,
                               kdf_m, kdf_t, kdf_p, wrap_pw, rpk, recovery_wrap)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                SCHEMA_VERSION,
                meta.vault_id,
                meta.device_id,
                meta.epoch,
                meta.salt_pw,
                meta.kdf_m,
                meta.kdf_t,
                meta.kdf_p,
                meta.wrap_pw,
                meta.rpk,
                meta.recovery_wrap
            ],
        )?;
        tx.commit()?;
        Ok(Self { conn })
    }

    /// Opens an existing database, running migrations if it is older than [`SCHEMA_VERSION`].
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.is_file() {
            return Err(Error::NotAVault);
        }
        let conn = Connection::open(path)?;
        Self::configure(&conn)?;
        let version: Option<u32> = match conn
            .query_row("SELECT schema_version FROM meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()
        {
            Ok(v) => v,
            Err(rusqlite::Error::SqliteFailure(_, Some(m))) if m.contains("no such table") => None,
            Err(e) => return Err(e.into()),
        };
        let version = version.ok_or(Error::NotAVault)?;
        let store = Self { conn };
        store.migrate(version)?;
        Ok(store)
    }

    /// Upgrades step by step from `from` to [`SCHEMA_VERSION`], each step in one transaction.
    fn migrate(&self, from: u32) -> Result<(), Error> {
        if from > SCHEMA_VERSION {
            return Err(Error::UnsupportedSchema(from));
        }
        if from < 2 {
            // v1 -> v2: the Recovery Key's public half and the VK wrap sealed to it (§7.1).
            let r = self.conn.execute_batch(
                "BEGIN IMMEDIATE;
                 ALTER TABLE meta ADD COLUMN rpk BLOB;
                 ALTER TABLE meta ADD COLUMN recovery_wrap BLOB;
                 UPDATE meta SET schema_version = 2;
                 COMMIT;",
            );
            if let Err(e) = r {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        Ok(())
    }

    /// Reads the vault header.
    pub fn meta(&self) -> Result<Meta, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT vault_id, device_id, epoch, salt_pw, kdf_m, kdf_t, kdf_p, wrap_pw,
                        rpk, recovery_wrap
                 FROM meta WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Option<Vec<u8>>>(8)?,
                        r.get::<_, Option<Vec<u8>>>(9)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::NotAVault)?;
        Ok(Meta {
            vault_id: arr(row.0)?,
            device_id: arr(row.1)?,
            epoch: u32_of(row.2)?,
            salt_pw: arr(row.3)?,
            kdf_m: u32_of(row.4)?,
            kdf_t: u32_of(row.5)?,
            kdf_p: u32_of(row.6)?,
            wrap_pw: row.7,
            rpk: row.8,
            recovery_wrap: row.9,
        })
    }

    /// Replaces the mutable header fields (salt, KDF parameters, epoch, `wrap_pw`, `rpk`,
    /// `recovery_wrap`).
    pub fn update_meta(&self, meta: &Meta) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE meta SET epoch = ?1, salt_pw = ?2, kdf_m = ?3, kdf_t = ?4, kdf_p = ?5,
                             wrap_pw = ?6, rpk = ?7, recovery_wrap = ?8 WHERE id = 1",
            params![
                meta.epoch,
                meta.salt_pw,
                meta.kdf_m,
                meta.kdf_t,
                meta.kdf_p,
                meta.wrap_pw,
                meta.rpk,
                meta.recovery_wrap
            ],
        )?;
        Ok(())
    }

    /// Inserts or replaces an item row.
    pub fn put_item(&self, row: &ItemRow) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO items (item_id, epoch, hlc, ik, payload) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(item_id) DO UPDATE SET
                epoch = excluded.epoch, hlc = excluded.hlc,
                ik = excluded.ik, payload = excluded.payload",
            params![row.item_id, row.epoch, row.hlc, row.ik, row.payload],
        )?;
        Ok(())
    }

    fn row_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
        Ok(RawRow {
            id: r.get(0)?,
            epoch: r.get(1)?,
            hlc: r.get(2)?,
            ik: r.get(3)?,
            payload: r.get(4)?,
        })
    }

    fn to_row(t: RawRow) -> Result<ItemRow, Error> {
        Ok(ItemRow {
            item_id: arr(t.id)?,
            epoch: u32_of(t.epoch)?,
            hlc: t.hlc,
            ik: t.ik,
            payload: t.payload,
        })
    }

    /// Reads one item row.
    pub fn get_item(&self, item_id: &[u8; 16]) -> Result<Option<ItemRow>, Error> {
        self.conn
            .query_row(
                "SELECT item_id, epoch, hlc, ik, payload FROM items WHERE item_id = ?1",
                [item_id],
                Self::row_of,
            )
            .optional()?
            .map(Self::to_row)
            .transpose()
    }

    /// Reads every item row.
    pub fn all_items(&self) -> Result<Vec<ItemRow>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT item_id, epoch, hlc, ik, payload FROM items")?;
        let rows = stmt.query_map([], Self::row_of)?;
        rows.map(|r| Self::to_row(r?)).collect()
    }

    /// Deletes an item row. Returns whether a row existed.
    pub fn delete_item(&self, item_id: &[u8; 16]) -> Result<bool, Error> {
        Ok(self
            .conn
            .execute("DELETE FROM items WHERE item_id = ?1", [item_id])?
            > 0)
    }

    /// Runs `f` inside one transaction (for bulk writes).
    pub fn transaction<T>(
        &mut self,
        f: impl FnOnce(&Store) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        // The transaction is plain SQL on the same connection, so `f` can use `&Store`.
        match f(self) {
            Ok(v) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> Meta {
        Meta {
            vault_id: [1; 16],
            device_id: [2; 16],
            epoch: 0,
            salt_pw: [3; 16],
            kdf_m: 8,
            kdf_t: 1,
            kdf_p: 1,
            wrap_pw: vec![9; 85],
            rpk: None,
            recovery_wrap: None,
        }
    }

    #[test]
    fn create_open_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.db");
        let s = Store::create(&p, &meta()).unwrap();
        assert!(matches!(
            Store::create(&p, &meta()),
            Err(Error::AlreadyExists)
        ));
        let row = ItemRow {
            item_id: [7; 16],
            epoch: 0,
            hlc: 0,
            ik: vec![1, 2],
            payload: vec![3, 4],
        };
        s.put_item(&row).unwrap();
        s.put_item(&ItemRow {
            payload: vec![5],
            ..row.clone()
        })
        .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(s.meta().unwrap(), meta());
        assert_eq!(s.all_items().unwrap().len(), 1);
        assert_eq!(s.get_item(&[7; 16]).unwrap().unwrap().payload, vec![5]);
        assert!(s.delete_item(&[7; 16]).unwrap());
        assert!(!s.delete_item(&[7; 16]).unwrap());
        let mode: String = s
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    #[test]
    fn open_rejects_non_vaults_and_future_schemas() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Store::open(&dir.path().join("none.db")),
            Err(Error::NotAVault)
        ));
        let other = dir.path().join("other.db");
        Connection::open(&other)
            .unwrap()
            .execute_batch("CREATE TABLE x (a)")
            .unwrap();
        assert!(matches!(Store::open(&other), Err(Error::NotAVault)));
        let p = dir.path().join("v.db");
        let s = Store::create(&p, &meta()).unwrap();
        s.conn
            .execute("UPDATE meta SET schema_version = 99", [])
            .unwrap();
        drop(s);
        assert!(matches!(Store::open(&p), Err(Error::UnsupportedSchema(99))));
    }

    #[test]
    fn v1_database_migrates_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v1.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "CREATE TABLE meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1), schema_version INTEGER NOT NULL,
                    vault_id BLOB NOT NULL, device_id BLOB NOT NULL, epoch INTEGER NOT NULL,
                    salt_pw BLOB NOT NULL, kdf_m INTEGER NOT NULL, kdf_t INTEGER NOT NULL,
                    kdf_p INTEGER NOT NULL, wrap_pw BLOB NOT NULL);
                 CREATE TABLE items (
                    item_id BLOB PRIMARY KEY, epoch INTEGER NOT NULL,
                    hlc INTEGER NOT NULL DEFAULT 0, ik BLOB NOT NULL, payload BLOB NOT NULL);
                 INSERT INTO meta VALUES (1, 1, x'01010101010101010101010101010101',
                    x'02020202020202020202020202020202', 0, x'03030303030303030303030303030303',
                    8, 1, 1, x'0909');
                 INSERT INTO items VALUES (x'07070707070707070707070707070707', 0, 0, x'01', x'02');",
            )
            .unwrap();
        }
        let s = Store::open(&p).unwrap();
        let m = s.meta().unwrap();
        assert_eq!((m.vault_id, m.wrap_pw.clone()), ([1; 16], vec![9, 9]));
        assert_eq!((m.rpk.clone(), m.recovery_wrap.clone()), (None, None));
        assert_eq!(s.all_items().unwrap().len(), 1);
        s.update_meta(&Meta {
            rpk: Some(vec![1, 2]),
            recovery_wrap: Some(vec![3]),
            ..m
        })
        .unwrap();
        drop(s);
        // Reopening a migrated database is a no-op and keeps the new columns.
        let s = Store::open(&p).unwrap();
        let m = s.meta().unwrap();
        assert_eq!((m.rpk, m.recovery_wrap), (Some(vec![1, 2]), Some(vec![3])));
        let v: u32 = s
            .conn
            .query_row("SELECT schema_version FROM meta", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 2);
    }

    #[test]
    fn transaction_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        let row = ItemRow {
            item_id: [7; 16],
            epoch: 0,
            hlc: 0,
            ik: vec![],
            payload: vec![],
        };
        let r: Result<(), Error> = s.transaction(|s| {
            s.put_item(&row)?;
            Err(Error::Malformed)
        });
        assert!(r.is_err());
        assert!(s.all_items().unwrap().is_empty());
    }
}
