//! Encrypted persistence on SQLite (WAL) through rusqlite.
//!
//! This crate stores opaque blobs only. Per CRYPTO §5.5 the only plaintext columns are
//! `item_id`, `epoch` and `hlc`, `ops.device_id`, `ops.seq` and `ops.pending` (plus the device
//! header in `meta`, including the public genesis device id and key); titles, usernames, URLs,
//! trash flags and timestamps live inside the encrypted payload. `meta.sync_state` is an
//! envelope, and `ops.record` holds signed, encrypted op records.

#![forbid(unsafe_code)]

use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// Current schema version.
pub const SCHEMA_VERSION: u32 = 8;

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

/// The genesis device of the vault's sync registry. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    /// The genesis device's identifier.
    pub device_id: [u8; 16],
    /// The genesis device's public signing key.
    pub dpk: [u8; 32],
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
    /// The Recovery Kit's FrodoKEM public key `FPK` (15 632 bytes, ADR 0013 Phase 4), when the
    /// Kit `rpk` belongs to has one: every seal to `rpk` is then suite 0x02. `None` for a Kit
    /// made before Phase 4 (or none). Schema v8.
    pub fpk: Option<Vec<u8>>,
    /// The sync registry's genesis device. `None` means the vault's data has not been migrated
    /// to the sync model yet. Written by [`Store::create`] and [`Store::set_genesis`] only.
    pub genesis: Option<Genesis>,
    /// The vault's admin public key `APK` (Ed25519, 32 bytes). `None` for a vault made before
    /// schema v4 until its next unlock. Not secret.
    pub admin_pk: Option<[u8; 32]>,
    /// Envelope (kind 0x0A) of the admin signing key under this device's `AWK` (ADR 0003 §5).
    pub admin_wrap: Option<Vec<u8>>,
    /// Sealed box (kind 0x15) of the admin signing key to `rpk`, bound to this device.
    pub admin_rk_wrap: Option<Vec<u8>>,
}

/// One stored op record: plaintext routing columns plus the opaque signed record.
#[derive(Clone, PartialEq, Eq)]
pub struct OpRow {
    /// The authoring device.
    pub device_id: [u8; 16],
    /// The device's sequence number.
    pub seq: u64,
    /// `false` for a verified log record, `true` for one waiting on a gap or unknown device.
    pub pending: bool,
    /// The record bytes.
    pub record: Vec<u8>,
}

impl std::fmt::Debug for OpRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpRow")
            .field("device_id", &self.device_id)
            .field("seq", &self.seq)
            .field("pending", &self.pending)
            .field("record_len", &self.record.len())
            .finish()
    }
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

fn seq_to_sql(seq: u64) -> Result<i64, Error> {
    i64::try_from(seq).map_err(|_| Error::Malformed)
}

const V3_TABLES: &str = "CREATE TABLE ops (
        id INTEGER PRIMARY KEY,
        device_id BLOB NOT NULL,
        seq INTEGER NOT NULL,
        pending INTEGER NOT NULL CHECK (pending IN (0, 1)),
        record BLOB NOT NULL
    );
    CREATE UNIQUE INDEX ops_log ON ops (device_id, seq) WHERE pending = 0;";

/// Device-local records that are never synced (CRYPTO §5.7). `name` is plaintext and fixed by
/// the code (not user data); `record` is an envelope.
const V5_TABLES: &str = "CREATE TABLE IF NOT EXISTS local_records (
        name TEXT PRIMARY KEY,
        record BLOB NOT NULL
    );";

/// The clean cutover (ADR 0013 step 3c): one row holding this device's cutover state (an
/// envelope sealed by the vault), and per q-chain the local re-wraps of its keys (`wrap_pw` and
/// `admin_wrap_q` are envelopes; the salt and parameters are this device's own). A vault that
/// never saw a cutover has neither row: it reads and writes exactly as before.
const V6_TABLES: &str = "CREATE TABLE IF NOT EXISTS cutover (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        state BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS q_keys (
        chain_id BLOB PRIMARY KEY,
        salt_pw BLOB NOT NULL,
        kdf_m INTEGER NOT NULL,
        kdf_t INTEGER NOT NULL,
        kdf_p INTEGER NOT NULL,
        wrap_pw BLOB NOT NULL,
        admin_wrap BLOB NOT NULL
    );";

/// The q-chain Recovery Kit seals (ADR 0013 V6, step 3d): per chain, the RPK of the Kit this
/// device committed there and VKq and ASKq sealed to it. Like `meta.recovery_wrap` they open
/// with the Kit alone, so they are stored as they are (Sealed boxes, CRYPTO §7.1).
const V7_TABLES: &str = "CREATE TABLE IF NOT EXISTS q_recovery (
        chain_id BLOB PRIMARY KEY,
        rpk BLOB NOT NULL,
        recovery_wrap BLOB NOT NULL,
        admin_rk_wrap BLOB NOT NULL
    );";

/// One q-chain's Recovery Kit seals (ADR 0013 V6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QRecoveryRow {
    /// The chain.
    pub chain_id: [u8; 32],
    /// The Kit's RPK (X-Wing).
    pub rpk: Vec<u8>,
    /// Sealed (kind 0x13) VKq ‖ u32(0) to RPK.
    pub recovery_wrap: Vec<u8>,
    /// Sealed (kind 0x15) ASKq to RPK.
    pub admin_rk_wrap: Vec<u8>,
}

/// One q-chain's local key wraps (ADR 0013 V8: re-wrapped under this device's own salt and
/// parameters after its invite opened).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QKeyRow {
    /// The chain.
    pub chain_id: [u8; 32],
    /// This device's salt for the chain.
    pub salt_pw: [u8; 16],
    /// Argon2id memory in KiB.
    pub kdf_m: u32,
    /// Argon2id iterations.
    pub kdf_t: u32,
    /// Argon2id lanes.
    pub kdf_p: u32,
    /// Envelope (kind 0x05) of VKq.
    pub wrap_pw: Vec<u8>,
    /// Envelope (kind 0x0A) of ASKq.
    pub admin_wrap: Vec<u8>,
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
        Self::create_with(path, meta, |_| Ok(())).map(|(s, ())| s)
    }

    /// Like [`Store::create`], and runs `init` against the new store inside the same
    /// transaction: if `init` fails, nothing of the vault (not even the header) is committed.
    pub fn create_with<T>(
        path: &Path,
        meta: &Meta,
        init: impl FnOnce(&Store) -> Result<T, Error>,
    ) -> Result<(Self, T), Error> {
        let conn = Connection::open(path)?;
        Self::configure(&conn)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let store = Self { conn };
        // The transaction is plain SQL on the connection, so `init` can use `&Store`.
        match store.create_in_tx(meta, init) {
            Ok(v) => {
                store.conn.execute_batch("COMMIT")?;
                Ok((store, v))
            }
            Err(e) => {
                let _ = store.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    fn create_in_tx<T>(
        &self,
        meta: &Meta,
        init: impl FnOnce(&Store) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let tx = &self.conn;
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
                recovery_wrap BLOB,
                genesis_id BLOB,
                genesis_dpk BLOB,
                sync_state BLOB,
                admin_pk BLOB,
                admin_wrap BLOB,
                admin_rk_wrap BLOB,
                fpk BLOB
            );
            CREATE TABLE items (
                item_id BLOB PRIMARY KEY,
                epoch INTEGER NOT NULL,
                hlc INTEGER NOT NULL DEFAULT 0,
                ik BLOB NOT NULL,
                payload BLOB NOT NULL
            );",
        )?;
        tx.execute_batch(V3_TABLES)?;
        tx.execute_batch(V5_TABLES)?;
        tx.execute_batch(V6_TABLES)?;
        tx.execute_batch(V7_TABLES)?;
        tx.execute(
            "INSERT INTO meta (id, schema_version, vault_id, device_id, epoch, salt_pw,
                               kdf_m, kdf_t, kdf_p, wrap_pw, rpk, recovery_wrap,
                               genesis_id, genesis_dpk, admin_pk, admin_wrap, admin_rk_wrap,
                               fpk)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17)",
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
                meta.recovery_wrap,
                meta.genesis.as_ref().map(|g| g.device_id.to_vec()),
                meta.genesis.as_ref().map(|g| g.dpk.to_vec()),
                meta.admin_pk.as_ref().map(|k| k.to_vec()),
                meta.admin_wrap,
                meta.admin_rk_wrap,
                meta.fpk,
            ],
        )?;
        init(self)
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
        if from < 3 {
            // v2 -> v3: the sync registry's genesis, the persisted sync state and the op log.
            let sql = format!(
                "BEGIN IMMEDIATE;
                 ALTER TABLE meta ADD COLUMN genesis_id BLOB;
                 ALTER TABLE meta ADD COLUMN genesis_dpk BLOB;
                 ALTER TABLE meta ADD COLUMN sync_state BLOB;
                 {V3_TABLES}
                 UPDATE meta SET schema_version = 3;
                 COMMIT;"
            );
            if let Err(e) = self.conn.execute_batch(&sql) {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        if from < 4 {
            // v3 -> v4: the admin key's public half and its two wraps (ADR 0003 §5, §8).
            let r = self.conn.execute_batch(
                "BEGIN IMMEDIATE;
                 ALTER TABLE meta ADD COLUMN admin_pk BLOB;
                 ALTER TABLE meta ADD COLUMN admin_wrap BLOB;
                 ALTER TABLE meta ADD COLUMN admin_rk_wrap BLOB;
                 UPDATE meta SET schema_version = 4;
                 COMMIT;",
            );
            if let Err(e) = r {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        if from < 5 {
            // v4 -> v5: device-local records (the generator history; CRYPTO §5.7).
            let sql = format!(
                "BEGIN IMMEDIATE;
                 {V5_TABLES}
                 UPDATE meta SET schema_version = 5;
                 COMMIT;"
            );
            if let Err(e) = self.conn.execute_batch(&sql) {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        if from < 6 {
            // v5 -> v6: the clean cutover's state and q-chain key wraps (ADR 0013 step 3c).
            // New tables only: every existing row stays as it is.
            let sql = format!(
                "BEGIN IMMEDIATE;
                 {V6_TABLES}
                 UPDATE meta SET schema_version = 6;
                 COMMIT;"
            );
            if let Err(e) = self.conn.execute_batch(&sql) {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        if from < 7 {
            // v6 -> v7: the q-chain Recovery Kit seals (ADR 0013 step 3d). A new table only.
            let sql = format!(
                "BEGIN IMMEDIATE;
                 {V7_TABLES}
                 UPDATE meta SET schema_version = 7;
                 COMMIT;"
            );
            if let Err(e) = self.conn.execute_batch(&sql) {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(e.into());
            }
        }
        if from < 8 {
            // v7 -> v8: the Recovery Kit's FrodoKEM public key (ADR 0013 Phase 4). NULL on every
            // existing vault: its Recovery seals stay suite 0x01 until a new Kit is made.
            let r = self.conn.execute_batch(
                "BEGIN IMMEDIATE;
                 ALTER TABLE meta ADD COLUMN fpk BLOB;
                 UPDATE meta SET schema_version = 8;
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
                        rpk, recovery_wrap, genesis_id, genesis_dpk,
                        admin_pk, admin_wrap, admin_rk_wrap, fpk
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
                        r.get::<_, Option<Vec<u8>>>(10)?,
                        r.get::<_, Option<Vec<u8>>>(11)?,
                        r.get::<_, Option<Vec<u8>>>(12)?,
                        r.get::<_, Option<Vec<u8>>>(13)?,
                        r.get::<_, Option<Vec<u8>>>(14)?,
                        r.get::<_, Option<Vec<u8>>>(15)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::NotAVault)?;
        let genesis = match (row.10, row.11) {
            (None, None) => None,
            (Some(id), Some(dpk)) => Some(Genesis {
                device_id: arr(id)?,
                dpk: arr(dpk)?,
            }),
            _ => return Err(Error::Malformed),
        };
        let admin_pk = row.12.map(arr).transpose()?;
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
            fpk: row.15,
            genesis,
            admin_pk,
            admin_wrap: row.13,
            admin_rk_wrap: row.14,
        })
    }

    /// Replaces the mutable header fields (salt, KDF parameters, epoch, `wrap_pw`, `rpk`,
    /// `recovery_wrap`, and the admin key fields). Never touches `genesis` or `sync_state`; they have their own setters.
    pub fn update_meta(&self, meta: &Meta) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE meta SET epoch = ?1, salt_pw = ?2, kdf_m = ?3, kdf_t = ?4, kdf_p = ?5,
                             wrap_pw = ?6, rpk = ?7, recovery_wrap = ?8,
                             admin_pk = ?9, admin_wrap = ?10, admin_rk_wrap = ?11, fpk = ?12
             WHERE id = 1",
            params![
                meta.epoch,
                meta.salt_pw,
                meta.kdf_m,
                meta.kdf_t,
                meta.kdf_p,
                meta.wrap_pw,
                meta.rpk,
                meta.recovery_wrap,
                meta.admin_pk.as_ref().map(|k| k.to_vec()),
                meta.admin_wrap,
                meta.admin_rk_wrap,
                meta.fpk
            ],
        )?;
        Ok(())
    }

    /// Records the sync registry's genesis device.
    pub fn set_genesis(&self, g: &Genesis) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE meta SET genesis_id = ?1, genesis_dpk = ?2 WHERE id = 1",
            params![g.device_id, g.dpk],
        )?;
        Ok(())
    }

    /// Reads the persisted sync-state envelope, if one was written.
    pub fn sync_state(&self) -> Result<Option<Vec<u8>>, Error> {
        self.conn
            .query_row("SELECT sync_state FROM meta WHERE id = 1", [], |r| r.get(0))
            .optional()?
            .ok_or(Error::NotAVault)
    }

    /// Replaces the persisted sync-state envelope.
    pub fn set_sync_state(&self, blob: &[u8]) -> Result<(), Error> {
        self.conn
            .execute("UPDATE meta SET sync_state = ?1 WHERE id = 1", [blob])?;
        Ok(())
    }

    /// Reads every op row, ordered by (pending, device_id, seq, id).
    pub fn ops(&self) -> Result<Vec<OpRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT device_id, seq, pending, record FROM ops
             ORDER BY pending, device_id, seq, id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        rows.map(|r| {
            let (device_id, seq, pending, record) = r?;
            Ok(OpRow {
                device_id: arr(device_id)?,
                seq: u64::try_from(seq).map_err(|_| Error::Malformed)?,
                pending: pending != 0,
                record,
            })
        })
        .collect()
    }

    /// Inserts a verified log record (`pending = 0`). A duplicate `(device_id, seq)` is an error.
    pub fn insert_log_op(
        &self,
        device_id: &[u8; 16],
        seq: u64,
        record: &[u8],
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO ops (device_id, seq, pending, record) VALUES (?1, ?2, 0, ?3)",
            params![device_id, seq_to_sql(seq)?, record],
        )?;
        Ok(())
    }

    /// Deletes a verified log record (never a pending one). Returns whether a row existed.
    pub fn delete_log_op(&self, device_id: &[u8; 16], seq: u64) -> Result<bool, Error> {
        Ok(self.conn.execute(
            "DELETE FROM ops WHERE device_id = ?1 AND seq = ?2 AND pending = 0",
            params![device_id, seq_to_sql(seq)?],
        )? > 0)
    }

    /// Replaces the whole pending set: deletes every pending row, then inserts `rows` as
    /// `(device_id, seq, record)`. Verified log rows are untouched. Not atomic by itself; call
    /// it inside [`Store::transaction`] when it must be.
    pub fn replace_pending(&self, rows: &[(&[u8; 16], u64, &[u8])]) -> Result<(), Error> {
        self.conn.execute("DELETE FROM ops WHERE pending = 1", [])?;
        let mut stmt = self
            .conn
            .prepare("INSERT INTO ops (device_id, seq, pending, record) VALUES (?1, ?2, 1, ?3)")?;
        for (device_id, seq, record) in rows {
            stmt.execute(params![device_id, seq_to_sql(*seq)?, record])?;
        }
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

    /// Reads one device-local record (an envelope), or `None`.
    pub fn local_record(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .conn
            .query_row(
                "SELECT record FROM local_records WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Inserts or replaces a device-local record. Never synced, never part of an export.
    pub fn put_local_record(&self, name: &str, record: &[u8]) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO local_records (name, record) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET record = excluded.record",
            params![name, record],
        )?;
        Ok(())
    }

    /// Deletes a device-local record. Returns whether one existed.
    pub fn delete_local_record(&self, name: &str) -> Result<bool, Error> {
        Ok(self
            .conn
            .execute("DELETE FROM local_records WHERE name = ?1", [name])?
            > 0)
    }

    /// This device's cutover state (an envelope), or `None` if it never saw a cutover.
    pub fn cutover_state(&self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .conn
            .query_row("SELECT state FROM cutover WHERE id = 1", [], |r| r.get(0))
            .optional()?)
    }

    /// Stores the cutover state, replacing the previous one.
    pub fn set_cutover_state(&self, blob: &[u8]) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO cutover (id, state) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state",
            [blob],
        )?;
        Ok(())
    }

    /// Every q-chain's local key wraps, by chain id.
    pub fn q_keys(&self) -> Result<Vec<QKeyRow>, Error> {
        let mut st = self.conn.prepare(
            "SELECT chain_id, salt_pw, kdf_m, kdf_t, kdf_p, wrap_pw, admin_wrap
             FROM q_keys ORDER BY chain_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(QKeyRow {
                chain_id: arr(r.0)?,
                salt_pw: arr(r.1)?,
                kdf_m: u32_of(r.2)?,
                kdf_t: u32_of(r.3)?,
                kdf_p: u32_of(r.4)?,
                wrap_pw: r.5,
                admin_wrap: r.6,
            });
        }
        Ok(out)
    }

    /// Inserts or replaces one q-chain's key wraps.
    pub fn put_q_keys(&self, row: &QKeyRow) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO q_keys (chain_id, salt_pw, kdf_m, kdf_t, kdf_p, wrap_pw, admin_wrap)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(chain_id) DO UPDATE SET salt_pw = excluded.salt_pw,
                kdf_m = excluded.kdf_m, kdf_t = excluded.kdf_t, kdf_p = excluded.kdf_p,
                wrap_pw = excluded.wrap_pw, admin_wrap = excluded.admin_wrap",
            params![
                row.chain_id,
                row.salt_pw,
                row.kdf_m,
                row.kdf_t,
                row.kdf_p,
                row.wrap_pw,
                row.admin_wrap
            ],
        )?;
        Ok(())
    }

    /// Every q-chain's Recovery Kit seals, by chain id.
    pub fn q_recovery(&self) -> Result<Vec<QRecoveryRow>, Error> {
        let mut st = self.conn.prepare(
            "SELECT chain_id, rpk, recovery_wrap, admin_rk_wrap FROM q_recovery ORDER BY chain_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(QRecoveryRow {
                chain_id: arr(r.0)?,
                rpk: r.1,
                recovery_wrap: r.2,
                admin_rk_wrap: r.3,
            });
        }
        Ok(out)
    }

    /// Inserts or replaces one q-chain's Recovery Kit seals.
    pub fn put_q_recovery(&self, row: &QRecoveryRow) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO q_recovery (chain_id, rpk, recovery_wrap, admin_rk_wrap)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(chain_id) DO UPDATE SET rpk = excluded.rpk,
                recovery_wrap = excluded.recovery_wrap, admin_rk_wrap = excluded.admin_rk_wrap",
            params![row.chain_id, row.rpk, row.recovery_wrap, row.admin_rk_wrap],
        )?;
        Ok(())
    }

    /// Deletes one q-chain's Recovery Kit seals (a Kit that no longer counts, ADR 0013 V6).
    /// Returns whether they existed.
    pub fn delete_q_recovery(&self, chain_id: &[u8; 32]) -> Result<bool, Error> {
        Ok(self.conn.execute(
            "DELETE FROM q_recovery WHERE chain_id = ?1",
            [&chain_id[..]],
        )? > 0)
    }

    /// Deletes one q-chain's key wraps. Returns whether they existed.
    pub fn delete_q_keys(&self, chain_id: &[u8; 32]) -> Result<bool, Error> {
        Ok(self
            .conn
            .execute("DELETE FROM q_keys WHERE chain_id = ?1", [&chain_id[..]])?
            > 0)
    }

    /// Folds the write-ahead log into the database file and truncates it, so page images of
    /// rows that were just rewritten or deleted do not linger in `-wal` (ADR 0010 C). Not
    /// `VACUUM`: `secure_delete` already zeroes freed cells in the main file. Returns false if
    /// another connection held the log open and it could not be truncated; the caller retries
    /// at its next commit.
    pub fn checkpoint_truncate(&self) -> Result<bool, Error> {
        let (busy, _, _): (i64, i64, i64) =
            self.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
        Ok(busy == 0)
    }

    /// Reads `PRAGMA secure_delete` (1 when on). For tests and diagnostics.
    pub fn secure_delete_on(&self) -> Result<bool, Error> {
        let v: i64 = self
            .conn
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))?;
        Ok(v == 1)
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
            fpk: None,
            genesis: None,
            admin_pk: None,
            admin_wrap: None,
            admin_rk_wrap: None,
        }
    }

    fn genesis() -> Genesis {
        Genesis {
            device_id: [2; 16],
            dpk: [5; 32],
        }
    }

    fn raw_v2(p: &Path) {
        let c = Connection::open(p).unwrap();
        c.execute_batch(
            "CREATE TABLE meta (
                id INTEGER PRIMARY KEY CHECK (id = 1), schema_version INTEGER NOT NULL,
                vault_id BLOB NOT NULL, device_id BLOB NOT NULL, epoch INTEGER NOT NULL,
                salt_pw BLOB NOT NULL, kdf_m INTEGER NOT NULL, kdf_t INTEGER NOT NULL,
                kdf_p INTEGER NOT NULL, wrap_pw BLOB NOT NULL, rpk BLOB, recovery_wrap BLOB);
             CREATE TABLE items (
                item_id BLOB PRIMARY KEY, epoch INTEGER NOT NULL,
                hlc INTEGER NOT NULL DEFAULT 0, ik BLOB NOT NULL, payload BLOB NOT NULL);
             INSERT INTO meta VALUES (1, 2, x'01010101010101010101010101010101',
                x'02020202020202020202020202020202', 0, x'03030303030303030303030303030303',
                8, 1, 1, x'0909', x'aa', NULL);
             INSERT INTO items VALUES (x'07070707070707070707070707070707', 0, 0, x'01', x'02');",
        )
        .unwrap();
    }

    fn version(s: &Store) -> u32 {
        s.conn
            .query_row("SELECT schema_version FROM meta", [], |r| r.get(0))
            .unwrap()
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
    fn secure_delete_is_on_for_every_connection_and_checkpoint_truncates_the_wal() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.db");
        let mut s = Store::create(&p, &meta()).unwrap();
        assert!(s.secure_delete_on().unwrap());
        let row = ItemRow {
            item_id: [7; 16],
            epoch: 0,
            hlc: 0,
            ik: vec![1, 2],
            payload: vec![0xAB; 5000],
        };
        s.transaction(|s| s.put_item(&row)).unwrap();
        s.transaction(|s| {
            s.put_item(&ItemRow {
                payload: vec![0xCD; 5000],
                ..row.clone()
            })
        })
        .unwrap();
        let wal = dir.path().join("v.db-wal");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);
        assert!(s.checkpoint_truncate().unwrap());
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        // The replaced payload is in neither file.
        let main = std::fs::read(&p).unwrap();
        assert!(!main.windows(64).any(|w| w == [0xAB; 64]));
        drop(s);
        assert!(Store::open(&p).unwrap().secure_delete_on().unwrap());
    }

    #[test]
    fn create_with_is_one_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.db");
        let r = Store::create_with(&p, &meta(), |s| -> Result<(), Error> {
            s.set_sync_state(b"x")?;
            Err(Error::Malformed)
        });
        assert!(matches!(r, Err(Error::Malformed)));
        let conn = Connection::open(&p).unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'meta'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
        drop(conn);
        drop(Store::create(&p, &meta()).unwrap());
        let p2 = dir.path().join("w.db");
        let (s, v) = Store::create_with(&p2, &meta(), |s| {
            s.set_sync_state(b"blob")?;
            Ok(7)
        })
        .unwrap();
        assert_eq!(v, 7);
        drop(s);
        let s = Store::open(&p2).unwrap();
        assert_eq!(s.sync_state().unwrap().as_deref(), Some(&b"blob"[..]));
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
        assert_eq!(m.genesis, None);
        assert!(s.ops().unwrap().is_empty());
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
        assert_eq!(v, SCHEMA_VERSION);
        assert_eq!(s.all_items().unwrap().len(), 1);
    }

    #[test]
    fn v2_database_migrates_to_current() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v2.db");
        raw_v2(&p);
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        let m = s.meta().unwrap();
        assert_eq!(m.vault_id, [1; 16]);
        assert_eq!(m.rpk, Some(vec![0xaa]));
        assert_eq!(m.genesis, None);
        assert_eq!(s.all_items().unwrap().len(), 1);
        assert_eq!(s.sync_state().unwrap(), None);
        s.insert_log_op(&[1; 16], 1, b"r").unwrap();
        s.set_genesis(&genesis()).unwrap();
        drop(s);
        // Reopening is a no-op.
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        assert_eq!(s.meta().unwrap().genesis, Some(genesis()));
        assert_eq!(s.ops().unwrap().len(), 1);
        assert_eq!(s.all_items().unwrap().len(), 1);
    }

    #[test]
    fn v3_database_migrates_to_v4_with_admin_columns() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v3.db");
        raw_v2(&p);
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(&format!(
                "ALTER TABLE meta ADD COLUMN genesis_id BLOB;
                 ALTER TABLE meta ADD COLUMN genesis_dpk BLOB;
                 ALTER TABLE meta ADD COLUMN sync_state BLOB;
                 {V3_TABLES}
                 UPDATE meta SET schema_version = 3;"
            ))
            .unwrap();
        }
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        let m = s.meta().unwrap();
        assert_eq!(
            (m.admin_pk, m.admin_wrap, m.admin_rk_wrap),
            (None, None, None)
        );
        assert_eq!(m.rpk, Some(vec![0xaa]));
        s.update_meta(&Meta {
            admin_pk: Some([7; 32]),
            admin_wrap: Some(vec![1, 2]),
            admin_rk_wrap: Some(vec![3]),
            ..m
        })
        .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        let m = s.meta().unwrap();
        assert_eq!(m.admin_pk, Some([7; 32]));
        assert_eq!(m.admin_wrap, Some(vec![1, 2]));
        assert_eq!(m.admin_rk_wrap, Some(vec![3]));
        assert_eq!(s.all_items().unwrap().len(), 1);
    }

    #[test]
    fn v3_create_open_roundtrip_with_genesis() {
        let dir = tempfile::tempdir().unwrap();
        for (name, g) in [("a.db", None), ("b.db", Some(genesis()))] {
            let p = dir.path().join(name);
            let m = Meta {
                genesis: g,
                admin_pk: Some([8; 32]),
                admin_wrap: Some(vec![4]),
                admin_rk_wrap: Some(vec![5]),
                ..meta()
            };
            drop(Store::create(&p, &m).unwrap());
            let s = Store::open(&p).unwrap();
            assert_eq!(s.meta().unwrap(), m);
            assert_eq!(version(&s), SCHEMA_VERSION);
        }
    }

    #[test]
    fn set_genesis_and_update_meta_leave_each_other_alone() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        s.set_genesis(&genesis()).unwrap();
        s.set_sync_state(b"state").unwrap();
        s.update_meta(&Meta {
            epoch: 4,
            genesis: None,
            ..meta()
        })
        .unwrap();
        let m = s.meta().unwrap();
        assert_eq!((m.epoch, m.genesis), (4, Some(genesis())));
        assert_eq!(s.sync_state().unwrap(), Some(b"state".to_vec()));
    }

    #[test]
    fn malformed_genesis_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        for sql in [
            "UPDATE meta SET genesis_id = x'01'",
            "UPDATE meta SET genesis_id = x'02020202020202020202020202020202', genesis_dpk = x'01'",
            "UPDATE meta SET genesis_id = x'01', genesis_dpk = zeroblob(32)",
        ] {
            s.conn
                .execute("UPDATE meta SET genesis_id = NULL, genesis_dpk = NULL", [])
                .unwrap();
            s.conn.execute(sql, []).unwrap();
            assert!(matches!(s.meta(), Err(Error::Malformed)), "{sql}");
        }
    }

    #[test]
    fn v1_database_reaches_current_with_ops_table() {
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
                    8, 1, 1, x'0909');",
            )
            .unwrap();
        }
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        s.insert_log_op(&[1; 16], 1, b"x").unwrap();
        assert_eq!(s.ops().unwrap().len(), 1);
    }

    #[test]
    fn ops_insert_list_delete() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        s.insert_log_op(&[2; 16], 2, b"b2").unwrap();
        s.insert_log_op(&[1; 16], 5, b"a5").unwrap();
        s.insert_log_op(&[2; 16], 1, b"b1").unwrap();
        s.replace_pending(&[(&[0; 16], 9, b"p9".as_slice())])
            .unwrap();
        let got: Vec<_> = s
            .ops()
            .unwrap()
            .into_iter()
            .map(|o| (o.pending, o.device_id[0], o.seq))
            .collect();
        assert_eq!(
            got,
            vec![(false, 1, 5), (false, 2, 1), (false, 2, 2), (true, 0, 9)]
        );
        assert!(s.delete_log_op(&[2; 16], 1).unwrap());
        assert!(!s.delete_log_op(&[2; 16], 1).unwrap());
        assert_eq!(s.ops().unwrap().len(), 3);
        let dbg = format!("{:?}", s.ops().unwrap()[0]);
        assert!(dbg.contains("record_len") && !dbg.contains("97"));
    }

    #[test]
    fn duplicate_verified_rejected_pending_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        s.insert_log_op(&[1; 16], 1, b"a").unwrap();
        assert!(matches!(
            s.insert_log_op(&[1; 16], 1, b"b"),
            Err(Error::Sqlite(_))
        ));
        let d = [1u8; 16];
        // Pending may repeat a (device, seq), even one that is also in the log.
        s.replace_pending(&[
            (&d, 1, b"p1".as_slice()),
            (&d, 1, b"p2".as_slice()),
            (&d, 3, b"p3".as_slice()),
        ])
        .unwrap();
        assert_eq!(s.ops().unwrap().len(), 4);
    }

    #[test]
    fn replace_pending_only_touches_pending() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        let d = [1u8; 16];
        s.insert_log_op(&d, 1, b"log").unwrap();
        s.replace_pending(&[(&d, 4, b"p4".as_slice())]).unwrap();
        // delete_log_op must not remove the pending row with the same key.
        assert!(!s.delete_log_op(&d, 4).unwrap());
        s.replace_pending(&[(&d, 7, b"p7".as_slice())]).unwrap();
        let ops = s.ops().unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(
            (ops[0].pending, ops[0].seq, ops[0].record.clone()),
            (false, 1, b"log".to_vec())
        );
        assert_eq!((ops[1].pending, ops[1].seq), (true, 7));
        s.replace_pending(&[]).unwrap();
        assert_eq!(s.ops().unwrap().len(), 1);
    }

    #[test]
    fn sync_state_get_set() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        assert_eq!(s.sync_state().unwrap(), None);
        s.set_sync_state(b"one").unwrap();
        s.set_sync_state(b"two").unwrap();
        assert_eq!(s.sync_state().unwrap(), Some(b"two".to_vec()));
    }

    #[test]
    fn seq_range_is_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        let d = [1u8; 16];
        assert!(matches!(
            s.insert_log_op(&d, i64::MAX as u64 + 1, b"x"),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            s.replace_pending(&[(&d, u64::MAX, b"x".as_slice())]),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            s.delete_log_op(&d, u64::MAX),
            Err(Error::Malformed)
        ));
        s.insert_log_op(&d, i64::MAX as u64, b"x").unwrap();
        s.conn
            .execute(
                "INSERT INTO ops (device_id, seq, pending, record) VALUES (x'01', 1, 0, x'')",
                [],
            )
            .unwrap();
        assert!(matches!(s.ops(), Err(Error::Malformed)));
        s.conn
            .execute("DELETE FROM ops WHERE length(device_id) = 1", [])
            .unwrap();
        s.conn.execute("UPDATE ops SET seq = -1", []).unwrap();
        assert!(matches!(s.ops(), Err(Error::Malformed)));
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
        let r: Result<(), Error> = s.transaction(|s| {
            s.insert_log_op(&[1; 16], 1, b"x")?;
            s.replace_pending(&[(&[1; 16], 2, b"y".as_slice())])?;
            s.set_sync_state(b"s")?;
            Err(Error::Malformed)
        });
        assert!(r.is_err());
        assert!(s.ops().unwrap().is_empty());
        assert_eq!(s.sync_state().unwrap(), None);
    }

    #[test]
    fn local_records_roundtrip_replace_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(&dir.path().join("v.db"), &meta()).unwrap();
        assert_eq!(s.local_record("generator_history").unwrap(), None);
        s.put_local_record("generator_history", b"one").unwrap();
        s.put_local_record("other", b"x").unwrap();
        s.put_local_record("generator_history", b"two").unwrap();
        assert_eq!(
            s.local_record("generator_history").unwrap(),
            Some(b"two".to_vec())
        );
        assert!(s.delete_local_record("generator_history").unwrap());
        assert!(!s.delete_local_record("generator_history").unwrap());
        assert_eq!(s.local_record("generator_history").unwrap(), None);
        assert_eq!(s.local_record("other").unwrap(), Some(b"x".to_vec()));
    }

    #[test]
    fn v4_database_migrates_and_gains_local_records() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v4.db");
        let s = Store::create(&p, &meta()).unwrap();
        s.conn
            .execute_batch("DROP TABLE local_records; ALTER TABLE meta DROP COLUMN fpk; UPDATE meta SET schema_version = 4;")
            .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        s.put_local_record("n", b"v").unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(s.local_record("n").unwrap(), Some(b"v".to_vec()));
    }

    #[test]
    fn v5_database_migrates_to_v6_unchanged_and_gains_cutover_tables() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v5.db");
        let s = Store::create(&p, &meta()).unwrap();
        s.insert_log_op(&[1; 16], 1, b"rec").unwrap();
        s.set_sync_state(b"state").unwrap();
        s.put_local_record("n", b"v").unwrap();
        s.conn
            .execute_batch(
                "DROP TABLE cutover; DROP TABLE q_keys; DROP TABLE q_recovery;
                 ALTER TABLE meta DROP COLUMN fpk; UPDATE meta SET schema_version = 5;",
            )
            .unwrap();
        let dump = |s: &Store| -> Vec<String> {
            let mut st = s
                .conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            let tables: Vec<String> = st
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let mut out = Vec::new();
            for t in tables
                .iter()
                .filter(|t| !["cutover", "q_keys", "q_recovery"].contains(&t.as_str()))
            {
                let mut q = s.conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
                let n = q.column_count();
                let rows: Vec<String> = q
                    .query_map([], |r| {
                        Ok((0..n)
                            .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                            .collect::<Vec<_>>()
                            .join("|"))
                    })
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                out.push(format!("{t}: {rows:?}"));
            }
            out
        };
        let before: Vec<String> = dump(&s)
            .into_iter()
            .map(|l| l.replace("Integer(5)", &format!("Integer({SCHEMA_VERSION})")))
            // v8 adds `meta.fpk`, NULL on an existing vault.
            .map(|l| match l.strip_prefix("meta: ") {
                Some(r) => format!("meta: {}", r.replace("\"]", "|Null\"]")),
                None => l,
            })
            .collect();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        assert_eq!(
            dump(&s),
            before,
            "every existing row unchanged but the version"
        );
        assert_eq!(s.cutover_state().unwrap(), None);
        assert!(s.q_keys().unwrap().is_empty());
        s.set_cutover_state(b"one").unwrap();
        s.set_cutover_state(b"two").unwrap();
        let row = QKeyRow {
            chain_id: [3; 32],
            salt_pw: [4; 16],
            kdf_m: 32768,
            kdf_t: 3,
            kdf_p: 1,
            wrap_pw: b"w".to_vec(),
            admin_wrap: b"a".to_vec(),
        };
        s.put_q_keys(&row).unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(s.cutover_state().unwrap(), Some(b"two".to_vec()));
        assert_eq!(s.q_keys().unwrap(), vec![row]);
        assert!(s.delete_q_keys(&[3; 32]).unwrap());
        assert!(s.q_keys().unwrap().is_empty());
    }

    #[test]
    fn v6_database_migrates_to_v7_and_gains_the_q_recovery_table() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v6.db");
        let s = Store::create(&p, &meta()).unwrap();
        s.set_cutover_state(b"state").unwrap();
        s.conn
            .execute_batch(
                "DROP TABLE q_recovery; ALTER TABLE meta DROP COLUMN fpk;
                 UPDATE meta SET schema_version = 6;",
            )
            .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        assert_eq!(s.cutover_state().unwrap(), Some(b"state".to_vec()));
        assert!(s.q_recovery().unwrap().is_empty());
        let row = QRecoveryRow {
            chain_id: [5; 32],
            rpk: b"r".to_vec(),
            recovery_wrap: b"w".to_vec(),
            admin_rk_wrap: b"a".to_vec(),
        };
        s.put_q_recovery(&row).unwrap();
        let row2 = QRecoveryRow {
            rpk: b"r2".to_vec(),
            ..row
        };
        s.put_q_recovery(&row2).unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(s.q_recovery().unwrap(), vec![row2]);
    }

    #[test]
    fn v7_database_migrates_to_v8_and_keeps_the_frodo_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v7.db");
        let m = Meta {
            rpk: Some(vec![0xaa]),
            recovery_wrap: Some(vec![0xbb]),
            ..meta()
        };
        let s = Store::create(&p, &m).unwrap();
        s.conn
            .execute_batch("ALTER TABLE meta DROP COLUMN fpk; UPDATE meta SET schema_version = 7;")
            .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(version(&s), 8);
        assert_eq!(s.meta().unwrap(), m, "an existing vault has no FPK");
        s.update_meta(&Meta {
            fpk: Some(vec![0xcc; 3]),
            ..m.clone()
        })
        .unwrap();
        drop(s);
        let s = Store::open(&p).unwrap();
        assert_eq!(s.meta().unwrap().fpk, Some(vec![0xcc; 3]));
    }
}
