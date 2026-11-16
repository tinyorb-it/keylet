use crate::Error;
use crate::index::{IndexEntry, host_of};
use crate::model::{self, Item, ItemData, Login};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tuck_crypto::{
    ItemKey, KdfClass, KdfParams, Kind, Kwk, VaultKey, aad, derive_luk, derive_mkey, open, padding,
    random_bytes, seal, unwrap_vk, wrap_vk,
};
use tuck_store::{ItemRow, Meta, Store};

/// Payload padding floor (CRYPTO §5.5).
const PAYLOAD_FLOOR: usize = 256;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Creates vaults.
pub struct Vault;

impl Vault {
    /// Creates a new vault database at `path` protected by `password`, using the default
    /// Argon2id parameters for `class`. Fails if a vault already exists there.
    pub fn create(path: &Path, password: &str, class: KdfClass) -> Result<UnlockedVault, Error> {
        Self::create_with_params(path, password, class.params())
    }

    /// Like [`Vault::create`] with explicit parameters, which must meet some class floor.
    pub fn create_with_params(
        path: &Path,
        password: &str,
        params: KdfParams,
    ) -> Result<UnlockedVault, Error> {
        let vault_id: [u8; 16] = random_bytes()?;
        let device_id: [u8; 16] = random_bytes()?;
        let salt_pw: [u8; 16] = random_bytes()?;
        let vk = VaultKey::generate()?;
        let epoch = 0;
        let luk = derive_luk(
            &derive_mkey(password, &salt_pw, params)?,
            &vault_id,
            &device_id,
        );
        let meta = Meta {
            vault_id,
            device_id,
            epoch,
            salt_pw,
            kdf_m: params.m_kib,
            kdf_t: params.t,
            kdf_p: params.p,
            wrap_pw: wrap_vk(&luk, &vk, epoch, &vault_id, &device_id)?,
        };
        let store = Store::create(path, &meta)?;
        Ok(UnlockedVault::new(store, meta, vk, path.to_owned()))
    }
}

/// A vault on disk with no keys in memory.
#[derive(Debug, Clone)]
pub struct LockedVault {
    path: PathBuf,
}

impl LockedVault {
    /// Checks that `path` holds a readable vault and returns a locked handle to it.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Store::open(path)?.meta()?;
        Ok(Self {
            path: path.to_owned(),
        })
    }

    /// Derives the keys from `password` and decrypts every item. A wrong password gives
    /// [`Error::WrongPassword`]; any tampered item gives [`Error::Corrupt`].
    pub fn unlock(&self, password: &str) -> Result<UnlockedVault, Error> {
        let store = Store::open(&self.path)?;
        let meta = store.meta()?;
        let params = KdfParams {
            m_kib: meta.kdf_m,
            t: meta.kdf_t,
            p: meta.kdf_p,
        };
        let luk = derive_luk(
            &derive_mkey(password, &meta.salt_pw, params)?,
            &meta.vault_id,
            &meta.device_id,
        );
        let (vk, epoch) = unwrap_vk(&luk, &meta.wrap_pw, &meta.vault_id, &meta.device_id)?;
        if epoch != meta.epoch {
            return Err(Error::Corrupt);
        }
        let mut v = UnlockedVault::new(store, meta, vk, self.path.clone());
        for row in v.store.all_items()? {
            let (item, _) = v.decrypt_row(&row)?;
            v.insert_mem(item);
        }
        Ok(v)
    }
}

/// A one-line view of an item for lists and search results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// Item id.
    pub id: [u8; 16],
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// Host of the first URL, if any.
    pub primary_host: Option<String>,
    /// Whether a TOTP secret is stored.
    pub has_totp: bool,
    /// Favourite flag.
    pub favorite: bool,
    /// Last modified, Unix ms.
    pub modified_ms: i64,
    /// Whether the item is in the trash.
    pub trashed: bool,
}

struct Entry {
    item: Item,
    index: IndexEntry,
}

/// An unlocked vault: keys, decrypted items and the search index live in memory until
/// [`UnlockedVault::lock`] (or drop), which zeroizes them.
pub struct UnlockedVault {
    store: Store,
    meta: Meta,
    path: PathBuf,
    vk: VaultKey,
    kwk: Kwk,
    items: HashMap<[u8; 16], Entry>,
}

impl core::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnlockedVault { [redacted] }")
    }
}

fn summary(e: &Entry) -> ItemSummary {
    let ItemData::Login(l) = &e.item.data;
    ItemSummary {
        id: e.item.id,
        title: l.title.clone(),
        username: l.username.clone(),
        primary_host: e.index.primary_host().map(str::to_owned),
        has_totp: l.totp.as_deref().is_some_and(|t| !t.trim().is_empty()),
        favorite: l.favorite,
        modified_ms: l.modified_ms,
        trashed: l.trashed_ms.is_some(),
    }
}

fn sort_key(e: &Entry) -> (&str, [u8; 16]) {
    (e.index.title_lc(), e.item.id)
}

fn is_live(e: &Entry) -> bool {
    e.item.as_login().is_some_and(|l| l.trashed_ms.is_none())
}

impl UnlockedVault {
    fn new(store: Store, meta: Meta, vk: VaultKey, path: PathBuf) -> Self {
        let kwk = Kwk::derive(&vk, &meta.vault_id, meta.epoch);
        Self {
            store,
            meta,
            path,
            vk,
            kwk,
            items: HashMap::new(),
        }
    }

    fn insert_mem(&mut self, item: Item) {
        let ItemData::Login(l) = &item.data;
        let index = IndexEntry::new(&l.title, &l.username, &l.urls);
        self.items.insert(item.id, Entry { item, index });
    }

    fn decrypt_row(&self, row: &ItemRow) -> Result<(Item, ItemKey), Error> {
        let (vid, epoch) = (&self.meta.vault_id, self.meta.epoch);
        if row.epoch != epoch {
            return Err(Error::Corrupt);
        }
        let ik_bytes = open(
            Kind::ItemKey,
            &self.kwk,
            epoch,
            &row.ik,
            &aad::item_key(vid, &row.item_id),
        )
        .map_err(|_| Error::Corrupt)?;
        let ik = ItemKey::from_bytes((**ik_bytes).try_into().map_err(|_| Error::Corrupt)?);
        let padded = open(
            Kind::ItemPayload,
            &ik,
            epoch,
            &row.payload,
            &aad::item(vid, &row.item_id),
        )
        .map_err(|_| Error::Corrupt)?;
        let data =
            model::decode(padding::unpad(&padded, PAYLOAD_FLOOR).map_err(|_| Error::Corrupt)?)?;
        Ok((
            Item {
                id: row.item_id,
                data,
            },
            ik,
        ))
    }

    fn write(&mut self, item: Item, ik: &ItemKey) -> Result<(), Error> {
        let (vid, epoch) = (self.meta.vault_id, self.meta.epoch);
        let padded = padding::pad(&model::encode(&item.data), PAYLOAD_FLOOR);
        let row = ItemRow {
            item_id: item.id,
            epoch,
            hlc: 0,
            ik: seal(
                Kind::ItemKey,
                &self.kwk,
                epoch,
                ik.expose(),
                &aad::item_key(&vid, &item.id),
            )?,
            payload: seal(
                Kind::ItemPayload,
                ik,
                epoch,
                &padded,
                &aad::item(&vid, &item.id),
            )?,
        };
        self.store.put_item(&row)?;
        self.insert_mem(item);
        Ok(())
    }

    /// Adds a login, stamping `created_ms` and `modified_ms` with the current time.
    pub fn add(&mut self, mut login: Login) -> Result<[u8; 16], Error> {
        let id: [u8; 16] = random_bytes()?;
        let now = now_ms();
        login.created_ms = now;
        login.modified_ms = now;
        let ik = ItemKey::generate()?;
        self.write(
            Item {
                id,
                data: ItemData::Login(login),
            },
            &ik,
        )?;
        Ok(id)
    }

    fn load_ik(&self, id: &[u8; 16]) -> Result<ItemKey, Error> {
        let row = self.store.get_item(id)?.ok_or(Error::NotFound)?;
        Ok(self.decrypt_row(&row)?.1)
    }

    /// Replaces an item's content. Keeps `created_ms` and trash state of the stored item
    /// unless the caller changed them, and sets `modified_ms` to now.
    pub fn update(&mut self, id: &[u8; 16], mut login: Login) -> Result<(), Error> {
        let created = self.get(id)?.as_login().map_or(0, |l| l.created_ms);
        let ik = self.load_ik(id)?;
        login.created_ms = created;
        login.modified_ms = now_ms();
        self.write(
            Item {
                id: *id,
                data: ItemData::Login(login),
            },
            &ik,
        )
    }

    fn edit(&mut self, id: &[u8; 16], f: impl FnOnce(&mut Login)) -> Result<(), Error> {
        let mut login = self.get(id)?.as_login().cloned().ok_or(Error::Corrupt)?;
        f(&mut login);
        login.modified_ms = now_ms();
        let ik = self.load_ik(id)?;
        self.write(
            Item {
                id: *id,
                data: ItemData::Login(login),
            },
            &ik,
        )
    }

    /// Moves an item to the trash.
    pub fn trash(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.edit(id, |l| l.trashed_ms = Some(now_ms()))
    }

    /// Restores an item from the trash.
    pub fn restore(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.edit(id, |l| l.trashed_ms = None)
    }

    /// Permanently deletes an item.
    pub fn delete_forever(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        if !self.items.contains_key(id) {
            return Err(Error::NotFound);
        }
        self.store.delete_item(id)?;
        self.items.remove(id);
        Ok(())
    }

    /// Returns the decrypted item.
    pub fn get(&self, id: &[u8; 16]) -> Result<&Item, Error> {
        self.items.get(id).map(|e| &e.item).ok_or(Error::NotFound)
    }

    /// All items (trashed ones flagged), sorted by title.
    pub fn list(&self) -> Vec<ItemSummary> {
        let mut v: Vec<&Entry> = self.items.values().collect();
        v.sort_by_key(|e| sort_key(e));
        v.into_iter().map(summary).collect()
    }

    /// Non-trashed items matching `query`, best first: exact host, title prefix, word prefix,
    /// substring; ties by favourite then title. An empty query lists every non-trashed item.
    pub fn search(&self, query: &str) -> Vec<ItemSummary> {
        let q = query.trim().to_lowercase();
        let q_host = host_of(&q);
        let mut hits: Vec<(u8, &Entry)> = self
            .items
            .values()
            .filter(|e| is_live(e))
            .filter_map(|e| {
                let s = if q.is_empty() {
                    1
                } else {
                    e.index.score(&q, q_host.as_deref())
                };
                (s > 0).then_some((s, e))
            })
            .collect();
        hits.sort_by(|a, b| {
            let fav = |e: &Entry| e.item.as_login().is_some_and(|l| l.favorite);
            b.0.cmp(&a.0)
                .then(fav(b.1).cmp(&fav(a.1)))
                .then_with(|| sort_key(a.1).cmp(&sort_key(b.1)))
        });
        hits.into_iter().map(|(_, e)| summary(e)).collect()
    }

    /// Non-trashed logins whose URLs match `host`: exact host first, then the same host ignoring
    /// a leading `www.`. (Full public-suffix matching comes later.)
    pub fn matches_for_host(&self, host: &str) -> Vec<ItemSummary> {
        let Some(h) = host_of(host) else {
            return Vec::new();
        };
        let mut hits: Vec<(u8, &Entry)> = self
            .items
            .values()
            .filter(|e| is_live(e))
            .filter_map(|e| {
                let s = e.index.host_score(&h);
                (s > 0).then_some((s, e))
            })
            .collect();
        hits.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| sort_key(a.1).cmp(&sort_key(b.1)))
        });
        hits.into_iter().map(|(_, e)| summary(e)).collect()
    }

    /// Changes the master password for this device: checks `old`, picks a fresh salt, and
    /// rewraps VK. VK and item keys are unchanged. (Other devices come with sync, CRYPTO §5.3.)
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<(), Error> {
        let m = &self.meta;
        let params = KdfParams {
            m_kib: m.kdf_m,
            t: m.kdf_t,
            p: m.kdf_p,
        };
        let old_luk = derive_luk(
            &derive_mkey(old, &m.salt_pw, params)?,
            &m.vault_id,
            &m.device_id,
        );
        unwrap_vk(&old_luk, &m.wrap_pw, &m.vault_id, &m.device_id)?;
        let salt_pw: [u8; 16] = random_bytes()?;
        let luk = derive_luk(
            &derive_mkey(new, &salt_pw, params)?,
            &m.vault_id,
            &m.device_id,
        );
        let mut meta = m.clone();
        meta.salt_pw = salt_pw;
        meta.wrap_pw = wrap_vk(&luk, &self.vk, m.epoch, &m.vault_id, &m.device_id)?;
        self.store.update_meta(&meta)?;
        self.meta = meta;
        Ok(())
    }

    /// Locks the vault: closes the database and zeroizes VK, derived keys, every decrypted item
    /// and the search index.
    pub fn lock(self) -> LockedVault {
        let path = self.path.clone();
        drop(self);
        LockedVault { path }
    }

    /// Path of the database (set by [`LockedVault::unlock`] and [`Vault::create`]).
    pub fn path(&self) -> &Path {
        &self.path
    }
}
