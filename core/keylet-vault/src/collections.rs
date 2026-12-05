//! Collections and membership (ADR 0011 §5): a collection is an item of type 64, and each
//! `(item, collection)` pair is one ordinary last-writer-wins register on the item, at the field
//! id [`fields::membership_field`] of the collection. No new op kind, no engine change.
//!
//! A child module of `vault` so it can use the private commit/refresh machinery.

use super::{Entry, ItemSummary, UnlockedVault, engine_ms, now_ms, random_bytes};
use crate::Error;
use crate::fields::{self, MEMBERSHIP_MIN, id};
use crate::kinds::Collection;
use crate::model::ItemData;
use crate::order::sort_key_between;
use keylet_cbor::Value;
use keylet_sync::ItemState;
use std::collections::{BTreeMap, HashMap};

/// The most collections a vault may hold (trashed ones count; API check only).
pub const MAX_COLLECTIONS: usize = 500;
/// The most collections one item may be in (API check only).
pub const MAX_MEMBERSHIPS: usize = 100;

/// A collection with its id and how many live items it holds.
#[derive(Clone, PartialEq, Eq)]
pub struct CollectionInfo {
    /// The collection's item id.
    pub id: [u8; 16],
    /// Name.
    pub name: String,
    /// Icon key (an unknown key shows the default `folder`).
    pub icon: String,
    /// Colour key (an unknown key shows the default `graphite`).
    pub color: String,
    /// Sort key; the sidebar orders by it, then name, then id.
    pub sort_key: String,
    /// Creation time, Unix milliseconds.
    pub created_ms: i64,
    /// Last change, Unix milliseconds.
    pub modified_ms: i64,
    /// Time moved to trash, or `None`.
    pub trashed_ms: Option<i64>,
    /// Live (not trashed) items in it.
    pub item_count: u32,
}

impl core::fmt::Debug for CollectionInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CollectionInfo { [redacted] }")
    }
}

/// One item of an [`ExportBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportItem {
    /// The item id.
    pub id: [u8; 16],
    /// The content.
    pub data: ItemData,
    /// The live collections it is in, in sidebar order.
    pub collections: Vec<[u8; 16]>,
}

/// Everything an export needs, read in one pass after the master password check.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportBundle {
    /// Live (not trashed) items, sorted like [`UnlockedVault::list`].
    pub items: Vec<ExportItem>,
    /// Live collections with their ids, in sidebar order.
    pub collections: Vec<([u8; 16], Collection)>,
    /// Trashed items left out.
    pub trashed_items: u32,
    /// Trashed collections left out.
    pub trashed_collections: u32,
}

/// An item to import and the collections it joins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportItem {
    /// The content.
    pub data: ItemData,
    /// Indexes into [`ImportBundle::collections`].
    pub collections: Vec<usize>,
}

/// A batch for [`UnlockedVault::import_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportBundle {
    /// Collections the items refer to by index. One whose name equals a live collection of this
    /// vault joins that collection; the others are created with fresh ids.
    pub collections: Vec<Collection>,
    /// The items.
    pub items: Vec<ImportItem>,
}

/// An item and the writes planned for it.
type Planned = ([u8; 16], Vec<(u64, Value)>);

fn is_true(st: &ItemState, field: u64) -> bool {
    st.value(field) == Some(&Value::Bool(true))
}

/// The membership fields of `st` that are set to `true`.
fn member_fields(st: &ItemState) -> impl Iterator<Item = u64> + '_ {
    st.fields_from(MEMBERSHIP_MIN)
        .filter(|(_, r)| {
            r.winner()
                .is_some_and(|w| *w.value.get() == Value::Bool(true))
        })
        .map(|(f, _)| f)
}

impl UnlockedVault {
    /// The sidebar order of two collections: sort key, then name, then id.
    fn coll_key(&self, c: &[u8; 16]) -> (String, String, [u8; 16]) {
        self.collections.get(c).map_or_else(
            || (String::new(), String::new(), *c),
            |x| (x.sort_key.clone(), x.name.to_lowercase(), *c),
        )
    }

    /// The collections an item is in, in sidebar order. Hidden: memberships of trashed
    /// collections, of purged ones (orphans) and of ones never seen.
    pub fn collections_of(&self, item: &[u8; 16]) -> Vec<[u8; 16]> {
        let Some(st) = self.engine.item(item) else {
            return Vec::new();
        };
        let mut out: Vec<[u8; 16]> = member_fields(st)
            .filter_map(|f| self.collection_by_m.get(&f))
            .flatten()
            .filter(|c| {
                self.collections
                    .get(*c)
                    .is_some_and(|x| x.trashed_ms.is_none())
            })
            .copied()
            .collect();
        out.sort_by_key(|c| self.coll_key(c));
        out.dedup();
        out
    }

    /// Writes that clear the memberships of known-purged collections on `item` (ADR 0011 §5.3),
    /// skipping fields `writes` already sets. A membership naming a collection never seen, or
    /// one that is still known, is left alone.
    pub(crate) fn orphan_clears(
        &self,
        item: &[u8; 16],
        writes: &[(u64, Value)],
    ) -> Vec<(u64, Value)> {
        let Some(st) = self.engine.item(item) else {
            return Vec::new();
        };
        member_fields(st)
            .filter(|f| self.purged_by_m.contains_key(f) && !self.collection_by_m.contains_key(f))
            .filter(|f| !writes.iter().any(|(k, _)| k == f))
            .map(|f| (f, Value::Null))
            .collect()
    }

    /// Every collection (trashed ones flagged), in sidebar order, each with its live item count.
    pub fn collections(&self) -> Vec<CollectionInfo> {
        let mut counts: HashMap<[u8; 16], u32> = HashMap::new();
        for e in self
            .items
            .values()
            .filter(|e| e.item.data.trashed_ms().is_none())
        {
            for c in self.collections_of(&e.item.id) {
                *counts.entry(c).or_default() += 1;
            }
        }
        let mut ids: Vec<[u8; 16]> = self.collections.keys().copied().collect();
        ids.sort_by_key(|c| self.coll_key(c));
        ids.into_iter()
            .map(|id| {
                let c = &self.collections[&id];
                CollectionInfo {
                    id,
                    name: c.name.clone(),
                    icon: c.icon.clone(),
                    color: c.color.clone(),
                    sort_key: c.sort_key.clone(),
                    created_ms: c.created_ms,
                    modified_ms: c.modified_ms,
                    trashed_ms: c.trashed_ms,
                    item_count: counts.get(&id).copied().unwrap_or(0),
                }
            })
            .collect()
    }

    /// One collection.
    ///
    /// # Errors
    /// [`Error::NotFound`] for an unknown or purged collection.
    pub fn collection(&self, id: &[u8; 16]) -> Result<&Collection, Error> {
        self.collections.get(id).ok_or(Error::NotFound)
    }

    /// The live items of a collection, sorted by title. A trashed collection lists nothing
    /// (its memberships are hidden until it is restored).
    ///
    /// # Errors
    /// [`Error::NotFound`] for an unknown or purged collection.
    pub fn items_in_collection(&self, id: &[u8; 16]) -> Result<Vec<ItemSummary>, Error> {
        let c = self.collections.get(id).ok_or(Error::NotFound)?;
        if c.trashed_ms.is_some() {
            return Ok(Vec::new());
        }
        let mut v: Vec<&Entry> = self
            .items
            .values()
            .filter(|e| e.item.data.trashed_ms().is_none())
            .filter(|e| self.collections_of(&e.item.id).contains(id))
            .collect();
        v.sort_by_key(|e| super::sort_key(e));
        Ok(v.into_iter().map(|e| self.summary_of(e)).collect())
    }

    /// A sort key after every existing collection's.
    pub(crate) fn next_sort_key(&self) -> Result<String, Error> {
        let last = self
            .collections
            .values()
            .map(|c| c.sort_key.as_str())
            .filter(|k| !k.is_empty())
            .max();
        sort_key_between(last, None)
    }

    /// Creates a collection with a fresh random id and returns the id. `created_ms` and
    /// `modified_ms` are now; an empty `sort_key` puts it last.
    ///
    /// # Errors
    /// [`Error::InvalidItem`] for a name outside 1 to 64 characters,
    /// [`Error::TooManyCollections`] at 500, [`Error::ReadOnly`] and the usual write errors.
    pub fn create_collection(&mut self, mut c: Collection) -> Result<[u8; 16], Error> {
        self.require_edit()?;
        c.check()?;
        if self.collections.len() >= MAX_COLLECTIONS {
            return Err(Error::TooManyCollections);
        }
        // A fresh id whose membership field no known collection uses (ADR 0011 §5.2).
        let mut id = random_bytes::<16>()?;
        for _ in 0..16 {
            let m = fields::membership_field(&id);
            if !self.collection_by_m.contains_key(&m) && !self.purged_by_m.contains_key(&m) {
                break;
            }
            id = random_bytes::<16>()?;
        }
        let now = now_ms();
        c.created_ms = now;
        c.modified_ms = now;
        c.trashed_ms = None;
        if c.sort_key.is_empty() {
            c.sort_key = self.next_sort_key()?;
        }
        self.engine
            .put(id, fields::writes_for_new_collection(&c), engine_ms())?;
        let r = self.commit();
        self.refresh(&id);
        r.map(|()| id)
    }

    /// Writes the difference between collection `id` and `new` (name, icon, colour, sort key);
    /// the trash state and times are kept. Nothing if there is no difference.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::InvalidItem`], [`Error::ReadOnly`].
    pub fn update_collection(&mut self, id: &[u8; 16], mut new: Collection) -> Result<(), Error> {
        self.require_edit()?;
        let old = self.collection(id)?.clone();
        new.check()?;
        new.created_ms = old.created_ms;
        new.modified_ms = old.modified_ms;
        new.trashed_ms = old.trashed_ms;
        self.apply_collection(id, &old, new)
    }

    fn apply_collection(
        &mut self,
        id: &[u8; 16],
        old: &Collection,
        new: Collection,
    ) -> Result<(), Error> {
        let mut writes = fields::diff_collection(old, &new);
        if writes.is_empty() {
            return Ok(());
        }
        writes.push((id::MODIFIED, Value::Int(i128::from(now_ms()))));
        self.engine.put(*id, writes, engine_ms())?;
        let r = self.commit();
        self.refresh(id);
        r
    }

    /// Moves a collection to the trash: its items are not touched, and its memberships are
    /// hidden until it is restored.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::ReadOnly`].
    pub fn trash_collection(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.require_edit()?;
        let old = self.collection(id)?.clone();
        let mut new = old.clone();
        new.trashed_ms = Some(now_ms());
        self.apply_collection(id, &old, new)
    }

    /// Restores a collection from the trash; its memberships are visible again.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::ReadOnly`].
    pub fn restore_collection(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.require_edit()?;
        let old = self.collection(id)?.clone();
        let mut new = old.clone();
        new.trashed_ms = None;
        self.apply_collection(id, &old, new)
    }

    /// Purges a collection (a tombstone on every device). Its items are not touched; their
    /// memberships become orphans that reads ignore and the next edit of each item clears.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::ReadOnly`].
    pub fn delete_collection_forever(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.require_edit()?;
        self.collection(id)?;
        self.engine.purge(*id, engine_ms())?;
        let r = self.commit();
        self.refresh(id);
        r
    }

    /// Adds `items` to the collections in `add` and removes them from those in `remove`, one
    /// `item_put` per changed item, all in one commit. A move is `add = [dst], remove = [src]`:
    /// both writes of an item are in one op. Pairs already in the wanted state write nothing.
    /// Returns how many items changed. All checks run before the first write.
    ///
    /// # Errors
    /// [`Error::NotFound`] for an unknown item or collection (or an `add` target that is
    /// trashed), [`Error::InvalidItem`] if a collection is in both lists,
    /// [`Error::TooManyMemberships`] past 100 per item, [`Error::ReadOnly`].
    pub fn set_memberships(
        &mut self,
        items: &[[u8; 16]],
        add: &[[u8; 16]],
        remove: &[[u8; 16]],
    ) -> Result<u32, Error> {
        self.require_edit()?;
        for c in add {
            let x = self.collections.get(c).ok_or(Error::NotFound)?;
            if x.trashed_ms.is_some() {
                return Err(Error::NotFound);
            }
        }
        for c in remove {
            if !self.collections.contains_key(c) {
                return Err(Error::NotFound);
            }
        }
        if add.iter().any(|c| remove.contains(c)) {
            return Err(Error::InvalidItem("collection in both add and remove"));
        }
        let mut plan: Vec<Planned> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for item in items {
            if !seen.insert(*item) {
                continue;
            }
            if !self.items.contains_key(item) {
                return Err(Error::NotFound);
            }
            let st = self.engine.item(item).ok_or(Error::NotFound)?;
            let mut want: BTreeMap<u64, bool> = BTreeMap::new();
            for c in add {
                want.insert(fields::membership_field(c), true);
            }
            for c in remove {
                want.entry(fields::membership_field(c)).or_insert(false);
            }
            let mut count = member_fields(st).count();
            let mut writes = Vec::new();
            for (f, on) in want {
                match (is_true(st, f), on) {
                    (false, true) => {
                        writes.push((f, Value::Bool(true)));
                        count += 1;
                    }
                    (true, false) => {
                        writes.push((f, Value::Null));
                        count = count.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            if writes.is_empty() {
                continue;
            }
            if count > MAX_MEMBERSHIPS {
                return Err(Error::TooManyMemberships);
            }
            let sweep = self.orphan_clears(item, &writes);
            writes.extend(sweep);
            plan.push((*item, writes));
        }
        let mut failed = None;
        let mut done = Vec::with_capacity(plan.len());
        for (item, writes) in plan {
            if let Err(e) = self.engine.put(item, writes, engine_ms()) {
                failed = Some(Error::from(e));
                break;
            }
            done.push(item);
        }
        let r = if done.is_empty() {
            Ok(())
        } else {
            self.commit()
        };
        for item in &done {
            self.refresh(item);
        }
        if let Some(e) = failed {
            return Err(e);
        }
        r?;
        Ok(u32::try_from(done.len()).unwrap_or(u32::MAX))
    }

    /// Adds every item in `items` to collection `to`.
    ///
    /// # Errors
    /// As [`UnlockedVault::set_memberships`].
    pub fn add_to_collection(&mut self, items: &[[u8; 16]], to: &[u8; 16]) -> Result<u32, Error> {
        self.set_memberships(items, &[*to], &[])
    }

    /// Removes every item in `items` from collection `from`.
    ///
    /// # Errors
    /// As [`UnlockedVault::set_memberships`].
    pub fn remove_from_collection(
        &mut self,
        items: &[[u8; 16]],
        from: &[u8; 16],
    ) -> Result<u32, Error> {
        self.set_memberships(items, &[], &[*from])
    }

    /// Moves every item in `items` from `from` to `to` (atomic per item: one op).
    ///
    /// # Errors
    /// As [`UnlockedVault::set_memberships`].
    pub fn move_to_collection(
        &mut self,
        items: &[[u8; 16]],
        from: &[u8; 16],
        to: &[u8; 16],
    ) -> Result<u32, Error> {
        self.set_memberships(items, &[*to], &[*from])
    }

    /// Reads everything an export needs after checking the master password (throttled like
    /// every other password check): live items of every kind with their collections, the live
    /// collections, and how many trashed items and collections are left out. Writes nothing, so
    /// it works on a read-only device.
    ///
    /// # Errors
    /// [`Error::WrongPassword`] and [`Error::TooManyAttempts`].
    pub fn export_bundle(&self, password: &str) -> Result<ExportBundle, Error> {
        self.check_password(password)?;
        let mut entries: Vec<&Entry> = self.items.values().collect();
        entries.sort_by_key(|e| super::sort_key(e));
        let mut out = ExportBundle::default();
        for e in entries {
            if e.item.data.trashed_ms().is_some() {
                out.trashed_items += 1;
            } else {
                out.items.push(ExportItem {
                    id: e.item.id,
                    data: e.item.data.clone(),
                    collections: self.collections_of(&e.item.id),
                });
            }
        }
        for c in self.collections().into_iter().map(|i| i.id) {
            let x = &self.collections[&c];
            if x.trashed_ms.is_some() {
                out.trashed_collections += 1;
            } else {
                out.collections.push((c, x.clone()));
            }
        }
        Ok(out)
    }
}
