//! Deletes everything Keylet keeps in the Linux login keyring for one vault (ADR 0013, "A wipe
//! and the Linux login keyring"). Part of "remove and wipe" (ADR 0008).
//!
//! Matching is by app and vault id, never by a list of kinds, so a new kind of item can't be
//! forgotten. The step never waits for a person: a keyring that shows a password prompt nobody
//! answers is a failure after [`LIMIT`].

/// Deletes every keyring item of `vault_id`. `Ok` only if a keyring answered and none is left.
/// Not Linux: nothing is kept in a keyring there, so there is nothing to do.
#[cfg(not(target_os = "linux"))]
pub fn delete_vault(vault_id: &str) -> crate::Result<()> {
    crate::quick::validate_vault_id(vault_id)
}

#[cfg(target_os = "linux")]
pub use linux::delete_vault;

#[cfg(target_os = "linux")]
mod linux {
    use crate::quick::{KEYRING_APP, validate_vault_id};
    use crate::{Error, Result};
    use oo7::dbus::{Collection, Service};
    use std::future::Future;
    use std::time::Duration;

    /// The longest the whole step may take. The caller holds the vault's lock meanwhile.
    pub(super) const LIMIT: Duration = Duration::from_secs(5);

    type Attrs<'a> = [(&'a str, &'a str); 2];

    fn kr<E: std::fmt::Display>(e: E) -> Error {
        Error::Platform(format!("keyring: {e}"))
    }

    pub fn delete_vault(vault_id: &str) -> Result<()> {
        validate_vault_id(vault_id)?;
        run(LIMIT, async {
            let attrs: Attrs = [("app", KEYRING_APP), ("vault", vault_id)];
            // Sandboxed (Flatpak): the portal's own file keyring. Not asked outside a sandbox,
            // where it would only be the default collection again, created if missing.
            let file = if oo7::ashpd::is_sandboxed() {
                in_portal_file(&attrs).await
            } else {
                Ok(false)
            };
            // Asked too when the file failed: what can be deleted, is.
            let service = match Service::new().await {
                Ok(s) => in_service(&s, &attrs).await.map(|()| true),
                Err(_) => Ok(false),
            };
            let (file, service) = (file?, service?);
            if file || service {
                Ok(())
            } else {
                Err(kr("no keyring answered; keys may remain"))
            }
        })
    }

    /// Runs `f` on its own thread (the caller may be inside a runtime), for at most `limit`.
    pub(super) fn run(limit: Duration, f: impl Future<Output = Result<()>> + Send) -> Result<()> {
        std::thread::scope(|s| {
            s.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(Error::Io)?
                    .block_on(async {
                        tokio::time::timeout(limit, f)
                            .await
                            .unwrap_or_else(|_| Err(kr("took too long")))
                    })
            })
            .join()
            .unwrap_or_else(|_| Err(Error::Platform("keyring thread panicked".into())))
        })
    }

    /// `Ok(false)`: there is no portal file keyring here.
    async fn in_portal_file(attrs: &Attrs<'_>) -> Result<bool> {
        let ring = match oo7::Keyring::new().await {
            Ok(r @ oo7::Keyring::File(..)) => r,
            // No secret portal: oo7 fell back to the Secret Service.
            Ok(_) => return Ok(false),
            // There may be a file with this vault's keys that can't be opened now.
            Err(e) => return Err(kr(e)),
        };
        ring.unlock().await.map_err(kr)?;
        ring.delete(attrs).await.map_err(kr)?;
        if ring.search_items(attrs).await.map_err(kr)?.is_empty() {
            Ok(true)
        } else {
            Err(kr("an item is left"))
        }
    }

    async fn in_service(service: &Service, attrs: &Attrs<'_>) -> Result<()> {
        // The session collection need not be in the list, so both aliases are added by name.
        let mut all: Vec<Collection> = service.collections().await.map_err(kr)?;
        for alias in [Service::DEFAULT_COLLECTION, Service::SESSION_COLLECTION] {
            if let Some(c) = service.with_alias(alias).await.map_err(kr)?
                && !all.iter().any(|x| x.path() == c.path())
            {
                all.push(c);
            }
        }
        // Open collections first: unlocking one may ask a person, and nobody may be there.
        let mut locked = Vec::new();
        for c in &all {
            if c.is_locked().await.map_err(kr)? {
                locked.push(c);
            } else {
                delete_in(c, attrs).await?;
            }
        }
        // Some keyrings (KWallet) may hide the items of a locked collection. Keylet saves to the
        // default one, so that one is unlocked whether it shows a match or not.
        let default = service
            .with_alias(Service::DEFAULT_COLLECTION)
            .await
            .map_err(kr)?;
        for c in locked {
            if default.as_ref().is_some_and(|d| d.path() == c.path())
                || !c.search_items(attrs).await.map_err(kr)?.is_empty()
            {
                c.unlock(None).await.map_err(kr)?;
                delete_in(c, attrs).await?;
            }
        }
        for c in &all {
            if !c.search_items(attrs).await.map_err(kr)?.is_empty() {
                return Err(kr("an item is left"));
            }
        }
        Ok(())
    }

    async fn delete_in(c: &Collection, attrs: &Attrs<'_>) -> Result<()> {
        for item in c.search_items(attrs).await.map_err(kr)? {
            item.delete(None).await.map_err(kr)?;
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Instant;

        #[test]
        fn a_keyring_that_never_answers_is_a_failure_in_time() {
            let t = Instant::now();
            let r = run(Duration::from_millis(50), std::future::pending());
            assert!(matches!(r, Err(Error::Platform(m)) if m.contains("too long")));
            assert!(t.elapsed() < Duration::from_secs(5));
        }

        #[test]
        fn a_bad_vault_id_is_refused_before_the_keyring_is_asked() {
            assert!(delete_vault("").is_err());
            assert!(delete_vault("../x").is_err());
        }

        /// Needs an unlocked keyring, so CI asks for it by name (`desktop.yml`) and a developer's
        /// own login keyring is left alone.
        #[test]
        #[ignore = "writes to the login keyring; CI runs it with an empty one"]
        fn every_item_of_the_vault_goes_and_another_vaults_stays() {
            const ID: &str = "00112233445566778899aabbccddeeff";
            const OTHER: &str = "ffeeddccbbaa99887766554433221100";
            let count = |id: &'static str| {
                let n = std::sync::Mutex::new(0);
                run(LIMIT, async {
                    let s = Service::new().await.map_err(kr)?;
                    let attrs: Attrs = [("app", KEYRING_APP), ("vault", id)];
                    for alias in [Service::DEFAULT_COLLECTION, Service::SESSION_COLLECTION] {
                        let c = s.with_alias(alias).await.map_err(kr)?.expect(alias);
                        *n.lock().unwrap() += c.search_items(&attrs).await.map_err(kr)?.len();
                    }
                    Ok(())
                })
                .unwrap();
                n.into_inner().unwrap()
            };
            run(LIMIT, async {
                let s = Service::new().await.map_err(kr)?;
                for (alias, id, kinds) in [
                    (
                        Service::DEFAULT_COLLECTION,
                        ID,
                        &["luk", "device-keys", "pq-mldsa", "pq-xwing", "future"][..],
                    ),
                    (Service::SESSION_COLLECTION, ID, &["device-keys"][..]),
                    (Service::DEFAULT_COLLECTION, OTHER, &["device-keys"][..]),
                ] {
                    let c = s.with_alias(alias).await.map_err(kr)?.expect(alias);
                    for &kind in kinds {
                        let attrs = [("app", KEYRING_APP), ("vault", id), ("kind", kind)];
                        c.create_item("Keylet test", &attrs, "secret", true, None)
                            .await
                            .map_err(kr)?;
                    }
                }
                Ok(())
            })
            .unwrap();
            assert_eq!((count(ID), count(OTHER)), (6, 1));
            delete_vault(ID).unwrap();
            assert_eq!((count(ID), count(OTHER)), (0, 1));
            // Again: nothing is there, and that is fine.
            delete_vault(ID).unwrap();
            delete_vault(OTHER).unwrap();
            assert_eq!(count(OTHER), 0);
        }
    }
}
