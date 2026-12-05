//! Linux "Unlock with my login keyring" (Secret Service via oo7; the Secret portal in a Flatpak),
//! with the optional polkit gate.

use super::{
    KEYRING_LABEL, QuickUnlock, WindowHandle, keyring_attributes, pkcheck_args, validate_vault_id,
};
use crate::{Error, Result};
use std::future::Future;
use std::path::Path;
use zeroize::Zeroizing;

const POLICY_FILE: &str = "/usr/share/polkit-1/actions/app.keylet.Keylet.policy";

/// The `session` method on Linux. `gate` makes `unlock` run `pkcheck` first.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxKeyring {
    pub gate: bool,
}

impl LinuxKeyring {
    pub fn new(gate: bool) -> Self {
        Self { gate }
    }

    /// The polkit policy is installed (the .deb ships it), so the "require my system password"
    /// option can be shown.
    pub fn polkit_available() -> bool {
        Path::new(POLICY_FILE).is_file()
    }

    fn pkcheck() -> Result<()> {
        let status = std::process::Command::new("pkcheck")
            .args(pkcheck_args(std::process::id()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|_| Error::Unavailable)?;
        if status.success() {
            Ok(())
        } else {
            Err(Error::Cancelled)
        }
    }
}

/// Run a future to completion on its own thread and runtime, so this works from any caller
/// (including inside another tokio runtime).
fn run<T: Send>(f: impl Future<Output = Result<T>> + Send) -> Result<T> {
    std::thread::scope(|s| {
        s.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(Error::Io)?
                .block_on(f)
        })
        .join()
        .unwrap_or_else(|_| Err(Error::Platform("keyring thread panicked".into())))
    })
}

fn kr<E: std::fmt::Display>(e: E) -> Error {
    Error::Platform(format!("keyring: {e}"))
}

impl QuickUnlock for LinuxKeyring {
    fn available(&self) -> bool {
        run(async { oo7::Keyring::new().await.map(|_| ()).map_err(kr) }).is_ok()
    }

    fn enable(&self, vault_id: &str, luk: &[u8; 32]) -> Result<()> {
        validate_vault_id(vault_id)?;
        let attrs = keyring_attributes(vault_id);
        let luk = Zeroizing::new(luk.to_vec());
        run(async move {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.unlock().await.map_err(kr)?;
            ring.create_item(KEYRING_LABEL, &attrs, luk, true)
                .await
                .map_err(kr)
        })
    }

    fn unlock(&self, vault_id: &str, _hwnd: WindowHandle) -> Result<Zeroizing<[u8; 32]>> {
        validate_vault_id(vault_id)?;
        if self.gate {
            Self::pkcheck()?;
        }
        let attrs = keyring_attributes(vault_id);
        let found = run(async move {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.unlock().await.map_err(kr)?;
            let items = ring.search_items(&attrs).await.map_err(kr)?;
            let Some(item) = items.first() else {
                return Ok(None);
            };
            let secret = item.secret().await.map_err(kr)?;
            Ok(Some(Zeroizing::new(secret.to_vec())))
        })?;
        let secret = found.ok_or(Error::NotSet)?;
        let luk: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalidated)?;
        Ok(Zeroizing::new(luk))
    }

    fn disable(&self, vault_id: &str) -> Result<()> {
        validate_vault_id(vault_id)?;
        let attrs = keyring_attributes(vault_id);
        run(async move {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.delete(&attrs).await.map_err(kr)
        })
    }
}
