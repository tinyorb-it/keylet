//! Copy to the clipboard through `keylet-platform` (history-excluded) and clear it later, only if it
//! still holds our value. No copy of the value is kept (only its hash, inside `SecretClipboard`).

use keylet_platform::Result;
use keylet_platform::clipboard::SecretClipboard;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
pub struct Clip {
    cb: Mutex<Option<SecretClipboard>>,
    generation: AtomicU64,
}

impl Clip {
    /// Copies `value`; `clear_after_secs == 0` never clears. A newer copy cancels an older timer.
    pub fn copy(self: &Arc<Self>, value: &str, clear_after_secs: u32) -> Result<()> {
        {
            let mut g = self.cb.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                *g = Some(SecretClipboard::system()?);
            }
            if let Some(cb) = g.as_mut() {
                cb.copy(value)?;
            }
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if clear_after_secs > 0 {
            let me = Arc::clone(self);
            let _ = std::thread::Builder::new()
                .name("clipboard-clear".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_secs(u64::from(clear_after_secs)));
                    if me.generation.load(Ordering::SeqCst) == generation {
                        me.clear();
                    }
                });
        }
        Ok(())
    }

    /// Clears the clipboard if it still holds our last value.
    pub fn clear(&self) {
        let mut g = self.cb.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cb) = g.as_mut() {
            let _ = cb.clear_if_unchanged();
        }
    }
}
