//! Windows 11 passkey plugin (`webauthn.dll` plugin authenticator, ADR 0007 §7).
//!
//! - [`ctap`]: CTAP2 `authenticatorMakeCredential` / `authenticatorGetAssertion` CBOR and the
//!   [`ctap::PasskeyBackend`] trait that the app implements over the vault. Builds on every OS.
//! - `sys` (Windows): hand-declared `webauthnplugin.h` bindings (the `windows` crate has none).
//! - `com` (Windows): the class factory and `IPluginAuthenticator` server.
//! - `register` (Windows): adds/removes the authenticator and credential metadata, and hosts the
//!   class object for `--plugin-activate`.

pub mod ctap;

#[cfg(windows)]
pub mod com;
#[cfg(windows)]
pub mod register;
#[cfg(windows)]
pub mod sys;

/// The plugin's COM class id (`KeyletPasskeyPlugin`). It must match `web/desktop/packaging/windows/AppxManifest.xml`.
pub const PLUGIN_CLSID: &str = "1c72f149-f100-43dc-bda1-456571a0f97a";

/// The command-line flag COM passes when it starts the app to serve the plugin.
pub const PLUGIN_ACTIVATE_ARG: &str = "--plugin-activate";

/// [`PLUGIN_CLSID`] as a number (the `GUID` bytes), for `GUID::from_u128`.
pub const PLUGIN_CLSID_U128: u128 = 0x1c72f149_f100_43dc_bda1_456571a0f97a;

#[cfg(test)]
mod tests {
    #[test]
    fn clsid_forms_agree() {
        let hex: String = super::PLUGIN_CLSID.chars().filter(|c| *c != '-').collect();
        assert_eq!(
            u128::from_str_radix(&hex, 16).unwrap(),
            super::PLUGIN_CLSID_U128
        );
    }
}
