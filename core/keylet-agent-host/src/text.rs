//! Text rules for the approval prompt and the tool results (ADR 0009 §4, review S2 and S5).
//!
//! - Agent-supplied text (the purpose, the MCP `clientInfo.name`) is untrusted: one line, at most
//!   120 characters, control, bidi and zero-width characters removed. The UI shows it quoted,
//!   below the trusted fields.
//! - Usernames never leave the app unmasked: `magame@gmail.com` → `m•••@g•••.com`.

/// Longest purpose shown in the prompt (characters).
pub const PURPOSE_MAX: usize = 120;
/// Longest client name shown in the prompt (characters).
pub const CLIENT_MAX: usize = 60;
/// Longest agent label chosen at Connect (characters).
pub const LABEL_MAX: usize = 40;

/// Characters that change how text around them is drawn without being visible: bidi embeddings,
/// overrides and isolates, marks, zero-width joiners and spaces, the BOM, the word joiner family.
fn invisible(c: char) -> bool {
    matches!(c,
        '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// One line of untrusted text: line breaks and tabs become spaces, runs of white space collapse,
/// control and invisible characters go, and the result is cut to `max` characters (an ellipsis
/// marks a cut).
pub fn untrusted_line(raw: &str, max: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in raw.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if c.is_control() || invisible(c) {
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
    }
    if out.chars().count() > max {
        let cut: String = out.chars().take(max.saturating_sub(1)).collect();
        return format!("{}…", cut.trim_end());
    }
    out
}

/// The agent's purpose text, as the prompt shows it.
pub fn purpose(raw: &str) -> String {
    untrusted_line(raw, PURPOSE_MAX)
}

/// The agent's self-reported client name (`clientInfo.name`), as the prompt shows it.
pub fn client_name(raw: &str) -> String {
    untrusted_line(raw, CLIENT_MAX)
}

/// A label the owner typed at Connect. Empty becomes "Agent".
pub fn label(raw: &str) -> String {
    let l = untrusted_line(raw, LABEL_MAX);
    if l.is_empty() { "Agent".to_owned() } else { l }
}

fn first_char_masked(part: &str) -> String {
    match part.chars().next() {
        Some(c) => format!("{c}•••"),
        None => String::new(),
    }
}

/// A username hint that never shows more than first letters: `m•••@g•••.com` for an email,
/// `j•••` otherwise, empty for no username.
pub fn mask_username(username: &str) -> String {
    let u = username.trim();
    if u.is_empty() {
        return String::new();
    }
    if let Some((local, domain)) = u.rsplit_once('@') {
        let tld = domain.rsplit_once('.').map(|(_, t)| t).filter(|t| {
            !t.is_empty() && t.len() <= 6 && t.chars().all(|c| c.is_ascii_alphabetic())
        });
        let dom = first_char_masked(domain);
        return match tld {
            Some(t) => format!("{}@{dom}.{t}", first_char_masked(local)),
            None => format!("{}@{dom}", first_char_masked(local)),
        };
    }
    first_char_masked(u)
}

/// The sentence the approval prompt carries (ADR 0009 review B1): what the grant lets the agent
/// do, and what it can't stop.
pub fn prompt_notice(agent: &str, origin: &str, username: &str) -> String {
    let who = if username.trim().is_empty() {
        String::new()
    } else {
        format!(" as {}", username.trim())
    };
    format!(
        "{agent} will be able to sign in to {origin}{who}. An agent that can run scripts in that \
         browser can also read the password."
    )
}

/// The honest promise of v1 (ADR 0009 §7, ADR 0012 §9 phase 0), one sentence, shown in Settings ›
/// Agents and in the docs.
pub const V1_PROMISE: &str = "Keylet's tools never give an agent a password, but an agent that \
controls your browser or has a shell on your account can still read a password Keylet fills.";

/// Strict mode (ADR 0012 §9 phase 1), one sentence.
pub const STRICT_PROMISE: &str = "Keylet won't fill for an agent into a browser it can see is \
automated without your Touch ID or Windows Hello each time; an agent that hides its automation or reads your \
files can still get a filled password.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_is_one_clean_line() {
        assert_eq!(purpose("  sign in\nto  GitHub\t"), "sign in to GitHub");
        // Bidi override, zero-width space, BEL, a tag character.
        assert_eq!(purpose("a\u{202E}b\u{200B}c\u{7}d\u{E0041}"), "abcd");
        let long = "x".repeat(500);
        let p = purpose(&long);
        assert_eq!(p.chars().count(), PURPOSE_MAX);
        assert!(p.ends_with('…'));
        assert_eq!(label("   "), "Agent");
        assert_eq!(label(&"y".repeat(80)).chars().count(), LABEL_MAX);
    }

    #[test]
    fn usernames_are_masked() {
        assert_eq!(mask_username("magame@gmail.com"), "m•••@g•••.com");
        assert_eq!(mask_username("johnsmith"), "j•••");
        assert_eq!(mask_username(""), "");
        assert_eq!(mask_username("a@b"), "a•••@b•••");
        assert_eq!(mask_username("ö@münchen.de"), "ö•••@m•••.de");
    }

    #[test]
    fn notice_names_the_risk() {
        let n = prompt_notice("Claude Code", "https://github.com", "me");
        assert!(n.starts_with("Claude Code will be able to sign in to https://github.com as me."));
        assert!(n.contains("can also read the password"));
    }
}
