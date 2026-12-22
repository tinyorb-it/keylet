//! The Agent Bridge's local-only records (CRYPTO §5.7, ADR 0009 §3 and review S4/S6): connected
//! agents (`agents`) and the audit log (`agent_audit`). Both are CBOR, sealed by the vault as kind
//! 0x0B envelopes; never items, never ops, so they never sync. Grants are not stored at all: they
//! live in memory and end on lock or when their connection closes.

use keylet_cbor::Value;

/// Local record names.
pub const AGENTS_RECORD: &str = "agents";
pub const AUDIT_RECORD: &str = "agent_audit";
/// Padding floors: the size of a record says little about how many entries it holds.
pub const AGENTS_FLOOR: usize = 4 * 1024;
pub const AUDIT_FLOOR: usize = 32 * 1024;
/// The audit log keeps at least 90 days (review S6). Entries are dropped only when older than
/// [`AUDIT_KEEP_MS`] or beyond [`AUDIT_CAP`], whichever is reached first; the rate limits keep
/// a real log far under the cap in 90 days.
pub const AUDIT_KEEP_MS: u64 = 400 * 24 * 3600 * 1000;
pub const AUDIT_CAP: usize = 5000;
const LAYOUT: i128 = 1;

/// Which client the owner connected, for the MCP config Keylet writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
    Other,
}

impl ClientKind {
    fn code(self) -> i128 {
        match self {
            Self::ClaudeCode => 0,
            Self::ClaudeDesktop => 1,
            Self::Cursor => 2,
            Self::Other => 3,
        }
    }
    fn from_code(c: i128) -> Self {
        match c {
            0 => Self::ClaudeCode,
            1 => Self::ClaudeDesktop,
            2 => Self::Cursor,
            _ => Self::Other,
        }
    }
}

/// A connected agent: the id written into its MCP config and the label the owner chose. A label,
/// not an authentication (ADR 0009 §3): any same-user process can read the config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRecord {
    /// 32 lowercase hex characters.
    pub id: String,
    pub label: String,
    pub client: ClientKind,
    pub created_ms: u64,
    /// The owner allowed it to list the names and sites of every login (ADR 0009 §7).
    pub may_list_all: bool,
    /// "Paused: <agent> asked too often" until the owner resumes it (ADR 0009 §4).
    pub paused: bool,
}

/// What happened, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    /// The owner approved a grant (detail: scope and what it covers).
    Approved,
    /// The owner said no, or the prompt timed out (detail says which).
    Denied,
    /// Keylet filled a login (origin and tab as the extension reported them).
    Filled,
    /// Keylet filled a one-time code.
    CodeFilled,
    /// A fill was refused or did not happen (detail: why).
    FillFailed,
    /// The owner revoked a grant, or a grant ended early.
    Revoked,
    /// The agent listed every login's name and site.
    ListedAll,
    /// The owner allowed or refused whole-vault listing.
    ListConsent,
    /// The agent asked too often and was paused.
    Paused,
    /// The owner connected or disconnected an agent.
    Connected,
    Disconnected,
}

impl AuditAction {
    fn code(self) -> i128 {
        match self {
            Self::Approved => 0,
            Self::Denied => 1,
            Self::Filled => 2,
            Self::CodeFilled => 3,
            Self::FillFailed => 4,
            Self::Revoked => 5,
            Self::ListedAll => 6,
            Self::ListConsent => 7,
            Self::Paused => 8,
            Self::Connected => 9,
            Self::Disconnected => 10,
        }
    }
    fn from_code(c: i128) -> Option<Self> {
        Some(match c {
            0 => Self::Approved,
            1 => Self::Denied,
            2 => Self::Filled,
            3 => Self::CodeFilled,
            4 => Self::FillFailed,
            5 => Self::Revoked,
            6 => Self::ListedAll,
            7 => Self::ListConsent,
            8 => Self::Paused,
            9 => Self::Connected,
            10 => Self::Disconnected,
            _ => return None,
        })
    }
    /// A short English name for the UI.
    pub fn title(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Denied => "Denied",
            Self::Filled => "Filled",
            Self::CodeFilled => "Filled code",
            Self::FillFailed => "Fill refused",
            Self::Revoked => "Revoked",
            Self::ListedAll => "Listed all logins",
            Self::ListConsent => "List permission",
            Self::Paused => "Paused",
            Self::Connected => "Connected",
            Self::Disconnected => "Disconnected",
        }
    }
}

/// One audit entry: never a secret, never what the agent claimed as fact. Origins of fills are
/// what the extension reported from `chrome.tabs`/the checked document (review S6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at_ms: u64,
    pub agent_id: String,
    pub agent_label: String,
    pub action: AuditAction,
    /// The login's id and title, when the entry is about one.
    pub item_id: String,
    pub item_title: String,
    pub origin: String,
    /// A short note: scope, reason, tab id.
    pub detail: String,
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn uint(v: &Value) -> Option<u64> {
    match v {
        Value::Int(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

fn int(n: u64) -> Value {
    Value::Int(i128::from(n))
}

pub fn encode_agents(agents: &[AgentRecord]) -> Vec<u8> {
    let rows = agents
        .iter()
        .map(|a| {
            Value::Array(vec![
                Value::Text(a.id.clone()),
                Value::Text(a.label.clone()),
                Value::Int(a.client.code()),
                int(a.created_ms),
                Value::Bool(a.may_list_all),
                Value::Bool(a.paused),
            ])
        })
        .collect();
    keylet_cbor::encode(&Value::Array(vec![Value::Int(LAYOUT), Value::Array(rows)]))
}

/// `None` when the bytes are not this layout (the caller starts empty).
pub fn decode_agents(bytes: &[u8]) -> Option<Vec<AgentRecord>> {
    let Value::Array(top) = keylet_cbor::decode(bytes).ok()? else {
        return None;
    };
    let [Value::Int(LAYOUT), Value::Array(rows)] = top.as_slice() else {
        return None;
    };
    rows.iter()
        .map(|r| {
            let Value::Array(c) = r else { return None };
            let [
                id,
                label,
                Value::Int(client),
                created,
                Value::Bool(all),
                Value::Bool(paused),
            ] = c.as_slice()
            else {
                return None;
            };
            Some(AgentRecord {
                id: text(id)?,
                label: text(label)?,
                client: ClientKind::from_code(*client),
                created_ms: uint(created)?,
                may_list_all: *all,
                paused: *paused,
            })
        })
        .collect()
}

pub fn encode_audit(entries: &[AuditEntry]) -> Vec<u8> {
    let rows = entries
        .iter()
        .map(|e| {
            Value::Array(vec![
                int(e.at_ms),
                Value::Text(e.agent_id.clone()),
                Value::Text(e.agent_label.clone()),
                Value::Int(e.action.code()),
                Value::Text(e.item_id.clone()),
                Value::Text(e.item_title.clone()),
                Value::Text(e.origin.clone()),
                Value::Text(e.detail.clone()),
            ])
        })
        .collect();
    keylet_cbor::encode(&Value::Array(vec![Value::Int(LAYOUT), Value::Array(rows)]))
}

/// `None` when the bytes are not this layout. Unknown actions are skipped (a newer app's entry).
pub fn decode_audit(bytes: &[u8]) -> Option<Vec<AuditEntry>> {
    let Value::Array(top) = keylet_cbor::decode(bytes).ok()? else {
        return None;
    };
    let [Value::Int(LAYOUT), Value::Array(rows)] = top.as_slice() else {
        return None;
    };
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let Value::Array(c) = r else { return None };
        let [
            at,
            aid,
            alabel,
            Value::Int(action),
            iid,
            ititle,
            origin,
            detail,
        ] = c.as_slice()
        else {
            return None;
        };
        let Some(action) = AuditAction::from_code(*action) else {
            continue;
        };
        out.push(AuditEntry {
            at_ms: uint(at)?,
            agent_id: text(aid)?,
            agent_label: text(alabel)?,
            action,
            item_id: text(iid)?,
            item_title: text(ititle)?,
            origin: text(origin)?,
            detail: text(detail)?,
        });
    }
    Some(out)
}

/// Adds `entry` to a newest-first log: entries stay sorted by time (newest first, a stable
/// insert so equal times keep arrival order), older than [`AUDIT_KEEP_MS`] go, and at most
/// [`AUDIT_CAP`] stay.
pub fn append_audit(log: &mut Vec<AuditEntry>, entry: AuditEntry, now_ms: u64) {
    let pos = log
        .iter()
        .position(|e| e.at_ms <= entry.at_ms)
        .unwrap_or(log.len());
    log.insert(pos, entry);
    let cutoff = now_ms.saturating_sub(AUDIT_KEEP_MS);
    log.retain(|e| e.at_ms >= cutoff);
    log.truncate(AUDIT_CAP);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(at: u64, action: AuditAction) -> AuditEntry {
        AuditEntry {
            at_ms: at,
            agent_id: "a".repeat(32),
            agent_label: "Claude Code".into(),
            action,
            item_id: "i".into(),
            item_title: "GitHub".into(),
            origin: "https://github.com".into(),
            detail: String::new(),
        }
    }

    #[test]
    fn agents_round_trip() {
        let a = vec![AgentRecord {
            id: "0".repeat(32),
            label: "Cursor".into(),
            client: ClientKind::Cursor,
            created_ms: 5,
            may_list_all: true,
            paused: false,
        }];
        assert_eq!(decode_agents(&encode_agents(&a)), Some(a));
        assert_eq!(decode_agents(b"junk"), None);
    }

    #[test]
    fn audit_is_newest_first_and_pruned() {
        let mut log = Vec::new();
        let day = 24 * 3600 * 1000;
        let now = 1000 * day;
        append_audit(&mut log, entry(now - 5, AuditAction::Approved), now);
        append_audit(&mut log, entry(now, AuditAction::Filled), now);
        append_audit(&mut log, entry(now - 10, AuditAction::Denied), now);
        // Same time as the newest: goes before it (latest arrival first).
        append_audit(&mut log, entry(now, AuditAction::Revoked), now);
        let actions: Vec<_> = log.iter().map(|e| e.action).collect();
        assert_eq!(
            actions,
            [
                AuditAction::Revoked,
                AuditAction::Filled,
                AuditAction::Approved,
                AuditAction::Denied
            ]
        );
        // 90 days are always kept; 400 days are not.
        append_audit(&mut log, entry(now - 90 * day, AuditAction::ListedAll), now);
        append_audit(&mut log, entry(now - 401 * day, AuditAction::Paused), now);
        assert!(log.iter().any(|e| e.action == AuditAction::ListedAll));
        assert!(!log.iter().any(|e| e.action == AuditAction::Paused));
        assert_eq!(decode_audit(&encode_audit(&log)), Some(log.clone()));
        for i in 0..AUDIT_CAP as u64 + 10 {
            append_audit(&mut log, entry(now + i, AuditAction::Filled), now + i);
        }
        assert_eq!(log.len(), AUDIT_CAP);
        assert_eq!(log[0].at_ms, now + AUDIT_CAP as u64 + 9);
    }
}
