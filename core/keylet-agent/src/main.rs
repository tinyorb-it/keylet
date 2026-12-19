//! keylet-agent: the Keylet Agent Bridge, a stdio MCP server (ADR 0009). An MCP client (Claude
//! Code, Claude Desktop, Cursor) starts it with the agent id that Keylet › Settings › Agents ›
//! Connect wrote into its config; it talks to the running Keylet app over the owner-only local
//! socket. It holds no vault and never sees a secret: the app fills through the browser
//! extension and answers with metadata only.
//!
//! Usage: `keylet-agent --agent <id>`. Logs go to stderr; stdout carries MCP messages only.

#![deny(unsafe_code)]

mod link;
mod mcp;

use std::io::{self, BufReader};
use std::process::ExitCode;

const USAGE: &str = "usage: keylet-agent --agent <id>\n\nThe Keylet Agent Bridge (MCP over stdio). \
Add it to an MCP client from Keylet › Settings › Agents › Connect an agent.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut agent: Option<String> = None;
    let mut target = link::Target::Default;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--agent" => agent = it.next().cloned(),
            "--version" => {
                println!("keylet-agent {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            // DEBUG builds only (tests): talk to a test app on this socket file.
            "--socket" if cfg!(debug_assertions) => {
                if let Some(p) = it.next() {
                    target = link::Target::Path(p.into());
                }
            }
            other => {
                eprintln!("keylet-agent: unknown argument {other:?}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(agent) = agent.filter(|a| a.len() == 32 && a.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        eprintln!(
            "keylet-agent: --agent <id> (32 hex characters, from Keylet › Settings › Agents) is required"
        );
        return ExitCode::from(2);
    };
    let link = link::Link::new(target, agent.to_ascii_lowercase());
    let out = mcp::Out::new(Box::new(io::stdout()));
    mcp::serve(BufReader::new(io::stdin()), out, link);
    ExitCode::SUCCESS
}
