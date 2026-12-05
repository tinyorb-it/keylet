//! CSV exports: Bitwarden, Chrome/Edge/Brave, Firefox and Apple Passwords. Columns are located
//! by header name, never by position.

use crate::entry::{Draft, host_of};
use crate::{Format, ImportError, MAX_ENTRIES, Skipped};
use csv::StringRecord;
use keylet_vault::Login;
use std::collections::HashMap;

type Columns = HashMap<String, usize>;

fn reader(text: &str) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes())
}

fn columns(header: &StringRecord) -> Columns {
    let mut m = Columns::new();
    for (i, h) in header.iter().enumerate() {
        m.entry(h.trim().to_lowercase()).or_insert(i);
    }
    m
}

fn classify(cols: &Columns) -> Option<Format> {
    let has = |names: &[&str]| names.iter().all(|n| cols.contains_key(*n));
    if has(&[
        "type",
        "name",
        "login_uri",
        "login_username",
        "login_password",
    ]) {
        Some(Format::BitwardenCsv)
    } else if has(&["url", "username", "password"])
        && (cols.contains_key("httprealm")
            || cols.contains_key("guid")
            || cols.contains_key("timecreated"))
    {
        Some(Format::FirefoxCsv)
    } else if has(&["title", "url", "username", "password"]) {
        Some(Format::AppleCsv)
    } else if has(&["name", "url", "username", "password"]) {
        Some(Format::ChromeCsv)
    } else {
        None
    }
}

fn read_header(rdr: &mut csv::Reader<&[u8]>) -> Result<(Format, Columns), ImportError> {
    let mut rec = StringRecord::new();
    match rdr.read_record(&mut rec) {
        Ok(true) => {}
        Ok(false) => return Err(ImportError::Unrecognized),
        Err(_) => return Err(ImportError::Malformed("invalid CSV")),
    }
    let cols = columns(&rec);
    classify(&cols)
        .map(|f| (f, cols))
        .ok_or(ImportError::Unrecognized)
}

pub(crate) fn detect(text: &str) -> Result<Format, ImportError> {
    read_header(&mut reader(text)).map(|(f, _)| f)
}

fn col<'a>(rec: &'a StringRecord, cols: &Columns, name: &str) -> &'a str {
    cols.get(name).and_then(|i| rec.get(*i)).unwrap_or("")
}

fn non_neg_ms(s: &str) -> i64 {
    s.trim()
        .parse::<i64>()
        .ok()
        .filter(|n| *n >= 0)
        .unwrap_or(0)
}

fn push_url(d: &mut Draft, url: &str) {
    let url = url.trim();
    if !url.is_empty() {
        d.urls.push(url.to_owned());
    }
}

/// The result of reading one Bitwarden CSV row.
enum Row {
    Login(Box<Draft>),
    Skip,
}

fn bitwarden_row(rec: &StringRecord, cols: &Columns, skipped: &mut Skipped) -> Row {
    match col(rec, cols, "type").trim().to_lowercase().as_str() {
        "login" => {}
        "note" => skipped.notes += 1,
        "card" => skipped.cards += 1,
        "identity" => skipped.identities += 1,
        _ => skipped.other_types += 1,
    }
    if !col(rec, cols, "type").trim().eq_ignore_ascii_case("login") {
        return Row::Skip;
    }
    let mut d = Draft::new(
        col(rec, cols, "name").to_owned(),
        col(rec, cols, "login_username").to_owned(),
        col(rec, cols, "login_password").to_owned(),
    );
    d.notes = col(rec, cols, "notes").to_owned();
    d.totp = Some(col(rec, cols, "login_totp").to_owned());
    let fav = col(rec, cols, "favorite").trim();
    d.favorite = fav == "1" || fav.eq_ignore_ascii_case("true");
    // Several URIs are comma-separated (Bitwarden), or one per line when one of them contains
    // a comma (our export). In a multi-line field, a line is split on commas only when every
    // piece is a full `scheme://` URL, so `https://x.test/a,b` stays whole.
    let field = col(rec, cols, "login_uri");
    if field.contains(['\n', '\r']) {
        for line in field.split(['\n', '\r']) {
            if line.split(',').all(|p| p.contains("://")) {
                line.split(',').for_each(|u| push_url(&mut d, u));
            } else {
                push_url(&mut d, line);
            }
        }
    } else {
        field.split(',').for_each(|u| push_url(&mut d, u));
    }
    for line in col(rec, cols, "fields").lines() {
        if !line.trim().is_empty() {
            d.fields.push(line.to_owned());
        }
    }
    Row::Login(Box::new(d))
}

fn simple_row(format: Format, rec: &StringRecord, cols: &Columns) -> Draft {
    let mut d = Draft::new(
        String::new(),
        col(rec, cols, "username").to_owned(),
        col(rec, cols, "password").to_owned(),
    );
    let url = col(rec, cols, "url");
    push_url(&mut d, url);
    match format {
        Format::ChromeCsv => {
            d.title = col(rec, cols, "name").to_owned();
            d.notes = col(rec, cols, "note").to_owned();
        }
        Format::AppleCsv => {
            d.title = col(rec, cols, "title").to_owned();
            d.notes = col(rec, cols, "notes").to_owned();
            d.totp = Some(col(rec, cols, "otpauth").to_owned());
        }
        _ => {
            // Firefox: the title is the host of the URL (the shared fallback).
            d.title = host_of(url).unwrap_or_default();
            d.created_ms = non_neg_ms(col(rec, cols, "timecreated"));
            d.modified_ms = non_neg_ms(col(rec, cols, "timepasswordchanged"));
        }
    }
    d
}

pub(crate) fn parse(
    text: &str,
    skipped: &mut Skipped,
) -> Result<(Format, Vec<Login>), ImportError> {
    let mut rdr = reader(text);
    let (format, cols) = read_header(&mut rdr)?;
    let mut logins = Vec::new();
    let mut count = 0usize;
    for rec in rdr.records() {
        let rec = rec.map_err(|_| ImportError::Malformed("invalid CSV"))?;
        count += 1;
        if count > MAX_ENTRIES {
            return Err(ImportError::TooLarge);
        }
        let draft = if format == Format::BitwardenCsv {
            match bitwarden_row(&rec, &cols, skipped) {
                Row::Login(d) => *d,
                Row::Skip => continue,
            }
        } else {
            simple_row(format, &rec, &cols)
        };
        logins.extend(draft.finish(skipped));
    }
    Ok((format, logins))
}
