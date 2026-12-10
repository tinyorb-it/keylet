//! Envelope kind 0x09 and the mailbox reader id (ADR 0003 §14).

use hmac::{Hmac, Mac, digest::KeyInit};
use keylet_crypto::{Kind, Mbt, VaultKey, mailbox_reader_id, open, peek_header, seal};
use sha2::Sha256;

#[test]
fn mailbox_segment_kind_round_trips() {
    let key = VaultKey::from_bytes([3; 32]);
    let e = seal(Kind::MailboxSegment, &key, 5, b"hello", b"ctx").unwrap();
    assert_eq!(e[3], 0x09);
    assert_eq!(peek_header(&e).unwrap(), (Kind::MailboxSegment, 5));
    assert_eq!(
        &*open(Kind::MailboxSegment, &key, 5, &e, b"ctx").unwrap(),
        b"hello"
    );
}

#[test]
fn reader_id_is_the_documented_hmac() {
    let mbt = Mbt::from_bytes([9; 32]);
    let dev = [4u8; 16];
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[9; 32]).unwrap();
    mac.update(b"keylet/v1/mb-reader");
    mac.update(&dev);
    let full = mac.finalize().into_bytes();
    assert_eq!(mailbox_reader_id(&mbt, &dev)[..], full[..16]);
    assert_ne!(
        mailbox_reader_id(&mbt, &dev),
        mailbox_reader_id(&mbt, &[5; 16])
    );
    assert_ne!(
        mailbox_reader_id(&mbt, &dev),
        mailbox_reader_id(&Mbt::from_bytes([8; 32]), &dev)
    );
}
