//! Bonjour (mDNS) for pairing: how an iPhone, which may not send or answer a broadcast, and this
//! app find each other (ADR 0003 section 9).
//!
//! It only ever says "a Keylet pairing is open here" or "ask there": the service name, instance
//! name and port are the same for everyone, the host name is random, and nothing about the code, the PC
//! or the vault is in it. What is found is untrusted. It adds an address to send the usual probe to,
//! and only the device that knows the code can answer that and get through the handshake.
//!
//! Any failure here is silent: the broadcast probe works without it.

use mdns_sd::{Error, IfKind, Receiver, ServiceDaemon, ServiceEvent, ServiceInfo, TryRecvError};
use std::net::Ipv4Addr;
use std::time::Duration;

/// The same names as `PairingDiscovery.swift`.
const SERVICE: &str = "_keylet-pair._udp.local.";
const INSTANCE: &str = "Keylet";

/// How many found addresses are kept, so a noisy network can't make us probe without end.
const MAX_HOSTS: usize = 64;

/// How many of them one advertisement may fill, so a false one can't crowd out the real device.
/// A PC with virtual networks has a few.
const MAX_PER_ADVERT: usize = 8;

/// How many events one look handles. The library queues at most 1000.
const MAX_EVENTS: usize = 1000;

/// Where to speak mDNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Net {
    /// The home network, on the port everyone uses.
    Lan,
    /// Tests: this machine only, on another port, so they never reach the network they run on.
    Loopback(u16),
}

/// The mDNS thread. Dropping it says goodbye on the network and ends the thread.
struct Daemon(ServiceDaemon);

impl Daemon {
    fn start(net: Net) -> Option<Self> {
        let port = match net {
            Net::Lan => mdns_sd::MDNS_PORT,
            Net::Loopback(port) => port,
        };
        let d = Self(ServiceDaemon::new_with_port(port).ok()?);
        // Pairing is IPv4, like the broadcast probe.
        match net {
            Net::Lan => {
                d.0.disable_interface(vec![IfKind::IPv6, IfKind::LoopbackV4])
                    .ok()?;
            }
            Net::Loopback(_) => {
                d.0.disable_interface(IfKind::All).ok()?;
                d.0.enable_interface(IfKind::LoopbackV4).ok()?;
            }
        }
        Some(d)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // The command queue can be full for a moment.
        for _ in 0..50 {
            match self.0.shutdown() {
                Err(Error::Again) => std::thread::sleep(Duration::from_millis(10)),
                _ => return,
            }
        }
    }
}

/// Sponsor side: says that a pairing is open, until dropped.
pub struct Advert {
    _daemon: Daemon,
}

impl Advert {
    /// `port`: the UDP port that answers probes.
    pub fn start(net: Net, port: u16) -> Option<Self> {
        // Not this PC's name, which would tell the whole network whose it is.
        let id = keylet_crypto::random_bytes::<8>().ok()?;
        let host: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let info = ServiceInfo::new(
            SERVICE,
            INSTANCE,
            &format!("keylet-{host}.local."),
            "",
            port,
            None::<std::collections::HashMap<String, String>>,
        )
        .ok()?
        .enable_addr_auto();
        let daemon = Daemon::start(net)?;
        daemon.0.register(info).ok()?;
        Some(Self { _daemon: daemon })
    }
}

/// Joiner side: collects the addresses of devices with an open pairing, until dropped.
pub struct Browse {
    events: Receiver<ServiceEvent>,
    hosts: Vec<Ipv4Addr>,
    daemon: Daemon,
}

impl Browse {
    pub fn start(net: Net) -> Option<Self> {
        let daemon = Daemon::start(net)?;
        let events = daemon.0.browse(SERVICE).ok()?;
        Some(Self {
            events,
            hosts: Vec::new(),
            daemon,
        })
    }

    /// The addresses found so far. Never blocks.
    pub fn hosts(&mut self) -> &[Ipv4Addr] {
        for _ in 0..MAX_EVENTS {
            match self.events.try_recv() {
                // An advertisement that ends keeps its address here: every device uses the same
                // instance name, so the goodbye doesn't say whose it was. It costs a few packets.
                Ok(ServiceEvent::ServiceResolved(found)) => {
                    add_advert(&mut self.hosts, found.get_addresses_v4());
                }
                Ok(_) => {}
                Err(TryRecvError::Empty) => break,
                // The library drops a listener that fell behind, which a flood can cause.
                Err(TryRecvError::Disconnected) => {
                    if let Ok(events) = self.daemon.0.browse(SERVICE) {
                        self.events = events;
                    }
                    break;
                }
            }
        }
        &self.hosts
    }
}

/// Keeps a few of the addresses one advertisement names.
fn add_advert(hosts: &mut Vec<Ipv4Addr>, ips: impl IntoIterator<Item = Ipv4Addr>) {
    let room = hosts.len() + MAX_PER_ADVERT;
    for ip in ips {
        if hosts.len() < room {
            add_host(hosts, ip);
        }
    }
}

/// Keeps an address if it can be a device at home: anyone on the network can advertise anything,
/// and must not be able to point our probes at the internet.
fn add_host(hosts: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    let at_home = ip.is_private() || ip.is_link_local() || ip.is_loopback();
    if at_home && hosts.len() < MAX_HOSTS && !hosts.contains(&ip) {
        hosts.push(ip);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Instant;

    /// A free port of this test's own.
    pub(crate) fn test_net() -> Net {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        Net::Loopback(sock.local_addr().unwrap().port())
    }

    #[test]
    fn only_a_few_home_addresses_are_kept() {
        let mut hosts = Vec::new();
        for ip in [
            [8, 8, 8, 8],
            [100, 64, 0, 1],
            [224, 0, 0, 251],
            [255, 255, 255, 255],
            [0, 0, 0, 0],
        ] {
            add_host(&mut hosts, ip.into());
        }
        assert!(hosts.is_empty(), "{hosts:?}");
        for n in 0..100 {
            add_host(&mut hosts, [192, 168, 1, n].into());
            add_host(&mut hosts, [192, 168, 1, n].into());
        }
        assert_eq!(hosts.len(), MAX_HOSTS);
        assert_eq!(hosts[1], Ipv4Addr::new(192, 168, 1, 1), "no doubles");
    }

    #[test]
    fn one_advert_cannot_crowd_out_the_next() {
        let mut hosts = Vec::new();
        add_advert(&mut hosts, (0..=255).map(|n| [10, 0, 0, n].into()));
        assert_eq!(hosts.len(), MAX_PER_ADVERT);
        let real = Ipv4Addr::new(192, 168, 1, 7);
        add_advert(&mut hosts, [real]);
        assert!(hosts.contains(&real));
    }

    /// A listener the library dropped is replaced, and the device is still found.
    #[test]
    fn browsing_starts_again_after_it_was_dropped() {
        let net = test_net();
        let mut browse = Browse::start(net).unwrap();
        browse.daemon.0.stop_browse(SERVICE).unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while !browse.events.is_disconnected() {
            assert!(Instant::now() < end, "dropped");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _advert = Advert::start(net, 4711).unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while browse.hosts().is_empty() {
            assert!(Instant::now() < end, "found after the restart");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Someone else on the network, looking at what is advertised there.
    pub(crate) struct Watcher {
        events: Receiver<ServiceEvent>,
        _daemon: Daemon,
    }

    impl Watcher {
        pub(crate) fn new(net: Net) -> Self {
            let daemon = Daemon::start(net).unwrap();
            let events = daemon.0.browse(SERVICE).unwrap();
            Self {
                events,
                _daemon: daemon,
            }
        }

        fn next(&self, what: impl Fn(&ServiceEvent) -> bool) -> ServiceEvent {
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                let event = self.events.recv_deadline(end).expect("the event comes");
                if what(&event) {
                    return event;
                }
            }
        }

        pub(crate) fn wait_found(&self) -> Box<mdns_sd::ResolvedService> {
            match self.next(|e| matches!(e, ServiceEvent::ServiceResolved(_))) {
                ServiceEvent::ServiceResolved(found) => found,
                _ => unreachable!(),
            }
        }

        pub(crate) fn wait_gone(&self) {
            self.next(|e| matches!(e, ServiceEvent::ServiceRemoved(..)));
        }
    }

    /// What is on the network while a pairing is open, and that it is taken back afterwards.
    #[test]
    fn an_advert_says_nothing_personal_and_ends_when_dropped() {
        let net = test_net();
        let advert = Advert::start(net, 4711).unwrap();
        let watcher = Watcher::new(net);
        let found = watcher.wait_found();
        assert_eq!(found.get_fullname(), "Keylet._keylet-pair._udp.local.");
        assert_eq!(found.get_port(), 4711);
        assert_eq!(found.get_properties().iter().count(), 0, "no TXT");
        let host = found.get_hostname();
        let id = host.strip_prefix("keylet-").unwrap();
        let id = id.strip_suffix(".local.").unwrap();
        assert!(id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        drop(advert);
        watcher.wait_gone();
    }
}
