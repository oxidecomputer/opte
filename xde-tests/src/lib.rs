// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Copyright 2026 Oxide Computer Company

use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use opte_ioctl::OpteHdl;
use opte_test_utils::Emit;
use opte_test_utils::Ethernet;
use opte_test_utils::Ethertype;
use opte_test_utils::GENEVE_PORT;
use opte_test_utils::Geneve;
use opte_test_utils::HeaderLen;
use opte_test_utils::IngotIpProto;
use opte_test_utils::Ipv4;
use opte_test_utils::Ipv6;
use opte_test_utils::Udp;
use oxide_vpc::api::AddFwRuleReq;
use oxide_vpc::api::AddRouterEntryReq;
use oxide_vpc::api::Address;
use oxide_vpc::api::ClearMcast2PhysReq;
use oxide_vpc::api::ClearMcastForwardingReq;
use oxide_vpc::api::DhcpCfg;
use oxide_vpc::api::Direction;
use oxide_vpc::api::ExternalIpCfg;
use oxide_vpc::api::Filters;
use oxide_vpc::api::FirewallAction;
use oxide_vpc::api::FirewallRule;
use oxide_vpc::api::IpAddr;
use oxide_vpc::api::IpCfg;
use oxide_vpc::api::IpCidr;
use oxide_vpc::api::Ipv4Addr;
use oxide_vpc::api::Ipv4Cfg;
use oxide_vpc::api::Ipv4Cidr;
use oxide_vpc::api::Ipv4PrefixLen;
use oxide_vpc::api::Ipv6Addr;
use oxide_vpc::api::Ipv6Cfg;
use oxide_vpc::api::Ipv6Cidr;
use oxide_vpc::api::Ipv6PrefixLen;
use oxide_vpc::api::MacAddr;
use oxide_vpc::api::McastForwardingNextHop;
use oxide_vpc::api::McastSubscribeReq;
use oxide_vpc::api::McastUnsubscribeReq;
use oxide_vpc::api::MulticastUnderlay;
use oxide_vpc::api::PhysNet;
use oxide_vpc::api::Ports;
use oxide_vpc::api::RouterClass;
use oxide_vpc::api::RouterTarget;
use oxide_vpc::api::SNat4Cfg;
use oxide_vpc::api::SNat6Cfg;
use oxide_vpc::api::SetMcast2PhysReq;
use oxide_vpc::api::SetMcastForwardingReq;
use oxide_vpc::api::SetVirt2PhysReq;
use oxide_vpc::api::SourceFilter;
use oxide_vpc::api::Vni;
use oxide_vpc::api::VpcCfg;
use rand::RngExt;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::num::NonZeroU32;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use std::time::Instant;
use zone::Zlogin;
pub use ztest::*;

/// VPC VNI for test ports, distinct from the multicast VNI so that
/// port-keyed and multicast-keyed code paths are exercised separately.
pub const TEST_VPC_VNI: u32 = 1000;

/// Ensure a zone with the given name is not present.
///
/// Best-effort: attempt halt and uninstall, then poll until the zone
/// disappears from `zoneadm list -cv` (bounded timeout).
fn ensure_zone_absent(name: &str) -> Result<()> {
    // Try to halt if running; ignore failures and suppress stderr
    let _ = Command::new("pfexec")
        .arg("zoneadm")
        .args(["-z", name, "halt"])
        .stderr(Stdio::null())
        .status();

    // Try to uninstall; ignore failures and suppress stderr
    let _ = Command::new("pfexec")
        .arg("zoneadm")
        .args(["-z", name, "uninstall", "-F"])
        .stderr(Stdio::null())
        .status();

    // Poll for disappearance up to 10 seconds
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = Command::new("pfexec")
            .arg("zoneadm")
            .args(["list", "-cv"])
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !stdout.contains(name) {
            break;
        }
        if Instant::now() >= deadline {
            bail!(
                "zone '{name}' still present after uninstall attempts; stdout: {stdout}"
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Ok(())
}

/// Poll until a condition is met or timeout expires.
fn poll_until<F>(condition: F, timeout: Duration, what: &str) -> Result<()>
where
    F: Fn() -> bool,
{
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() > deadline {
            bail!("timed out waiting for {what}");
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// The IPv4 overlay network used in all tests.
pub const OVERLAY_NET: &str = "10.0.0.0/24";
/// The IPv4 overlay OPTE gateway used in all tests.
pub const OVERLAY_GW: &str = "10.0.0.254";
/// The IPv6 overlay network used in all tests.
pub const OVERLAY_NET_V6: &str = "fd00::/64";
/// The IPv6 overlay OPTE gateway used in all tests.
pub const OVERLAY_GW_V6: &str = "fd00::254";

/// Snoop timeout when expecting to capture packets (5 seconds).
pub const SNOOP_TIMEOUT_EXPECT_PACKET: Duration = Duration::from_secs(5);
/// Snoop timeout when expecting no packets (2 seconds).
pub const SNOOP_TIMEOUT_EXPECT_NONE: Duration = Duration::from_secs(2);
/// Timeout for snoop to report that it has bound to the capture device
/// (5 seconds).
pub const SNOOP_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Standard UDP port used for multicast tests.
pub const MCAST_TEST_PORT: u16 = 9999;

/// IPv4 multicast address range (224.0.0.0/4).
/// Used for firewall rules and route configuration in multicast tests.
pub const IPV4_MULTICAST_CIDR: &str = "224.0.0.0/4";

/// IPv6 admin-local multicast scope (ff04::/16).
/// Used for underlay multicast addresses and route configuration.
pub const IPV6_ADMIN_LOCAL_MULTICAST_CIDR: &str = "ff04::/16";

/// Geneve encapsulation filter for snoop captures.
/// Matches IPv6 UDP packets on Geneve port 6081 for underlay traffic.
pub const GENEVE_UNDERLAY_FILTER: &str = "ip6 and udp port 6081";

/// Underlay device name used in single-sled test topology.
/// The simnet pair creates a loopback underlay for multicast tests.
pub const UNDERLAY_TEST_DEVICE: &str = "xde_test_sim1";

/// Underlay device used to inject raw frames into the receive path.
///
/// A frame written here (the simnet `end_a`) is received on its peer
/// [`UNDERLAY_TEST_DEVICE`] (`end_b`), rises through `xde_test_vnic1`'s MAC
/// client, and reaches XDE's `xde_rx` callback.
pub const UNDERLAY_INJECT_DEVICE: &str = "xde_test_sim0";

const UNDERLAY_RX_VNIC: &str = "xde_test_vnic1";

/// Service access point is bound on the raw injection stream purely to reach
/// DLPI's `DL_IDLE` state, a precondition of `dlpi_send`. For ethernet the
/// service access point is the ethertype. In `DLPI_RAW` it plays no role in
/// building the frame, so this is an unused experimental ethertype chosen to
/// avoid demuxing real inbound traffic back into the stream.
const INJECT_SAP: u32 = 0x4000;

/// This is a wrapper around the ztest::Zone object that encapsulates common
/// logic needed for running the OPTE tests zones used in this test suite.
pub struct OpteZone {
    pub zone: Zone,
}

impl OpteZone {
    /// Create a new zone with the given name, underlying zfs instance and set
    /// of interfaces. In illumos parlance, the interfaces are data link
    /// devices.
    fn new(name: &str, zfs: &Zfs, ifx: &[&str], brand: &str) -> Result<Self> {
        // Ensure any prior zone with this name is fully removed before creating
        // a new one, to avoid flakes from leftover state.
        let _ = ensure_zone_absent(name);
        let zone = Zone::new(name, brand, zfs, ifx, &[])?;
        Ok(Self { zone })
    }

    /// Wait for the SMF repository to be available in the zone.
    /// This must be called before `wait_for_network` to avoid failures
    /// when the zone is still booting.
    fn wait_for_smf(&self) -> Result<()> {
        poll_until(
            || self.zone.zexec("svcs -a").map(|_| true).unwrap_or(false),
            Duration::from_secs(60),
            "SMF repository",
        )
    }

    /// Add the on-link host route to the overlay gateway via `addr`.
    ///
    /// The DHCP client may already have installed this route from the
    /// classless static routes option (121) that OPTE's DHCP server sends, in
    /// which case `route add` fails with "entry exists".
    fn add_gateway_route(&self, addr: Ipv4Addr) -> Result<()> {
        let cmd = format!("route add -iface {OVERLAY_GW} {addr}");
        match self.zone.zexec(&cmd) {
            Ok(_) => Ok(()),
            // Already installed by dhcpagent from option 121.
            Err(e) if e.to_string().contains("entry exists") => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Wait for the network to come up, then set up the IPv4 overlay network.
    fn setup(&self, devname: &str, addr: Ipv4Addr) -> Result<()> {
        self.wait_for_smf()?;
        self.zone.wait_for_network()?;
        // Configure IPv4 via DHCP
        self.zone
            .zexec(&format!("ipadm create-addr -t -T dhcp {devname}/test"))?;
        self.add_gateway_route(addr)?;
        self.zone.zexec(&format!("route add {OVERLAY_NET} {OVERLAY_GW}"))?;
        // Add multicast route so multicast traffic goes through the OPTE gateway
        self.zone.zexec(&format!("route add 224.0.0.0/4 {OVERLAY_GW}"))?;
        Ok(())
    }

    /// Wait for the network to come up, then set up dual-stack (IPv4 + IPv6)
    /// overlay network.
    fn setup_dualstack(
        &self,
        devname: &str,
        ipv4_addr: Ipv4Addr,
        ipv6_addr: Ipv6Addr,
    ) -> Result<()> {
        self.wait_for_smf()?;
        self.zone.wait_for_network()?;
        // Configure IPv4 via DHCP (OPTE provides DHCP server via hairpin)
        self.zone
            .zexec(&format!("ipadm create-addr -t -T dhcp {devname}/testv4"))?;
        self.add_gateway_route(ipv4_addr)?;
        self.zone.zexec(&format!("route add {OVERLAY_NET} {OVERLAY_GW}"))?;

        // Configure IPv6 via DHCPv6 with stateful mode.
        // DHCPv6 checksum correctness is validated in the integration tests;
        // here we just need the address assigned for multicast tests.
        self.zone.zexec(&format!(
            "ipadm create-addr -t -T addrconf -p stateful=yes,stateless=no {devname}/testv6"
        ))?;
        // Wait for DHCPv6 to complete (addrconf is async)
        let zone = &self.zone;
        let addr_str = ipv6_addr.to_string();
        poll_until(
            || {
                zone.zexec("ipadm show-addr -o addr,state")
                    .map(|out| out.contains(&addr_str))
                    .unwrap_or(false)
            },
            Duration::from_secs(30),
            &format!("DHCPv6 address {ipv6_addr}"),
        )?;
        self.zone.zexec(&format!(
            "route add -inet6 -iface {OVERLAY_GW_V6} {ipv6_addr}"
        ))?;
        self.zone.zexec(&format!(
            "route add -inet6 {OVERLAY_NET_V6} {OVERLAY_GW_V6}"
        ))?;
        // Add multicast routes so multicast traffic goes through the OPTE gateway
        self.zone.zexec(&format!("route add 224.0.0.0/4 {OVERLAY_GW}"))?;
        self.zone
            .zexec(&format!("route add -inet6 ff04::/16 {OVERLAY_GW_V6}"))?;
        Ok(())
    }

    /// Send a single UDP packet (IPv4) from this zone using netcat.
    /// Pins the source address with `-s` for deterministic egress selection.
    pub fn send_udp_v4(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &str,
    ) -> Result<()> {
        let cmd = format!(
            "echo '{payload}' | nc -u -s {src_ip} -w1 {dst_ip} {dst_port}"
        );
        self.zone.zexec(&cmd)?;
        Ok(())
    }

    /// Send a single UDP packet (IPv6) from this zone using netcat.
    /// Uses `-s` with the IPv6 source for deterministic egress.
    /// Avoids `-6` for illumos netcat compatibility (destination selects family).
    pub fn send_udp_v6(
        &self,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        port: u16,
        payload: &str,
    ) -> Result<()> {
        let cmd =
            format!("echo '{payload}' | nc -u -s {src_ip} -w1 {dst_ip} {port}");
        self.zone.zexec(&cmd)?;
        Ok(())
    }
}

/// This is a wrapper around an OPTE port configuration. It provides a number of
/// methods to streamline test-suite-specific OPTE configuration. It also
/// deletes itself from the underlying OPTE kernel module state when dropped.
pub struct OptePort {
    name: String,
    cfg: VpcCfg,
    mcast_subscriptions: RefCell<Vec<IpAddr>>,
}

impl OptePort {
    /// Create a new OPTE port with the provided `name`. The `private_ip` and
    /// `guest_mac` parameters represent the ip/mac combo in a VM instance. The
    /// `phys_ip` is the underlay address this port will use for sourcing
    /// encapsulated traffic.
    pub fn new(
        name: &str,
        private_ip: &str,
        guest_mac: &str,
        phys_ip: &str,
        mtu: Option<NonZeroU32>,
    ) -> Result<Self> {
        let cfg = VpcCfg {
            ip_cfg: IpCfg::Ipv4(Ipv4Cfg {
                vpc_subnet: OVERLAY_NET.parse().unwrap(),
                private_ip: private_ip.parse().unwrap(),
                gateway_ip: OVERLAY_GW.parse().unwrap(),
                external_ips: ExternalIpCfg {
                    snat: Some(SNat4Cfg {
                        external_ip: "1.2.3.4".parse().unwrap(),
                        ports: 1000..=2000,
                    }),
                    ephemeral_ip: None,
                    floating_ips: vec![],
                },
                attached_subnets: BTreeMap::default(),
                transit_ips: BTreeMap::default(),
            }),
            guest_mac: guest_mac.parse().unwrap(),
            gateway_mac: "a8:40:25:00:00:01".parse().unwrap(),
            vni: Vni::new(TEST_VPC_VNI).unwrap(),
            phys_ip: phys_ip.parse().unwrap(),
            dhcp: DhcpCfg::default(),
        };
        let adm = OpteHdl::open()?;
        adm.create_xde(name, cfg.clone(), mtu.map(NonZeroU32::get))?;
        Ok(OptePort {
            name: name.into(),
            cfg,
            mcast_subscriptions: RefCell::new(Vec::new()),
        })
    }

    /// Create a new OPTE port with dual-stack (IPv4 + IPv6) support.
    pub fn new_dualstack(
        name: &str,
        private_ip_v4: &str,
        private_ip_v6: &str,
        guest_mac: &str,
        phys_ip: &str,
        mtu: Option<NonZeroU32>,
    ) -> Result<Self> {
        let cfg = VpcCfg {
            ip_cfg: IpCfg::DualStack {
                ipv4: Ipv4Cfg {
                    vpc_subnet: OVERLAY_NET.parse().unwrap(),
                    private_ip: private_ip_v4.parse().unwrap(),
                    gateway_ip: OVERLAY_GW.parse().unwrap(),
                    external_ips: ExternalIpCfg {
                        snat: Some(SNat4Cfg {
                            external_ip: "1.2.3.4".parse().unwrap(),
                            ports: 1000..=2000,
                        }),
                        ephemeral_ip: None,
                        floating_ips: vec![],
                    },
                    attached_subnets: BTreeMap::default(),
                    transit_ips: BTreeMap::default(),
                },
                ipv6: Ipv6Cfg {
                    vpc_subnet: OVERLAY_NET_V6.parse().unwrap(),
                    private_ip: private_ip_v6.parse().unwrap(),
                    gateway_ip: OVERLAY_GW_V6.parse().unwrap(),
                    external_ips: ExternalIpCfg {
                        snat: Some(SNat6Cfg {
                            external_ip: "2001:db8::1".parse().unwrap(),
                            ports: 4097..=8192,
                        }),
                        ephemeral_ip: None,
                        floating_ips: vec![],
                    },
                    attached_subnets: BTreeMap::default(),
                    transit_ips: BTreeMap::default(),
                },
            },
            guest_mac: guest_mac.parse().unwrap(),
            gateway_mac: "a8:40:25:00:00:01".parse().unwrap(),
            vni: Vni::new(TEST_VPC_VNI).unwrap(),
            phys_ip: phys_ip.parse().unwrap(),
            dhcp: DhcpCfg::default(),
        };
        let adm = OpteHdl::open()?;
        adm.create_xde(name, cfg.clone(), mtu.map(NonZeroU32::get))?;
        Ok(OptePort {
            name: name.into(),
            cfg,
            mcast_subscriptions: RefCell::new(Vec::new()),
        })
    }

    /// Add an overlay routing entry to this port.
    pub fn add_router_entry(&self, dest: &str) -> Result<()> {
        let adm = OpteHdl::open()?;
        adm.add_router_entry(&AddRouterEntryReq {
            port_name: self.name.clone(),
            dest: match dest.parse::<IpAddr>().unwrap() {
                IpAddr::Ip4(ip) => {
                    IpCidr::Ip4(Ipv4Cidr::new(ip, Ipv4PrefixLen::NETMASK_ALL))
                }
                IpAddr::Ip6(ip) => {
                    IpCidr::Ip6(Ipv6Cidr::new(ip, Ipv6PrefixLen::NETMASK_ALL))
                }
            },
            target: RouterTarget::Ip(dest.parse().unwrap()),
            class: RouterClass::System,
        })?;
        Ok(())
    }

    /// Allow all traffic through the overlay firewall.
    pub fn fw_allow_all(&self) -> Result<()> {
        let adm = OpteHdl::open()?;
        let mut filters = Filters::new();
        filters.set_hosts(Address::Any);
        filters.set_ports(Ports::Any);
        adm.add_firewall_rule(&AddFwRuleReq {
            port_name: self.name.clone(),
            rule: FirewallRule {
                direction: Direction::In,
                action: FirewallAction::Allow,
                priority: 0,
                filters,
            },
        })?;

        Ok(())
    }

    /// Return the guest mac as an array of bytes.
    pub fn mac(&self) -> [u8; 6] {
        self.cfg.guest_mac.bytes()
    }

    /// Return the guest IPv4 address.
    pub fn ip(&self) -> Ipv4Addr {
        match &self.cfg.ip_cfg {
            IpCfg::Ipv4(cfg) => cfg.private_ip,
            IpCfg::DualStack { ipv4, .. } => ipv4.private_ip,
            _ => panic!("expected ipv4 or dualstack guest"),
        }
    }

    /// Return the guest IPv6 address (for dual-stack ports).
    pub fn ipv6(&self) -> Option<Ipv6Addr> {
        match &self.cfg.ip_cfg {
            IpCfg::DualStack { ipv6, .. } => Some(ipv6.private_ip),
            _ => None,
        }
    }

    /// Return the source underlay address.
    pub fn underlay_ip(&self) -> std::net::Ipv6Addr {
        self.cfg.phys_ip.into()
    }

    /// Return the port's VPC VNI.
    pub fn vni(&self) -> Vni {
        self.cfg.vni
    }

    /// Return the port name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Subscribe this port to a multicast group (accepting any source).
    /// Automatically tracks the subscription for cleanup on drop.
    pub fn subscribe_multicast(&self, group: IpAddr) -> Result<()> {
        self.subscribe_multicast_filtered(group, SourceFilter::default())
    }

    /// Subscribe this port to a multicast group with source filtering.
    /// Automatically tracks the subscription for cleanup on drop.
    pub fn subscribe_multicast_filtered(
        &self,
        group: IpAddr,
        filter: SourceFilter,
    ) -> Result<()> {
        let adm = OpteHdl::open()?;
        adm.mcast_subscribe(&McastSubscribeReq {
            port_name: self.name.clone(),
            group,
            filter,
        })?;
        self.mcast_subscriptions.borrow_mut().push(group);
        Ok(())
    }

    /// Unsubscribe this port from a multicast group.
    pub fn unsubscribe_multicast(&self, group: IpAddr) -> Result<()> {
        let adm = OpteHdl::open()?;
        adm.mcast_unsubscribe(&McastUnsubscribeReq {
            port_name: self.name.clone(),
            group,
        })?;
        self.mcast_subscriptions.borrow_mut().retain(|g| *g != group);
        Ok(())
    }
}

impl Drop for OptePort {
    /// When this port is dropped, remove it from the underlying xde device.
    fn drop(&mut self) {
        let adm = match OpteHdl::open() {
            Ok(adm) => adm,
            Err(e) => {
                eprintln!("failed to open xde device on drop: {e}");
                return;
            }
        };

        // Clean up multicast subscriptions
        // Note: unsubscribe is now idempotent with respect to M2P mappings,
        // so we only need to handle actual errors (e.g., port doesn't exist)
        let subscriptions = self.mcast_subscriptions.borrow().clone();
        for group in subscriptions {
            if let Err(e) = adm.mcast_unsubscribe(&McastUnsubscribeReq {
                port_name: self.name.clone(),
                group,
            }) {
                let name = &self.name;
                eprintln!(
                    "failed to unsubscribe {name} from multicast group {group}: {e}"
                );
            }
        }

        if let Err(e) = adm.delete_xde(&self.name) {
            eprintln!("failed to delete xde on drop: {e}");
        }
    }
}

/// Resource handle for an xde device. Provides convenience methods for setting
/// up global OPTE properties.
///
/// When dropped, this clears the underlay configuration to release references
/// to simnet/vnic devices, allowing their cleanup to proceed. The driver itself
/// remains loaded for local development ergonomics.
///
/// Full teardown (including driver removal via `pfexec rem_drv xde`) should be
/// performed explicitly in a test script.
pub struct Xde {}

impl Xde {
    /// Set the underlay data links that all OPTE ports will use.
    fn set_xde_underlay(dev0: &str, dev1: &str) -> Result<()> {
        let adm = OpteHdl::open()?;
        adm.set_xde_underlay(dev0, dev1)?;
        Ok(())
    }

    /// Set the virtual to physical port mappings that all OPTE ports will use.
    fn set_v2p(vip: &str, ether: &str, ip: &str) -> Result<()> {
        let adm = OpteHdl::open()?;
        adm.set_v2p(&SetVirt2PhysReq {
            vip: vip.parse().unwrap(),
            phys: PhysNet {
                ether: ether.parse().unwrap(),
                ip: ip.parse().unwrap(),
                vni: Vni::new(TEST_VPC_VNI).unwrap(),
            },
        })?;
        Ok(())
    }
}
impl Drop for Xde {
    fn drop(&mut self) {
        // Clear underlay to release references to simnet/vnic devices,
        // allowing their cleanup to proceed. Driver remains loaded.
        if let Ok(adm) = OpteHdl::open()
            && let Err(e) = adm.clear_xde_underlay()
        {
            eprintln!("failed to clear xde underlay: {e}");
        }
    }
}

/// Helper to run `snoop` and ensure it doesn't outlive the test.
///
/// This avoids leaked `snoop` processes pinning DLPI devices (causing EBUSY)
/// when tests time out.
pub struct SnoopGuard {
    child: Option<Child>,
}

impl SnoopGuard {
    /// Start a `snoop` capture on `dev_name` with the provided packet `filter`.
    /// Filter syntax matches snoop conventions (e.g., "udp and port 5353").
    /// Captures a single packet (`-c 1`) and dumps hex output (`-x0`).
    /// Uses `-r` to disable name resolution for deterministic numeric output.
    pub fn start(dev_name: &str, filter: &str) -> anyhow::Result<Self> {
        Self::start_with_count(dev_name, filter, 1)
    }

    /// Start a `snoop` capture with a specific packet count.
    /// Useful for tests that need to capture multiple packets (e.g., multi-next-hop fanout).
    ///
    /// We block until snoop announces "Using device" on stderr, which it emits
    /// once the capture stream is bound. Returning before that point races
    /// the capture against the test's first send, dropping the packet.
    ///
    /// # Errors
    ///
    /// Returns an error if snoop exits or fails to bind within
    /// [`SNOOP_READY_TIMEOUT`].
    pub fn start_with_count(
        dev_name: &str,
        filter: &str,
        count: u32,
    ) -> anyhow::Result<Self> {
        let mut child = Command::new("pfexec")
            .args([
                "snoop",
                "-r",
                "-d",
                dev_name,
                "-c",
                &count.to_string(),
                "-P",
                "-x0",
                filter,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        // Forward stderr lines over a channel so the readiness wait is
        // bounded. The thread keeps draining after readiness; dropping the
        // pipe instead could kill snoop with SIGPIPE on a later write.
        let stderr = child.stderr.take().expect("stderr is piped");
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stderr);
            let mut line = String::new();
            while let Ok(n) =
                std::io::BufRead::read_line(&mut reader, &mut line)
            {
                if n == 0 {
                    break;
                }
                let _ = tx.send(std::mem::take(&mut line));
            }
        });

        let deadline = Instant::now() + SNOOP_READY_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok(line) if line.contains("Using device") => break,
                Ok(_) => continue,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("snoop failed to bind to {dev_name}: {e}");
                }
            }
        }

        Ok(Self { child: Some(child) })
    }

    /// Wait for completion with a timeout. Returns stdout if successful.
    pub fn wait_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> anyhow::Result<std::process::Output> {
        let deadline = Instant::now() + timeout;

        loop {
            let child = self.child.as_mut().expect("child already taken");
            match child.try_wait()? {
                Some(_status) => {
                    // Child exited; collect output.
                    let child = self.child.take().expect("child already taken");
                    return Ok(child.wait_with_output()?);
                }
                None => {
                    if Instant::now() >= deadline {
                        // Timed out; kill snoop so it doesn't hold interfaces open.
                        let _ = child.kill();
                        let _ = child.wait();
                        bail!("snoop capture timed out");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    /// Assert that no packets are captured within the expected timeout.
    ///
    /// If packets are captured, this panics with a descriptive message including
    /// the provided context and the snoop output. This is the preferred pattern
    /// for negative assertions (verifying that traffic is not flowing).
    ///
    /// # Example
    /// ```ignore
    /// let mut snoop = SnoopGuard::start("xde_test_sim1", "udp port 9999")?;
    /// // ... perform operations that should NOT generate traffic ...
    /// snoop.assert_no_packet("on unsubscribed node B");
    /// ```
    pub fn assert_no_packet(&mut self, context: &str) {
        if let Ok(out) = self.wait_with_timeout(SNOOP_TIMEOUT_EXPECT_NONE) {
            let stdout = String::from_utf8_lossy(&out.stdout);
            panic!("Expected no packet {context}; got:\n{stdout}");
        }
    }

    /// Assert that packets are captured within the expected timeout.
    ///
    /// If no packets are captured (timeout), this panics with a descriptive message
    /// including the provided context. Returns the snoop output for further processing
    /// (e.g., Geneve packet parsing). This is the preferred pattern for positive
    /// assertions (typically verifying that traffic is flowing).
    ///
    /// # Example
    /// ```ignore
    /// let mut snoop = SnoopGuard::start("xde_test_sim1", "udp port 9999")?;
    /// // ... perform operations that should generate traffic ...
    /// let output = snoop.assert_packet("on subscribed node B");
    /// // Further process output if needed (e.g., parse Geneve headers)
    /// ```
    pub fn assert_packet(&mut self, context: &str) -> std::process::Output {
        match self.wait_with_timeout(SNOOP_TIMEOUT_EXPECT_PACKET) {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if !output.status.success() || stdout.is_empty() {
                    panic!(
                        "Expected packet {context}, but snoop failed or captured no packets:\n{stdout}"
                    );
                }
                output
            }
            Err(e) => {
                panic!("Expected packet {context}, but timed out: {e}");
            }
        }
    }
}

impl Drop for SnoopGuard {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child
            && let Ok(None) = child.try_wait()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Ensure the host has an IPv6 multicast route for admin-local scope
/// (ff04::/16) pointing to the provided interface. This helps the underlay
/// forwarding tests route multicast packets deterministically.
///
/// Returns Ok even if the route already exists or if the command fails at
/// runtime; logs a warning on non-successful route add attempts.
pub fn ensure_underlay_admin_scoped_route_v6(interface: &str) -> Result<()> {
    let out = std::process::Command::new("pfexec")
        .args(["route", "add", "-inet6", "ff04::/16", "-iface", interface])
        .output()?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        // Treat "File exists" as benign; otherwise, just warn and continue.
        if !stderr.to_lowercase().contains("file exists") {
            eprintln!(
                "Warning: failed to add IPv6 multicast route ff04::/16 on {interface}: {stderr}"
            );
        }
    }
    Ok(())
}

/// Inject a raw Geneve-over-IPv6 multicast frame onto the underlay receive path.
///
/// Builds the full wire frame for an IPv4 multicast datagram tunnelled in
/// Geneve and writes it to [`UNDERLAY_INJECT_DEVICE`] in DLPI raw mode, so it
/// arrives at XDE's `xde_rx` callback exactly as a frame from a remote sled
/// would. This exercises `handle_mcast_rx` in isolation: no Tx processing and
/// thus no `guest_loopback` same-sled delivery occurs, unlike a guest send via
/// [`OpteZone::send_udp_v4`]/[`OpteZone::send_udp_v6`].
///
/// `underlay_group` is the outer IPv6 multicast destination (the subscribed
/// [`MulticastUnderlay`] group). `inner_src`/`inner_dst` are the inner IPv4
/// source (subject to source filtering) and multicast destination group. `vni`
/// is the Geneve VNI. The Rx path finds subscribers by the outer group, but
/// only delivers if `vni` is `DEFAULT_MULTICAST_VNI`.
///
/// # Errors
///
/// Returns an error if the DLPI link cannot be opened in raw mode or the frame
/// cannot be transmitted.
///
/// # Examples
///
/// ```ignore
/// inject_underlay_mcast_v4(
///     &mcast_underlay,                  // underlay_group
///     "10.0.0.1".parse().unwrap(),      // inner_src
///     Ipv4Addr::from([224, 0, 0, 251]), // inner_dst
///     Vni::new(DEFAULT_MULTICAST_VNI)?, // vni
///     MCAST_TEST_PORT,                  // dst_port
///     b"rx-only",                       // payload
/// )?;
/// ```
pub fn inject_underlay_mcast_v4(
    underlay_group: &MulticastUnderlay,
    inner_src: Ipv4Addr,
    inner_dst: Ipv4Addr,
    vni: Vni,
    dst_port: u16,
    payload: &[u8],
) -> Result<()> {
    let outer_group = underlay_group.addr();
    let outer_group_bytes = outer_group.bytes();

    let dst = FrameDst {
        // Outer Ethernet: IPv6 multicast MAC per RFC 2464 (33:33 + low 32
        // bits).
        outer_eth: MacAddr::from([
            0x33,
            0x33,
            outer_group_bytes[12],
            outer_group_bytes[13],
            outer_group_bytes[14],
            outer_group_bytes[15],
        ]),
        outer_ip: outer_group,
        // The Rx path rewrites this destination MAC to the canonical multicast
        // MAC derived from the inner IP. The value set here is replaced before
        // delivery to the guest.
        inner_eth: MacAddr::from([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
    };

    inject_underlay_v4(dst, inner_src, inner_dst, vni, dst_port, payload)
}

/// Inject a raw Geneve-over-IPv6 frame with a unicast outer destination onto
/// the underlay receive path.
///
/// The frame is addressed to `port` (its underlay IP and VNI, with the
/// receiving VNIC's MAC on the outer header, and its guest MAC on the inner
/// header). The remaining arguments are as for [`inject_underlay_mcast_v4`],
/// and `inner_dst` may be multicast.
///
/// # Errors
///
/// Returns an error if the receiving VNIC's MAC cannot be read or if the
/// frame cannot be sent.
pub fn inject_underlay_unicast_v4(
    port: &OptePort,
    inner_src: Ipv4Addr,
    inner_dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Result<()> {
    // xde's siphon is attached to `xde_test_vnic1`, which only receives
    // unicast frames addressed to its own MAC.
    let output = Command::new("dladm")
        .args(["show-vnic", "-p", "-o", "macaddress", UNDERLAY_RX_VNIC])
        .output()?;
    if !output.status.success() {
        bail!(
            "dladm show-vnic {UNDERLAY_RX_VNIC} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let outer_eth = std::str::from_utf8(&output.stdout)?
        .trim()
        .parse::<MacAddr>()
        .map_err(|e| anyhow!("bad MAC for {UNDERLAY_RX_VNIC}: {e}"))?;

    let dst = FrameDst {
        outer_eth,
        outer_ip: Ipv6Addr::from(port.underlay_ip()),
        inner_eth: port.cfg.guest_mac,
    };

    inject_underlay_v4(dst, inner_src, inner_dst, port.vni(), dst_port, payload)
}

/// Outer and inner destination addresses for an injected underlay frame.
struct FrameDst {
    outer_eth: MacAddr,
    outer_ip: Ipv6Addr,
    inner_eth: MacAddr,
}

/// Build a Geneve-over-IPv6 frame around an inner IPv4 UDP datagram,
/// addressed per `dst`, and send it on [`UNDERLAY_INJECT_DEVICE`].
fn inject_underlay_v4(
    dst: FrameDst,
    inner_src: Ipv4Addr,
    inner_dst: Ipv4Addr,
    vni: Vni,
    dst_port: u16,
    payload: &[u8],
) -> Result<()> {
    let inner_eth = Ethernet {
        destination: dst.inner_eth,
        source: MacAddr::from([0x00, 0x16, 0x3e, 0x00, 0x00, 0x01]),
        ethertype: Ethertype::IPV4,
    };
    let inner_ip = Ipv4 {
        source: inner_src,
        destination: inner_dst,
        protocol: IngotIpProto::UDP,
        hop_limit: 64,
        total_len: (Ipv4::MINIMUM_LENGTH + Udp::MINIMUM_LENGTH + payload.len())
            as u16,
        ..Default::default()
    };
    let inner_udp = Udp {
        source: 0x1234,
        destination: dst_port,
        length: (Udp::MINIMUM_LENGTH + payload.len()) as u16,
        ..Default::default()
    };

    let inner_pkt = (inner_eth, inner_ip, inner_udp, payload);
    let inner_len = inner_pkt.packet_length();

    // Geneve with no options. The default protocol type is Ethernet (0x6558).
    let geneve = Geneve { vni, ..Default::default() };

    let outer_udp = Udp {
        source: 0x1e61,
        destination: GENEVE_PORT,
        length: (Udp::MINIMUM_LENGTH + geneve.packet_length() + inner_len)
            as u16,
        ..Default::default()
    };
    let outer_ip = Ipv6 {
        source: "fd00::1".parse().unwrap(),
        destination: dst.outer_ip,
        next_header: IngotIpProto::UDP,
        hop_limit: 64,
        payload_len: outer_udp.length,
        ..Default::default()
    };
    let outer_eth = Ethernet {
        destination: dst.outer_eth,
        source: MacAddr::from([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        ethertype: Ethertype::IPV6,
    };

    let bytes = (outer_eth, outer_ip, outer_udp, geneve, inner_pkt).emit_vec();

    // Open the underlay link in raw mode and transmit the assembled frame.
    // The handle is closed when `_h` drops, before this function returns.
    let handle = dlpi::open(UNDERLAY_INJECT_DEVICE, dlpi::sys::DLPI_RAW)
        .map_err(|e| {
            anyhow!("dlpi::open({UNDERLAY_INJECT_DEVICE}) failed: {e}")
        })?;
    let _h = dlpi::DropHandle(handle);

    // `dlpi_send` requires the stream in DL_IDLE, which `dlpi_bind` provides;
    // an unbound send is rejected with DL_OUTSTATE. See [`INJECT_SAP`] for why
    // the bound service access point is arbitrary in DLPI_RAW.
    dlpi::bind(handle, INJECT_SAP)
        .map_err(|e| anyhow!("dlpi::bind on {UNDERLAY_INJECT_DEVICE}: {e}"))?;
    dlpi::send(handle, &[], &bytes, None)
        .map_err(|e| anyhow!("dlpi::send on {UNDERLAY_INJECT_DEVICE}: {e}"))?;
    Ok(())
}

/// Global multicast group state that cleans up M2P mappings and forwarding
/// entries on drop. Port-specific subscriptions are handled automatically by
/// [`OptePort::drop()`].
///
/// Use this to set up multicast groups in tests. Port subscriptions should use
/// `port.subscribe_multicast(group)` which tracks cleanup automatically.
///
/// All multicast groups use DEFAULT_MULTICAST_VNI (77) for fleet-wide multicast.
pub struct MulticastGroup {
    pub group: IpAddr,
    pub underlay: MulticastUnderlay,
}

impl MulticastGroup {
    pub fn new(group: IpAddr, underlay: MulticastUnderlay) -> Result<Self> {
        let hdl = OpteHdl::open()?;
        hdl.set_m2p(&SetMcast2PhysReq { group, underlay })?;
        Ok(Self { group, underlay })
    }

    /// Set multicast forwarding entries for this group.
    pub fn set_forwarding(
        &self,
        next_hops: Vec<McastForwardingNextHop>,
    ) -> Result<()> {
        let hdl = OpteHdl::open()?;
        hdl.set_mcast_fwd(&SetMcastForwardingReq {
            underlay: self.underlay,
            next_hops,
        })?;
        Ok(())
    }
}

impl Drop for MulticastGroup {
    fn drop(&mut self) {
        let Ok(hdl) = OpteHdl::open() else {
            eprintln!("failed to open xde device for multicast cleanup");
            return;
        };

        // Clear forwarding entry
        let underlay = self.underlay;
        if let Err(e) = hdl.clear_mcast_fwd(&ClearMcastForwardingReq {
            underlay: self.underlay,
        }) {
            eprintln!(
                "failed to clear multicast forwarding for {underlay}: {e}"
            );
        }

        // Clear M2P mapping
        let group = self.group;
        if let Err(e) = hdl.clear_m2p(&ClearMcast2PhysReq {
            group: self.group,
            underlay: self.underlay,
        }) {
            eprintln!("failed to clear M2P mapping for {group}: {e}");
        }
    }
}

/// An individual zone connected to an OPTE port.
// Note: these fields have a *very* sensitive drop order.
pub struct TestNode {
    pub zone: OpteZone,
    pub port: OptePort,
}

impl TestNode {
    /// Return an executable command targeting this zone.
    pub fn command(&self, cmd: &str) -> Command {
        let z = Zlogin::new(&self.zone.zone.name);
        z.as_command(cmd)
    }
}

/// A topology of local zones interconnected with simlinks over
/// an OPTE dataplane.
// Note: these fields have a *very* sensitive drop order.
// Rust drops fields in declaration order. Zones must drop FIRST (to release
// references to network devices), then network infrastructure can clean up.
// Drop order: nodes -> null_ports -> v6_routes -> xde -> lls -> vnics -> simnet -> zfs
pub struct Topology {
    pub nodes: Vec<TestNode>,
    pub null_ports: Vec<OptePort>,
    pub v6_routes: Vec<RouteV6>,
    pub xde: Xde,
    pub lls: Vec<LinkLocal>,
    pub vnics: Vec<Vnic>,
    pub simnet: Option<SimnetLink>,
    pub zfs: Arc<Zfs>,
}

/// This is an xde loopback topology. There are two zones, each with a vnic
/// sitting atop an opte device. The opte device uses a pair of simnet
/// devices as underlay links. These simnet devices are connected to each
/// other.
///
/// ```text
///         zone a
///     #============#
///     | *--------* |    *-------*
///     | | vopte0 |------| opte0 |         *------*
///     | *--------* |    *-------*      +--| sim0 |--+
///     #============#       |  *-----*  |  *------*  |
///                          +--| xde |--+            |
///     #============#       |  *-----*  |  *------*  |
///     | *--------* |    *-------*      +--| sim1 |--+
///     | | vopte1 |------| opte1 |         *------*
///     | *--------* |    *-------*
///     #============#
///         zone b
/// ```
///
/// The following system of overlay/underlay routes is set up
///
/// 10.0.0.1 -> fd44::/64 via sim1
/// 10.0.0.2 -> fd77::/64 via sim0
///
/// Zone a has an overlay address of 10.0.0.1 and zone b has an overlay
/// address of 10.0.0.2. This means that OPTE will encap/decap packets to
/// and from the vopte devices, the underlying routes on the host will lead
/// xde to select the correct simnet device. Then the simnet setup will
/// forward the packet to its adjacent peer, which then makes its way back
/// to OPTE and then to the adjacent vopte device. This is a nice little
/// sanity checker to make sure basic opte/xde functionality is working - and
/// that we're not hitting things like debug asserts in the OS.
///
/// Tests run with `test-threads=1`, so we always use the same zone names ("a", "b").
/// We use "omicron1" brand for faster zone startup/teardown.
pub fn two_node_topology() -> Result<Topology> {
    let brand = "omicron1";
    let zone_a_name = "a";
    let zone_b_name = "b";
    // Create the "underlay loopback". With simnet device pairs, any packet that
    // goes in one is forwarded to the other. In the topology depicted above,
    // this means that anything vopte0 sends, will be encapsulated onto the
    // underlay by opte0, sent to sim0 (more on the routing that makes that
    // happen later), is forwarded to sim1, is decapsulated by opte1 and then
    // sent to vopte1.
    let sim = SimnetLink::new("xde_test_sim0", "xde_test_sim1")?;
    let vn0 = Vnic::new("xde_test_vnic0", &sim.end_a)?;
    let vn1 = Vnic::new(UNDERLAY_RX_VNIC, &sim.end_b)?;
    let ll0 = LinkLocal::new(&vn0.name, "ll")?;
    let ll1 = LinkLocal::new(&vn1.name, "ll")?;

    Xde::set_xde_underlay(&vn0.name, &vn1.name)?;
    // TODO this is a sort of force unset underlay until we have an unset
    // underlay command. When this object drops it will remove the xde driver.
    // If we do not do this, xde will hold references to the simnet devices
    // preventing us from cleaning them up after this test.
    let xde = Xde {};

    // Set up the virtual to physical mappings for this test run.
    Xde::set_v2p("10.0.0.1", "a8:40:25:ff:00:01", "fd44::1")?;
    Xde::set_v2p("10.0.0.2", "a8:40:25:ff:00:02", "fd77::1")?;

    // Create the first OPTE port with the provided overlay/underlay parameters.
    let opte0 = OptePort::new(
        "opte0",
        "10.0.0.1",
        "a8:40:25:ff:00:01",
        "fd44::1",
        None,
    )?;
    opte0.add_router_entry("10.0.0.2")?;
    opte0.fw_allow_all()?;

    // Add a host route to the underlay address of opte0, through the link local
    // address of sim0 as a next hop through sim1. This is facilitating the flow
    // of traffic from opte1 to opte0. When a packet enters opte1 (from vopte1)
    // destined for 10.0.0.1, opte will look up the v2p mapping which points to
    // fd44::1. That is the underlay address of opte0. The route below says:
    // that address is reachable through the sim1 interface, with a next hop of
    // the sim0 interface. In the diagram above, that is the "upward" direction
    // of our simnet underlay loopback. The xde device uses the kernel's routing
    // tables to determine which underlay device to use. With this route in
    // place, packets going to the underlay address of opte0, will always go in
    // sim1 and out sim0.
    println!("adding underlay route 0");
    let r0 =
        RouteV6::new(opte0.underlay_ip(), 64, ll0.ip, Some(vn1.name.clone()))?;

    // Create the second OPTE port with the provided overlay/underlay parameters.
    let opte1 = OptePort::new(
        "opte1",
        "10.0.0.2",
        "a8:40:25:ff:00:02",
        "fd77::1",
        None,
    )?;
    opte1.add_router_entry("10.0.0.1")?;
    opte1.fw_allow_all()?;

    // See the comment for _r0 above. This is doing the same thing, but in
    // reverse to create the "downward" direction of the simnet underlay
    // loopback.
    println!("adding underlay route 1");
    let r1 =
        RouteV6::new(opte1.underlay_ip(), 64, ll1.ip, Some(vn0.name.clone()))?;

    // Set up a zfs pool for our test zones.
    let zfs = Arc::new(Zfs::new("opte2node")?);

    // Create a pair of zones to simulate our VM instances.
    // Boot zones in parallel to reduce setup time.
    //
    // Thread-safety: each zone has a unique name and dataset (zfs creates
    // unique child datasets per zone). zoneadm operations on different
    // zones are independent, and each zone uses its own OPTE port.
    println!("start zones {zone_a_name}, {zone_b_name}");
    let (a, b) = std::thread::scope(|s| {
        let handle_a =
            s.spawn(|| OpteZone::new(zone_a_name, &zfs, &[&opte0.name], brand));
        let handle_b =
            s.spawn(|| OpteZone::new(zone_b_name, &zfs, &[&opte1.name], brand));
        (handle_a.join().unwrap(), handle_b.join().unwrap())
    });
    let a = a?;
    let b = b?;

    // Setup zones in parallel
    println!("setup zones {zone_a_name}, {zone_b_name}");
    let (name0, ip0) = (opte0.name.clone(), opte0.ip());
    let (name1, ip1) = (opte1.name.clone(), opte1.ip());
    std::thread::scope(|s| {
        let handle_a = s.spawn(|| a.setup(&name0, ip0));
        let handle_b = s.spawn(|| b.setup(&name1, ip1));
        handle_a.join().unwrap()?;
        handle_b.join().unwrap()
    })?;

    Ok(Topology {
        nodes: vec![
            TestNode { zone: a, port: opte0 },
            TestNode { zone: b, port: opte1 },
        ],
        null_ports: vec![],
        v6_routes: vec![r0, r1],
        xde,
        lls: vec![ll0, ll1],
        vnics: vec![vn0, vn1],
        simnet: Some(sim),
        zfs,
    })
}

/// Tests run with `test-threads=1`, so we always use the same zone names ("a", "b").
/// We use "omicron1" brand for faster zone startup/teardown.
pub fn two_node_topology_dualstack() -> Result<Topology> {
    let brand = "omicron1";
    let zone_a_name = "a";
    let zone_b_name = "b";
    let sim = SimnetLink::new("xde_test_sim0", "xde_test_sim1")?;
    let vn0 = Vnic::new("xde_test_vnic0", &sim.end_a)?;
    let vn1 = Vnic::new(UNDERLAY_RX_VNIC, &sim.end_b)?;
    let ll0 = LinkLocal::new(&vn0.name, "ll")?;
    let ll1 = LinkLocal::new(&vn1.name, "ll")?;

    Xde::set_xde_underlay(&vn0.name, &vn1.name)?;
    let xde = Xde {};

    // Set up v2p mappings (same as IPv4-only version)
    Xde::set_v2p("10.0.0.1", "a8:40:25:ff:00:01", "fd44::1")?;
    Xde::set_v2p("10.0.0.2", "a8:40:25:ff:00:02", "fd77::1")?;

    // Create dual-stack OPTE ports
    let opte0 = OptePort::new_dualstack(
        "opte0",
        "10.0.0.1",
        "fd00::1",
        "a8:40:25:ff:00:01",
        "fd44::1",
        None,
    )?;
    opte0.add_router_entry("10.0.0.2")?;
    opte0.fw_allow_all()?;

    println!("adding underlay route 0");
    let r0 =
        RouteV6::new(opte0.underlay_ip(), 64, ll0.ip, Some(vn1.name.clone()))?;

    let opte1 = OptePort::new_dualstack(
        "opte1",
        "10.0.0.2",
        "fd00::2",
        "a8:40:25:ff:00:02",
        "fd77::1",
        None,
    )?;
    opte1.add_router_entry("10.0.0.1")?;
    opte1.fw_allow_all()?;

    println!("adding underlay route 1");
    let r1 =
        RouteV6::new(opte1.underlay_ip(), 64, ll1.ip, Some(vn0.name.clone()))?;

    let zfs = Arc::new(Zfs::new("opte2node")?);

    // Boot zones in parallel to reduce setup time.
    println!("start zones {zone_a_name}, {zone_b_name}");
    let (a, b) = std::thread::scope(|s| {
        let handle_a =
            s.spawn(|| OpteZone::new(zone_a_name, &zfs, &[&opte0.name], brand));
        let handle_b =
            s.spawn(|| OpteZone::new(zone_b_name, &zfs, &[&opte1.name], brand));
        (handle_a.join().unwrap(), handle_b.join().unwrap())
    });
    let a = a?;
    let b = b?;

    // Setup zones in parallel
    println!("setup zones {zone_a_name}, {zone_b_name}");
    let (name0, ip0, ip0v6) =
        (opte0.name.clone(), opte0.ip(), opte0.ipv6().unwrap());
    let (name1, ip1, ip1v6) =
        (opte1.name.clone(), opte1.ip(), opte1.ipv6().unwrap());
    std::thread::scope(|s| {
        let handle_a = s.spawn(|| a.setup_dualstack(&name0, ip0, ip0v6));
        let handle_b = s.spawn(|| b.setup_dualstack(&name1, ip1, ip1v6));
        handle_a.join().unwrap()?;
        handle_b.join().unwrap()
    })?;

    Ok(Topology {
        nodes: vec![
            TestNode { zone: a, port: opte0 },
            TestNode { zone: b, port: opte1 },
        ],
        null_ports: vec![],
        v6_routes: vec![r0, r1],
        xde,
        lls: vec![ll0, ll1],
        vnics: vec![vn0, vn1],
        simnet: Some(sim),
        zfs,
    })
}

/// Tests run with `test-threads=1`, so we always use the same zone names ("a", "b", "c").
/// We use "omicron1" brand for faster zone startup/teardown.
pub fn three_node_topology() -> Result<Topology> {
    let brand = "omicron1";
    let zone_a_name = "a";
    let zone_b_name = "b";
    let zone_c_name = "c";
    // Create three-node topology for testing multicast fanout
    let sim = SimnetLink::new("xde_test_sim0", "xde_test_sim1")?;
    let vn0 = Vnic::new("xde_test_vnic0", &sim.end_a)?;
    let vn1 = Vnic::new(UNDERLAY_RX_VNIC, &sim.end_b)?;
    let ll0 = LinkLocal::new(&vn0.name, "ll")?;
    let ll1 = LinkLocal::new(&vn1.name, "ll")?;

    Xde::set_xde_underlay(&vn0.name, &vn1.name)?;
    let xde = Xde {};

    // Set up V2P mappings for three nodes
    Xde::set_v2p("10.0.0.1", "a8:40:25:ff:00:01", "fd44::1")?;
    Xde::set_v2p("10.0.0.2", "a8:40:25:ff:00:02", "fd77::1")?;
    Xde::set_v2p("10.0.0.3", "a8:40:25:ff:00:03", "fd88::1")?;

    // Create three OPTE ports
    let opte0 = OptePort::new(
        "opte0",
        "10.0.0.1",
        "a8:40:25:ff:00:01",
        "fd44::1",
        None,
    )?;
    opte0.add_router_entry("10.0.0.2")?;
    opte0.add_router_entry("10.0.0.3")?;
    opte0.fw_allow_all()?;

    let opte1 = OptePort::new(
        "opte1",
        "10.0.0.2",
        "a8:40:25:ff:00:02",
        "fd77::1",
        None,
    )?;
    opte1.add_router_entry("10.0.0.1")?;
    opte1.add_router_entry("10.0.0.3")?;
    opte1.fw_allow_all()?;

    let opte2 = OptePort::new(
        "opte2",
        "10.0.0.3",
        "a8:40:25:ff:00:03",
        "fd88::1",
        None,
    )?;
    opte2.add_router_entry("10.0.0.1")?;
    opte2.add_router_entry("10.0.0.2")?;
    opte2.fw_allow_all()?;

    println!("adding underlay route 0");
    let r0 =
        RouteV6::new(opte0.underlay_ip(), 64, ll0.ip, Some(vn1.name.clone()))?;

    println!("adding underlay route 1");
    let r1 =
        RouteV6::new(opte1.underlay_ip(), 64, ll1.ip, Some(vn0.name.clone()))?;

    println!("adding underlay route 2");
    let r2 =
        RouteV6::new(opte2.underlay_ip(), 64, ll1.ip, Some(vn0.name.clone()))?;

    let zfs = Arc::new(Zfs::new("opte3node")?);

    // Boot zones in parallel to reduce setup time.
    println!("start zones {zone_a_name}, {zone_b_name}, {zone_c_name}");
    let (a, b, c) = std::thread::scope(|s| {
        let handle_a =
            s.spawn(|| OpteZone::new(zone_a_name, &zfs, &[&opte0.name], brand));
        let handle_b =
            s.spawn(|| OpteZone::new(zone_b_name, &zfs, &[&opte1.name], brand));
        let handle_c =
            s.spawn(|| OpteZone::new(zone_c_name, &zfs, &[&opte2.name], brand));
        (
            handle_a.join().unwrap(),
            handle_b.join().unwrap(),
            handle_c.join().unwrap(),
        )
    });
    let a = a?;
    let b = b?;
    let c = c?;

    // Setup zones in parallel
    println!("setup zones {zone_a_name}, {zone_b_name}, {zone_c_name}");
    let (name0, ip0) = (opte0.name.clone(), opte0.ip());
    let (name1, ip1) = (opte1.name.clone(), opte1.ip());
    let (name2, ip2) = (opte2.name.clone(), opte2.ip());
    std::thread::scope(|s| {
        let handle_a = s.spawn(|| a.setup(&name0, ip0));
        let handle_b = s.spawn(|| b.setup(&name1, ip1));
        let handle_c = s.spawn(|| c.setup(&name2, ip2));
        handle_a.join().unwrap()?;
        handle_b.join().unwrap()?;
        handle_c.join().unwrap()
    })?;

    Ok(Topology {
        nodes: vec![
            TestNode { zone: a, port: opte0 },
            TestNode { zone: b, port: opte1 },
            TestNode { zone: c, port: opte2 },
        ],
        null_ports: vec![],
        v6_routes: vec![r0, r1, r2],
        xde,
        lls: vec![ll0, ll1],
        vnics: vec![vn0, vn1],
        simnet: Some(sim),
        zfs,
    })
}

/// Three-node topology with dual-stack (IPv4 + IPv6) guest addresses.
pub fn three_node_topology_dualstack() -> Result<Topology> {
    let brand = "omicron1";
    let zone_a_name = "a";
    let zone_b_name = "b";
    let zone_c_name = "c";

    let sim = SimnetLink::new("xde_test_sim0", "xde_test_sim1")?;
    let vn0 = Vnic::new("xde_test_vnic0", &sim.end_a)?;
    let vn1 = Vnic::new(UNDERLAY_RX_VNIC, &sim.end_b)?;
    let ll0 = LinkLocal::new(&vn0.name, "ll")?;
    let ll1 = LinkLocal::new(&vn1.name, "ll")?;

    Xde::set_xde_underlay(&vn0.name, &vn1.name)?;
    let xde = Xde {};

    // Set up V2P mappings for three nodes
    Xde::set_v2p("10.0.0.1", "a8:40:25:ff:00:01", "fd44::1")?;
    Xde::set_v2p("10.0.0.2", "a8:40:25:ff:00:02", "fd77::1")?;
    Xde::set_v2p("10.0.0.3", "a8:40:25:ff:00:03", "fd88::1")?;

    // Create three dual-stack OPTE ports
    let opte0 = OptePort::new_dualstack(
        "opte0",
        "10.0.0.1",
        "fd00::1",
        "a8:40:25:ff:00:01",
        "fd44::1",
        None,
    )?;
    opte0.add_router_entry("10.0.0.2")?;
    opte0.add_router_entry("10.0.0.3")?;
    opte0.fw_allow_all()?;

    let opte1 = OptePort::new_dualstack(
        "opte1",
        "10.0.0.2",
        "fd00::2",
        "a8:40:25:ff:00:02",
        "fd77::1",
        None,
    )?;
    opte1.add_router_entry("10.0.0.1")?;
    opte1.add_router_entry("10.0.0.3")?;
    opte1.fw_allow_all()?;

    let opte2 = OptePort::new_dualstack(
        "opte2",
        "10.0.0.3",
        "fd00::3",
        "a8:40:25:ff:00:03",
        "fd88::1",
        None,
    )?;
    opte2.add_router_entry("10.0.0.1")?;
    opte2.add_router_entry("10.0.0.2")?;
    opte2.fw_allow_all()?;

    println!("adding underlay route 0");
    let r0 =
        RouteV6::new(opte0.underlay_ip(), 64, ll0.ip, Some(vn1.name.clone()))?;

    println!("adding underlay route 1");
    let r1 =
        RouteV6::new(opte1.underlay_ip(), 64, ll1.ip, Some(vn0.name.clone()))?;

    println!("adding underlay route 2");
    let r2 =
        RouteV6::new(opte2.underlay_ip(), 64, ll1.ip, Some(vn0.name.clone()))?;

    let zfs = Arc::new(Zfs::new("opte3node")?);

    // Boot zones in parallel to reduce setup time.
    println!("start zones {zone_a_name}, {zone_b_name}, {zone_c_name}");
    let (a, b, c) = std::thread::scope(|s| {
        let handle_a =
            s.spawn(|| OpteZone::new(zone_a_name, &zfs, &[&opte0.name], brand));
        let handle_b =
            s.spawn(|| OpteZone::new(zone_b_name, &zfs, &[&opte1.name], brand));
        let handle_c =
            s.spawn(|| OpteZone::new(zone_c_name, &zfs, &[&opte2.name], brand));
        (
            handle_a.join().unwrap(),
            handle_b.join().unwrap(),
            handle_c.join().unwrap(),
        )
    });
    let a = a?;
    let b = b?;
    let c = c?;

    // Setup zones in parallel
    println!("setup zones {zone_a_name}, {zone_b_name}, {zone_c_name}");
    let (name0, ip0, ip0v6) =
        (opte0.name.clone(), opte0.ip(), opte0.ipv6().unwrap());
    let (name1, ip1, ip1v6) =
        (opte1.name.clone(), opte1.ip(), opte1.ipv6().unwrap());
    let (name2, ip2, ip2v6) =
        (opte2.name.clone(), opte2.ip(), opte2.ipv6().unwrap());
    std::thread::scope(|s| {
        let handle_a = s.spawn(|| a.setup_dualstack(&name0, ip0, ip0v6));
        let handle_b = s.spawn(|| b.setup_dualstack(&name1, ip1, ip1v6));
        let handle_c = s.spawn(|| c.setup_dualstack(&name2, ip2, ip2v6));
        handle_a.join().unwrap()?;
        handle_b.join().unwrap()?;
        handle_c.join().unwrap()
    })?;

    Ok(Topology {
        nodes: vec![
            TestNode { zone: a, port: opte0 },
            TestNode { zone: b, port: opte1 },
            TestNode { zone: c, port: opte2 },
        ],
        null_ports: vec![],
        v6_routes: vec![r0, r1, r2],
        xde,
        lls: vec![ll0, ll1],
        vnics: vec![vn0, vn1],
        simnet: Some(sim),
        zfs,
    })
}

#[derive(Copy, Clone)]
pub struct PortInfo {
    pub priv_ip4: Ipv4Addr,
    pub priv_ip6: Ipv6Addr,
    pub mac: MacAddr,
    pub underlay_addr: Ipv6Addr,
}

pub const ZONE_A_PORT: PortInfo = PortInfo {
    priv_ip4: Ipv4Addr::from_const([10, 0, 0, 1]),
    priv_ip6: Ipv6Addr::from_const([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
    mac: MacAddr::from_const([0xa8, 0x40, 0x25, 0xff, 0x00, 0x01]),
    underlay_addr: Ipv6Addr::from_const([
        0xfd44, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0001,
    ]),
};

pub const ZONE_B_PORT: PortInfo = PortInfo {
    priv_ip4: Ipv4Addr::from_const([10, 0, 0, 2]),
    priv_ip6: Ipv6Addr::from_const([0xfd00, 0, 0, 0, 0, 0, 0, 2]),
    mac: MacAddr::from_const([0xa8, 0x40, 0x25, 0xff, 0x00, 0x02]),
    underlay_addr: Ipv6Addr::from_const([
        0xfd77, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0001,
    ]),
};

/// Return a link-local address attached to a device `link_name`,
/// assuming that address is named `<link_name>/ll`.
pub fn get_linklocal_addr(link_name: &str) -> Result<std::net::Ipv6Addr> {
    let target_addr = format!("{link_name}/ll");
    let out = Command::new("ipadm")
        .arg("show-addr")
        .arg(target_addr.clone())
        .output()?;

    let text = std::str::from_utf8(&out.stdout)?;

    if !out.status.success() || text.lines().count() == 1 {
        anyhow::bail!("could not find address {target_addr}");
    }

    let mut maybe_addr = text
        .lines()
        .nth(1)
        .ok_or(anyhow!("expected to find entry line for IP"))?
        .split_whitespace()
        .last()
        .ok_or(anyhow!("expected to find column for IP"))?;

    // remove iface qualifier on link-local addr.
    if maybe_addr.contains('%') {
        maybe_addr = maybe_addr.split('%').next().unwrap()
    }

    Ok(maybe_addr.parse()?)
}

/// Creates a single node zone on this machine and assigns it an OPTE
/// VNIC.
pub fn single_node_over_real_nic(
    underlay: &[String; 2],
    my_info: PortInfo,
    mtu: Option<NonZeroU32>,
    peers: &[PortInfo],
    null_port_count: u32,
    brand: &str,
) -> Result<Topology> {
    Xde::set_xde_underlay(&underlay[0], &underlay[1])?;
    let xde = Xde {};

    let max_macs = (1 << 20) - peers.len() - 1;
    if null_port_count > max_macs as u32 {
        anyhow::bail!(
            "Cannot allocate {null_port_count} ports: \
            Oxide MAC space admits {max_macs} accounting for peers"
        );
    }

    let mut null_ports = vec![];

    // This is an absurd preallocation (~6MiB?) -- but it is deterministic,
    // and if we want to test A Lot of ports then we can.
    let forbidden_macs: HashSet<_> =
        [my_info].iter().chain(peers).map(|v| v.mac).collect();
    let mut usable_macs: Vec<MacAddr> = (0..(1 << 20))
        .filter_map(|n: u32| {
            let raw = n.to_be_bytes();
            let my_mac = MacAddr::from_const([
                0xa8,
                0x40,
                0x25,
                0xf0 + (raw[1] & 0xf),
                raw[2],
                raw[3],
            ]);

            if forbidden_macs.contains(&my_mac) { None } else { Some(my_mac) }
        })
        .collect();

    // Create any null ports before our actual one, to get worst-case
    // lookups in the linear case.
    let underlay_addr = my_info.underlay_addr.to_string();
    let mut rng = rand::rng();
    while null_ports.len() as u32 != null_port_count {
        let i = rng.random_range(0..usable_macs.len());
        let taken_mac = usable_macs.swap_remove(i).to_string();

        // VIP reuse is not an issue, we aren't using these ports for communication.
        null_ports.push(OptePort::new(
            &format!("opte{}", null_ports.len()),
            "172.20.0.1",
            &taken_mac,
            &underlay_addr,
            None,
        )?);
    }

    let ip4 = my_info.priv_ip4.to_string();
    let ip6 = my_info.priv_ip6.to_string();
    let mac = my_info.mac.to_string();
    Xde::set_v2p(&ip4, &mac, &underlay_addr)?;
    Xde::set_v2p(&ip6, &mac, &underlay_addr)?;

    let opte = OptePort::new_dualstack(
        &format!("opte{}", null_ports.len()),
        &ip4,
        &ip6,
        &mac,
        &underlay_addr,
        mtu,
    )?;

    let v6_routes = vec![];
    for peer in peers {
        let ip4 = peer.priv_ip4.to_string();
        let ip6 = peer.priv_ip6.to_string();
        let mac = peer.mac.to_string();
        let underlay_addr = peer.underlay_addr.to_string();
        Xde::set_v2p(&ip4, &mac, &underlay_addr)?;
        Xde::set_v2p(&ip6, &mac, &underlay_addr)?;
        opte.add_router_entry(&ip4)?;
        opte.add_router_entry(&ip6)?;
    }

    opte.fw_allow_all()?;

    // Set up a zfs pool for our test zones.
    let zfs = Arc::new(Zfs::new("opte1node")?);

    println!("start zone");
    let a = OpteZone::new("a", &zfs, &[&opte.name], brand)?;

    println!("setup zone");
    a.setup_dualstack(&opte.name, opte.ip(), opte.ipv6().unwrap())?;

    Ok(Topology {
        nodes: vec![TestNode { zone: a, port: opte }],
        null_ports,
        v6_routes,
        xde,
        lls: vec![],
        vnics: vec![],
        simnet: None,
        zfs,
    })
}
