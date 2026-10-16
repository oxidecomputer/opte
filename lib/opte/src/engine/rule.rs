// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Copyright 2026 Oxide Computer Company

//! Rules and actions.

use super::ether::EtherMeta;
use super::ether::EtherMod;
use super::ether::Ethernet;
use super::ether::EthernetMut;
use super::ether::EthernetPacket;
use super::ether::ValidEthernet;
use super::flow_table::StateSummary;
use super::headers::EncapMeta;
use super::headers::EncapMod;
use super::headers::EncapPush;
use super::headers::HeaderAction;
use super::headers::HeaderActionError;
use super::headers::IpMod;
use super::headers::IpPush;
use super::headers::Transform;
use super::headers::UlpHeaderAction;
use super::headers::UlpMetaModify;
use super::ip::L3;
use super::ip::ValidL3;
use super::ip::v4::Ipv4Mut;
use super::ip::v6::Ipv6Mut;
use super::ip::v6::v6_set_next_header;
use super::packet::BodyTransform;
use super::packet::InnerFlowId;
use super::packet::MblkFullParsed;
use super::packet::MblkPacketData;
use super::packet::Packet;
use super::packet::PacketData;
use super::packet::Pullup;
use super::parse::ValidUlp;
use super::port::meta::ActionMeta;
use super::predicate::DataPredicate;
use super::predicate::Predicate;
use crate::ddi::mblk::MsgBlk;
use crate::engine::export::ActionDescKind;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bitflags::bitflags;
use core::ffi::CStr;
use core::fmt;
use core::fmt::Debug;
use core::fmt::Display;
use illumos_sys_hdrs::c_char;
use illumos_sys_hdrs::mac::MacEtherOffloadFlags;
use illumos_sys_hdrs::mac::MacTunType;
use illumos_sys_hdrs::mac::mac_ether_offload_info_t;
use illumos_sys_hdrs::uintptr_t;
use ingot::icmp::IcmpV4Mut;
use ingot::icmp::IcmpV4Ref;
use ingot::icmp::IcmpV4Type;
use ingot::icmp::IcmpV6Mut;
use ingot::icmp::IcmpV6Ref;
use ingot::icmp::IcmpV6Type;
use ingot::ip::IpProtocol;
use ingot::tcp::TcpFlags;
use ingot::tcp::TcpMut;
use ingot::types::HeaderLen;
use ingot::types::InlineHeader;
use ingot::types::Read;
use ingot::udp::Udp;
use ingot::udp::UdpMut;
use opte_api::Direction;
use opte_api::IpAddr;
use opte_api::RuleDump;
use serde::Deserialize;
use serde::Serialize;
use zerocopy::ByteSliceMut;

/// A marker trait indicating a type is an entry acuired from a [`Resource`].
pub trait ResourceEntry {}

/// A marker trait indicating a type is a resource.
pub trait Resource {}

/// A mapping resource represents a shared map from a key to a shared
/// [`ResourceEntry`].
///
/// The idea being that multiple consumers can "own" the entry at once.
pub trait MappingResource: Resource {
    type Key: Clone;
    type Entry: ResourceEntry;

    /// Get the entry with the given key, if one exists.
    fn get(&self, key: &Self::Key) -> Option<Self::Entry>;

    /// Remove the entry with the given key, if one exists.
    fn remove(&self, key: &Self::Key) -> Option<Self::Entry>;

    /// Remove the entry with the given key if one exists and `pred` returns
    /// `true` for it.
    ///
    /// The check and the removal are atomic with respect to other
    /// modifications of this entry.
    ///
    /// **Locking behaviour:** implementations may hold the map lock while
    /// executing `pred`, in which case a `pred` that calls back into the same
    /// map can deadlock or panic.
    fn remove_if(
        &self,
        key: &Self::Key,
        pred: impl FnOnce(&Self::Key, &Self::Entry) -> bool,
    ) -> Option<Self::Entry>
    where
        Self: Sized;

    /// Set the entry with the given key. Return the current entry, if
    /// one exists.
    fn set(&self, key: Self::Key, entry: Self::Entry) -> Option<Self::Entry>;
}

/// A finite resource represents a shared map from a key to an
/// exclusively owned [`ResourceEntry`].
///
/// The idea being that a single consumer takes ownership of the
/// [`ResourceEntry`] for some amount of time; and while that consumer
/// owns the entry no other consumer may have access to it. The
/// resource represents a finite collection of entries, and thus may
/// be exhausted at any given moment.
pub trait FiniteResource: Resource {
    type Key: Clone;
    type Entry: ResourceEntry;

    /// Obtain a new entry given the key.
    ///
    /// Callers are responsible for manually `release`ing this entry into
    /// the correct parent pool.
    ///
    /// # Errors
    ///
    /// Return an error if no entry can be mapped to this key or if
    /// the resource is exhausted.
    fn obtain_raw(&self, key: &Self::Key)
    -> Result<Self::Entry, ResourceError>;

    /// Obtain a smart handle to an entry given the key.
    ///
    /// # Errors
    ///
    /// Return an error if no entry can be mapped to this key or if
    /// the resource is exhausted.
    fn obtain(
        self: &Arc<Self>,
        key: &Self::Key,
    ) -> Result<FiniteHandle<Self>, ResourceError>
    where
        Self: Sized,
        Self::Entry: Copy,
    {
        Ok(FiniteHandle {
            key: key.clone(),
            entry: self.obtain_raw(key)?,
            pool: self.clone(),
        })
    }

    /// Try to reclaim a specific entry for a key.
    ///
    /// This is used when exporting / importing state between ports, and used to
    /// try to obtain a _specific_ claim from the resource.
    ///
    /// # Errors
    ///
    /// This returns an error if the requested mapping is outside the bounds of
    /// the resource, or if it's already in use.
    fn reclaim_raw(
        &self,
        key: &Self::Key,
        entry: Self::Entry,
    ) -> Result<(), ResourceError>;

    /// Construct a handle by reclaiming a previously-allocated resource.
    fn reclaim(
        self: &Arc<Self>,
        key: &Self::Key,
        entry: Self::Entry,
    ) -> Result<FiniteHandle<Self>, ResourceError>
    where
        Self: Sized,
        Self::Entry: Copy,
    {
        self.reclaim_raw(key, entry)?;
        Ok(FiniteHandle { key: key.clone(), entry, pool: self.clone() })
    }

    /// Release the entry back to the available resources.
    fn release(&self, key: &Self::Key, br: Self::Entry);
}

/// A smart handle which will automatically return a finite `ResourceEntry`
/// to its parent pool on drop.
pub struct FiniteHandle<Pool: FiniteResource>
where
    Pool::Entry: Copy,
{
    pub key: Pool::Key,
    pub entry: Pool::Entry,
    pool: Arc<Pool>,
}

impl<Pool: FiniteResource> Drop for FiniteHandle<Pool>
where
    Pool::Entry: Copy,
{
    fn drop(&mut self) {
        self.pool.release(&self.key, self.entry)
    }
}

/// An Action Descriptor holds the information needed to create the
/// [`HdrTransform`] which implements the desired action. An
/// ActionDesc is created by a [`StatefulAction`] implementation.
pub trait ActionDesc: Send + Sync {
    /// Generate the [`HdrTransform`] which implements this descriptor, and
    /// apply any modifications to the [`ActionMeta`].
    fn gen_ht(&self, dir: Direction, meta: &mut ActionMeta) -> HdrTransform;

    /// Generate a body transformation.
    ///
    /// An action may optionally generate a [`BodyTransform`] in
    /// order to act on the body of the packet.
    fn gen_bt(
        &self,
        _dir: Direction,
        _meta: &MblkPacketData,
        _payload_seg: &[u8],
    ) -> Result<Option<Box<dyn BodyTransform>>, GenBtError> {
        Ok(None)
    }

    fn name(&self) -> &str;

    /// Check whether this action should be preserved after a soft-clear
    /// of the flow-table.
    ///
    /// This method, if implemented, allows an action to hold onto its original
    /// action after a rule change (i.e., preserving a pseudo-random external IP
    /// allocation).
    ///
    /// Defaults to removing the matched entry.
    fn is_valid(&self) -> bool {
        false
    }

    /// Return the export kind for this descriptor.
    fn kind(&self) -> ActionDescKind;
}

impl fmt::Debug for dyn ActionDesc {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "dyn ActionDesc {}", self.name())
    }
}

impl Display for dyn ActionDesc {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// An error importing a descriptor from an exported spec.
#[derive(Debug)]
pub enum ImportError {
    /// The resource pool could not honor the claim on its resources.
    Resource(ResourceError),
    /// The external IP in the spec doesn't exist on the import destination.
    ExternalIpNotFound(IpAddr),
    /// The layer into which we're importing data isn't empty.
    LayerNotEmpty(&'static str),
    /// The flows could not be imported because they appear malformed.
    ///
    /// This could happen if the flow protocols on the in / out don't match, or
    /// if the action attempting to import the pair doesn't have the resources
    /// the pair reclaims.
    MalformedPair {
        kind: ActionDescKind,
        flow_in: InnerFlowId,
        flow_out: InnerFlowId,
    },
    /// The import data has too many flows to fit into the required layer.
    TooManyFlows { layer: &'static str, needed: usize, limit: usize },
    /// No rule in the destination layer accepted the imported data.
    NotAccepted {
        layer: &'static str,
        kind: ActionDescKind,
        flow_in: InnerFlowId,
        flow_out: InnerFlowId,
    },
}

impl ImportError {
    pub fn report_str(&self) -> String {
        match self {
            ImportError::Resource(res) => {
                format!("Resource error: {}", res.report_str())
            }
            ImportError::ExternalIpNotFound(ip) => {
                format!("External IP not found: {ip}")
            }
            ImportError::LayerNotEmpty(layer) => {
                format!("Layer '{layer}' is not empty")
            }
            ImportError::MalformedPair { kind, .. } => {
                format!("Cannot import malformed LFT {kind:?} pair")
            }
            ImportError::TooManyFlows { layer, needed, limit } => {
                format!(
                    "Needed flow count {needed} exceeds limit \
                    {limit} for layer '{layer}'"
                )
            }
            ImportError::NotAccepted { layer, kind, .. } => {
                format!("No rule in layer '{layer}' accepted {kind:?} pair")
            }
        }
    }
}

impl From<ResourceError> for ImportError {
    fn from(value: ResourceError) -> Self {
        Self::Resource(value)
    }
}

#[derive(Debug)]
pub enum ActionInitError {
    ExhaustedResources,
    ResourceError(ResourceError),
}

impl fmt::Debug for dyn StaticAction {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "dyn StaticAction")
    }
}

impl fmt::Debug for dyn StatefulAction {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "dyn StatefulAction")
    }
}

pub trait ActionSummary {
    fn summary(&self) -> String;
}

#[derive(Clone)]
pub struct IdentityDesc {
    name: String,
}

impl IdentityDesc {
    pub fn new(name: String) -> Self {
        IdentityDesc { name }
    }
}

impl ActionDesc for IdentityDesc {
    fn gen_ht(&self, _dir: Direction, _meta: &mut ActionMeta) -> HdrTransform {
        Default::default()
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> ActionDescKind {
        ActionDescKind::NoOp
    }
}

#[derive(Debug)]
pub struct Identity {
    name: String,
}

impl Identity {
    pub fn new(name: &str) -> Self {
        Identity { name: name.to_string() }
    }
}

impl Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Identity")
    }
}

impl StaticAction for Identity {
    fn gen_ht(
        &self,
        _dir: Direction,
        _flow_id: &InnerFlowId,
        _pkt_meta: &MblkPacketData,
        _action_meta: &mut ActionMeta,
    ) -> GenHtResult {
        Ok(AllowOrDeny::Allow(HdrTransform::identity(&self.name)))
    }

    fn implicit_preds(&self) -> (Vec<Predicate>, Vec<DataPredicate>) {
        (vec![], vec![])
    }
}

pub enum PushAction<T> {
    Ignore,
    Push(T),
}

pub enum ModifyAction<T> {
    Ignore,
    Modify(T),
}

/// A collection of header transformations to take on each part of the
/// header stack.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct HdrTransform {
    pub name: String,
    pub outer_ether: HeaderAction<EtherMeta, EtherMod>,
    pub outer_ip: HeaderAction<IpPush, IpMod>,
    pub outer_encap: HeaderAction<EncapPush, EncapMod>,
    pub inner_ether: HeaderAction<EtherMeta, EtherMod>,
    pub inner_ip: HeaderAction<IpPush, IpMod>,
    // We don't support push/pop for inner_ulp.
    pub inner_ulp: UlpHeaderAction<UlpMetaModify>,
}

impl StateSummary for Vec<HdrTransform> {
    fn summary(&self) -> String {
        self.iter().map(|ht| ht.to_string()).collect::<Vec<String>>().join(",")
    }
}

impl Display for HdrTransform {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

bitflags! {
    #[derive(Copy, Clone, Debug, Deserialize, Serialize)]
    pub struct TransformFlags: u8 {
        const CSUM_DIRTY = 1;
        const INTERNAL_DESTINATION = 1 << 1;
    }
}

/// Header transformations matching a simple format, amenable
/// to fastpath compilation:
/// * Encap is either pushed or popped in its entirety,
/// * The inner packet is only modified, with no layers pushed or
///   popped.
/// * The packet action must be `Modified`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CompiledTransform {
    pub encap: CompiledEncap,
    pub inner_ether: Option<EtherMod>,
    pub inner_ip: Option<IpMod>,
    pub inner_ulp: Option<UlpMetaModify>,
    pub flags: TransformFlags,
}

impl CompiledTransform {
    /// Does this transform modify any fields which factor into the
    /// inner frame's L3/L4 checksums?
    #[inline]
    pub fn checksums_dirty(&self) -> bool {
        self.flags.contains(TransformFlags::CSUM_DIRTY)
    }

    /// Can the remote side of this flow be accessed purely using
    /// internal/private paths?
    #[inline]
    pub fn internal_destination(&self) -> bool {
        self.flags.contains(TransformFlags::INTERNAL_DESTINATION)
    }

    #[inline(always)]
    pub fn transform_ether<V: ByteSliceMut>(
        &self,
        ether: &mut ValidEthernet<V>,
    ) {
        if let Some(ether_tx) = &self.inner_ether {
            if let Some(new_src) = &ether_tx.src {
                ether.set_source(*new_src);
            }
            if let Some(new_dst) = &ether_tx.dst {
                ether.set_destination(*new_dst);
            }
        }
    }

    #[inline(always)]
    pub fn transform_l3<V: ByteSliceMut>(&self, l3: &mut ValidL3<V>) {
        match (l3, &self.inner_ip) {
            (ValidL3::Ipv4(pkt), Some(IpMod::Ip4(tx))) => {
                if let Some(new_src) = &tx.src {
                    pkt.set_source(*new_src);
                }
                if let Some(new_dst) = &tx.dst {
                    pkt.set_destination(*new_dst);
                }
                if let Some(new_proto) = &tx.proto {
                    pkt.set_protocol(IpProtocol(u8::from(*new_proto)));
                }
            }
            (ValidL3::Ipv6(pkt), Some(IpMod::Ip6(tx))) => {
                if let Some(new_src) = &tx.src {
                    pkt.set_source(*new_src);
                }
                if let Some(new_dst) = &tx.dst {
                    pkt.set_destination(*new_dst);
                }
                if let Some(new_proto) = &tx.proto {
                    let ipp = IpProtocol(u8::from(*new_proto));

                    // `expect`ing is too risky, but we know we won't fail
                    // here for two reasons:
                    // * We just succeeded at parsing.
                    // * Compiled transforms cannot perform *structural*
                    //   changes to packets (incl. push/pop/modify EHs).
                    let _ = v6_set_next_header(ipp, pkt);
                }
            }
            _ => {}
        }
    }

    #[inline(always)]
    pub fn transform_ulp<V: ByteSliceMut>(&self, ulp: &mut ValidUlp<V>) {
        match (ulp, &self.inner_ulp) {
            (ValidUlp::Tcp(pkt), Some(tx)) => {
                if let Some(flags) = tx.tcp_flags {
                    pkt.set_flags(TcpFlags::from_bits_retain(flags));
                }

                if let Some(new_src) = &tx.generic.src_port {
                    pkt.set_source(*new_src);
                }

                if let Some(new_dst) = &tx.generic.dst_port {
                    pkt.set_destination(*new_dst);
                }
            }
            (ValidUlp::Udp(pkt), Some(tx)) => {
                if let Some(new_src) = &tx.generic.src_port {
                    pkt.set_source(*new_src);
                }

                if let Some(new_dst) = &tx.generic.dst_port {
                    pkt.set_destination(*new_dst);
                }
            }
            (ValidUlp::IcmpV4(pkt), Some(tx))
                if pkt.ty() == IcmpV4Type::ECHO_REQUEST
                    || pkt.ty() == IcmpV4Type::ECHO_REPLY =>
            {
                if let Some(new_id) = tx.icmp_id {
                    pkt.rest_of_hdr_mut()[..2]
                        .copy_from_slice(&new_id.to_be_bytes())
                }
            }
            (ValidUlp::IcmpV6(pkt), Some(tx))
                if pkt.ty() == IcmpV6Type::ECHO_REQUEST
                    || pkt.ty() == IcmpV6Type::ECHO_REPLY =>
            {
                if let Some(new_id) = tx.icmp_id {
                    pkt.rest_of_hdr_mut()[..2]
                        .copy_from_slice(&new_id.to_be_bytes())
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum CompiledEncap {
    /// All outer layers of the packet should be removed.
    Pop,
    // TODO: can we cache these in an Arc'd buffer?
    /// A full set of outer layers which should be pushed in front of the
    /// packet after field modifications are applied.
    Push {
        /// Outer Ethernet header.
        eth: EtherMeta,
        /// Outer IP header, including extensions.
        ip: IpPush,
        /// Outer encap layer(s).
        encap: EncapMeta,
        /// A cached serialised form of `(eth, ip, encap)`.
        bytes: Vec<u8>,
        /// The offset of the payload/total length field in the IP header.
        l3_len_offset: usize,
        /// Bytes consumed by the IP header and/or its extensions which must
        /// be accounted for in the payload/total length.
        l3_extra_bytes: usize,
        /// The offset of the total length field in the UDP header.
        l4_len_offset: usize,
        /// The number of bytes consumed by encapsulation.
        encap_sz: usize,
        /// Prebuilt offload information for illumos.
        meoi: PresavedMeoi,
    },
}

impl CompiledEncap {
    #[inline]
    pub fn prepend(&self, mut pkt: MsgBlk, ulp_len: usize) -> MsgBlk {
        let Self::Push {
            bytes,
            l3_len_offset,
            l3_extra_bytes,
            l4_len_offset,
            encap_sz,
            ..
        } = self
        else {
            return pkt;
        };

        let mut prepend =
            if pkt.ref_count() > 1 || pkt.head_capacity() < bytes.len() {
                let mut pkt = MsgBlk::new_ethernet(bytes.len());
                pkt.pop_all();
                Some(pkt)
            } else {
                None
            };

        let target = if let Some(prepend) = prepend.as_mut() {
            prepend
        } else {
            &mut pkt
        };

        // Unwrap safety -- we either had enough bytes, or we just allocated them.
        target.write_bytes_front(bytes).unwrap();

        let l4_len = ulp_len + encap_sz;
        let l3_len = l4_len + l3_extra_bytes;

        let l3_len_slot: &mut [u8; core::mem::size_of::<u16>()] = (&mut target
            [*l3_len_offset..l3_len_offset + core::mem::size_of::<u16>()])
            .try_into()
            .expect("exact no bytes");

        *l3_len_slot = u16::try_from(l3_len).unwrap_or(u16::MAX).to_be_bytes();

        let l4_len_slot: &mut [u8; core::mem::size_of::<u16>()] = (&mut target
            [*l4_len_offset..l4_len_offset + core::mem::size_of::<u16>()])
            .try_into()
            .expect("exact no bytes");

        *l4_len_slot = u16::try_from(l4_len).unwrap_or(u16::MAX).to_be_bytes();

        if let Some(mut prepend) = prepend {
            pkt.copy_offload_info_to(&mut prepend);
            prepend.append(pkt);
            prepend
        } else {
            pkt
        }
    }
}

/// The compressed (serialisable) form of a [`mac_ether_offload_info_t`].
#[derive(Copy, Clone, Debug, Deserialize, Serialize)]
pub struct PresavedMeoi {
    pub l2hlen: u8,
    pub l3proto: u16,
    pub l3hlen: u16,
    pub l4proto: u8,
    pub tunhlen: u16,
}

impl PresavedMeoi {
    /// Returns a [`mac_ether_offload_info_t`] with all fields set
    /// apart from `meoi_len`.
    pub fn as_meoi(&self) -> mac_ether_offload_info_t {
        mac_ether_offload_info_t {
            meoi_flags: MacEtherOffloadFlags::L2INFO_SET
                | MacEtherOffloadFlags::L3INFO_SET
                | MacEtherOffloadFlags::L4INFO_SET
                | MacEtherOffloadFlags::TUNINFO_SET,
            meoi_l2hlen: self.l2hlen,
            meoi_l3proto: self.l3proto,
            meoi_l3hlen: self.l3hlen,
            meoi_l4proto: self.l4proto,
            meoi_l4hlen: u8::try_from(Udp::MINIMUM_LENGTH).expect("UDP = 8B"),
            meoi_tuntype: MacTunType::GENEVE,
            meoi_tunhlen: self.tunhlen,

            meoi_len: 0,
        }
    }
}

#[cfg(all(not(feature = "std"), not(test)))]
unsafe extern "C" {
    pub safe fn __dtrace_probe_ht__run(arg: uintptr_t);
}

#[repr(C)]
pub struct ht_run_sdt_arg {
    pub port: *const c_char,
    pub loc: *const c_char,
    pub dir: uintptr_t,
    pub flow_id_before: *const InnerFlowId,
    pub flow_id_after: *const InnerFlowId,
}

pub fn ht_probe(
    port: &CStr,
    loc: &CStr,
    dir: Direction,
    flow_id_before: &InnerFlowId,
    flow_id_after: &InnerFlowId,
) {
    cfg_if! {
        if #[cfg(all(not(feature = "std"), not(test)))] {
            let arg = ht_run_sdt_arg {
                port: port.as_ptr(),
                loc: loc.as_ptr(),
                dir: dir as uintptr_t,
                flow_id_before,
                flow_id_after,
            };

            __dtrace_probe_ht__run(
                &arg as *const ht_run_sdt_arg as uintptr_t
            );
        } else if #[cfg(feature = "usdt")] {
            let port_s = port.to_str().unwrap();
            let loc_c = loc.to_str().unwrap();
            let before_s = flow_id_before.to_string();
            let after_s = flow_id_after.to_string();

            crate::opte_provider::ht__run!(
                || (port_s, loc_c, dir, before_s, after_s)
            );
        } else {
            let (..) = (port, loc, dir, flow_id_before, flow_id_after);
        }
    }
}

impl HdrTransform {
    /// The "identity" header transformation; one which leaves the
    /// header as-is.
    pub fn identity(name: &str) -> Self {
        Self {
            name: name.to_string(),
            outer_ether: HeaderAction::Ignore,
            outer_ip: HeaderAction::Ignore,
            outer_encap: HeaderAction::Ignore,
            inner_ether: HeaderAction::Ignore,
            inner_ip: HeaderAction::Ignore,
            inner_ulp: UlpHeaderAction::Ignore,
        }
    }

    /// Run this header transformation against the passed in
    /// [`PacketData`], mutating it in place.
    ///
    /// Returns whether the inner checksum needs recomputed.
    ///
    /// # Errors
    ///
    /// If there is an [`HeaderAction::Modify`], but no metadata is
    /// present for that particular header, then a
    /// [`HdrTransformError::MissingHeader`] is returned.
    pub fn run<T: Read + Pullup>(
        &self,
        meta: &mut PacketData<T>,
    ) -> Result<bool, HdrTransformError>
    where
        T::Chunk: ByteSliceMut,
    {
        self.outer_ether
            .act_on_option::<InlineHeader<Ethernet, ValidEthernet<_>>, _>(
                &mut meta.headers.outer_eth,
            )
            .map_err(Self::err_fn("outer ether"))?;

        self.outer_ip
            .act_on_option::<L3<_>, _>(&mut meta.headers.outer_l3)
            .map_err(Self::err_fn("outer IP"))?;

        self.outer_encap
            .act_on_option(&mut meta.headers.outer_encap)
            .map_err(Self::err_fn("outer encap"))?;

        <EthernetPacket<_> as Transform<EthernetPacket<_>, _, _>>::act_on(
            &mut meta.headers.inner_eth,
            &self.inner_ether,
        )
        .map_err(Self::err_fn("inner eth"))?;

        let l3_dirty = self
            .inner_ip
            .act_on_option::<L3<_>, _>(&mut meta.headers.inner_l3)
            .map_err(Self::err_fn("inner IP"))?;

        let ulp_dirty = self
            .inner_ulp
            .run(&mut meta.headers.inner_ulp)
            .map_err(Self::err_fn("inner ULP"))?;

        Ok(l3_dirty || ulp_dirty)
    }

    fn err_fn(
        header: &'static str,
    ) -> impl FnOnce(HeaderActionError) -> HdrTransformError {
        move |e| -> HdrTransformError {
            match e {
                HeaderActionError::MissingHeader => {
                    HdrTransformError::MissingHeader(header)
                }
                HeaderActionError::CantPop => {
                    HdrTransformError::CantPop(header)
                }
                HeaderActionError::MalformedExtension => {
                    HdrTransformError::MalformedExtension(header)
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum HdrTransformError {
    MissingHeader(&'static str),
    CantPop(&'static str),
    MalformedExtension(&'static str),
}

/// An error allocating a handle to a finite resource.
#[derive(Debug)]
pub enum ResourceError {
    /// The resource pool is exhausted.
    Exhausted,
    /// The provided key or requested entry doesn't match the resource pool.
    NoMatch(String),
    /// During a restore, the requested resource is already in use.
    InUse(String),
}

impl ResourceError {
    pub fn report_str(&self) -> String {
        match self {
            ResourceError::Exhausted => String::from("Resource exhausted"),
            ResourceError::NoMatch(item) => {
                format!("No match for resource {item}")
            }
            ResourceError::InUse(item) => {
                format!("Resource {item} is in use")
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum GenDescError {
    ResourceExhausted { name: String },
    Unexpected { msg: String },
}

pub type GenDescResult = ActionResult<Arc<dyn ActionDesc>, GenDescError>;

pub trait StatefulAction: Display + Send + Sync {
    /// Generate an [`ActionDesc`] based on the [`InnerFlowId`] and
    /// [`ActionMeta`]. This action may also add, remove, or modify
    /// metadata to communicate data to downstream actions.
    ///
    /// # Errors
    ///
    /// * [`GenDescError::ResourceExhausted`]: This action relies on a
    ///   dynamic resource which has been exhausted.
    ///
    /// * [`GenDescError::Unexpected`]: This action encountered an
    ///   unexpected error while trying to generate a descriptor.
    fn gen_desc(
        &self,
        flow_id: &InnerFlowId,
        pkt: &Packet<MblkFullParsed>,
        meta: &ActionMeta,
    ) -> GenDescResult;

    fn implicit_preds(&self) -> (Vec<Predicate>, Vec<DataPredicate>);

    /// Recreate an action descriptor from exported data.
    ///
    /// Returns `None` if the `spec` isn't of the right type for this action.
    /// Returns an error if the import failed, e.g., because it referred to
    /// resources that the object importing the descriptor doesn't have.
    fn import_desc(
        &self,
        _kind: ActionDescKind,
        _flow_in: &InnerFlowId,
        _flow_out: &InnerFlowId,
    ) -> Option<Result<Arc<dyn ActionDesc>, ImportError>> {
        None
    }
}

#[derive(Clone, Debug)]
pub enum GenHtError {
    ResourceExhausted { name: String },
    Unexpected { msg: String },
}

pub type GenHtResult = ActionResult<HdrTransform, GenHtError>;

pub trait StaticAction: Display + Send + Sync {
    fn gen_ht(
        &self,
        dir: Direction,
        flow_id: &InnerFlowId,
        packet_meta: &MblkPacketData,
        action_meta: &mut ActionMeta,
    ) -> GenHtResult;

    /// Return the predicates implicit to this action.
    ///
    /// Return both the header [`Predicate`] list and
    /// [`DataPredicate`] list implicit to this action. An empty list
    /// implies there are no implicit predicates of that type.
    fn implicit_preds(&self) -> (Vec<Predicate>, Vec<DataPredicate>);
}

pub type ModMetaResult = ActionResult<(), String>;

/// A meta action is one that's only goal is to modify the action
/// metadata in some way. That is, it has no transformation to make on
/// the packet, only add/modify/remove metadata for use by later
/// layers.
pub trait MetaAction: Display + Send + Sync {
    /// Return the predicates implicit to this action.
    ///
    /// Return both the header [`Predicate`] list and
    /// [`DataPredicate`] list implicit to this action. An empty list
    /// implies there are no implicit predicates of that type.
    fn implicit_preds(&self) -> (Vec<Predicate>, Vec<DataPredicate>);

    fn mod_meta(
        &self,
        flow_id: &InnerFlowId,
        meta: &mut ActionMeta,
    ) -> ModMetaResult;
}

#[derive(Debug)]
pub enum GenErr {
    Malformed,
    MissingMeta,
    Unexpected(String),
}

impl From<smoltcp::wire::Error> for GenErr {
    fn from(_err: smoltcp::wire::Error) -> Self {
        Self::Malformed
    }
}

pub type GenPacketResult = ActionResult<MsgBlk, GenErr>;

/// An error while generating a [`BodyTransform`].
#[derive(Clone, Debug)]
pub enum GenBtError {
    ParseBody(String),
}

impl From<smoltcp::wire::Error> for GenBtError {
    fn from(e: smoltcp::wire::Error) -> Self {
        Self::ParseBody(format!("{e}"))
    }
}

/// A hairpin action is one that generates a new packet based on the
/// current inbound/outbound packet, and then "hairpins" that new
/// packet back to the source of the original packet.
///
/// For example, you could use this to hairpin an ARP Reply in response
/// to a guest's ARP request.
pub trait HairpinAction: Display + Send + Sync {
    /// Generate a [`Packet`] to hairpin back to the source. The
    /// `meta` argument holds the packet metadata, including any
    /// modifications made by previous layers up to this point.
    /// This also provides access to a reader over the packet body,
    /// positioned after the parsed metadata.
    fn gen_packet(&self, meta: &MblkPacketData) -> GenPacketResult;

    /// Return the predicates implicit to this action.
    ///
    /// Return both the header [`Predicate`] list and
    /// [`DataPredicate`] list implicit to this action. An empty list
    /// implies there are no implicit predicates of that type.
    fn implicit_preds(&self) -> (Vec<Predicate>, Vec<DataPredicate>);
}

#[derive(Debug)]
pub enum AllowOrDeny<T> {
    Allow(T),
    Deny,
}

pub type ActionResult<T, E> = Result<AllowOrDeny<T>, E>;

/// The action taken in response to a single packet.
#[derive(Clone)]
pub enum Action {
    /// Allow the packet to pass.
    ///
    /// This is equivalent to a [`Self::Static`] action using [`Identity`].
    Allow,

    /// Handle the packet on an individual level, outside of the usual
    /// flow processing. This results in a call to the
    /// [`super::NetworkImpl::handle_pkt()`] callback.
    ///
    /// In this case we do not treat the packet as part of a flow, but
    /// rather handle it on an individual basis. This action is
    /// terminal; upon execution there is no return to rule
    /// processing. It's at the sole discretion of the handler as to
    /// what response is taken to the matched packet.
    HandlePacket,

    /// Allow the packet to pass, creating a pair of flow table entries.
    ///
    /// This is a more efficient alternative to a [`Self::Stateful`]
    /// action using [`Identity`].
    StatefulAllow,

    /// Deny the packet, causing it to be dropped.
    Deny,

    /// This action manipulates the action metadata in some way.
    Meta(Arc<dyn MetaAction>),

    /// A static action is used to perform transformations without the
    /// need for holding a resource descriptor or creating a pair of
    /// flow table entries.
    Static(Arc<dyn StaticAction>),

    /// A stateful action is used when a hold needs to be made against
    /// a resource or a pair of flow table entries are needed (or
    /// both). E.g., a flow that needs to acquire a port for SNAT.
    Stateful(Arc<dyn StatefulAction>),

    /// A hairpin action generates a response packet and "hairpins" it
    /// back to the source.
    Hairpin(Arc<dyn HairpinAction>),
}

impl Action {
    pub fn implicit_preds(&self) -> (Vec<Predicate>, Vec<DataPredicate>) {
        match self {
            Self::Allow => (vec![], vec![]),
            Self::StatefulAllow => (vec![], vec![]),
            // The entire point of a Deny action is for the consumer
            // to specify which types of packets it wants to deny,
            // which means the predicates are always purely explicit.
            Self::Deny => (vec![], vec![]),
            Self::HandlePacket => (vec![], vec![]),
            Self::Meta(act) => act.implicit_preds(),
            Self::Static(act) => act.implicit_preds(),
            Self::Stateful(act) => act.implicit_preds(),
            Self::Hairpin(act) => act.implicit_preds(),
        }
    }

    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny)
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub enum ActionDump {
    Allow,
    StatefulAllow,
    Deny,
    HandlePacket,
    Meta(String),
    Static(String),
    Stateful(String),
    Hairpin(String),
}

impl From<&Action> for ActionDump {
    fn from(action: &Action) -> Self {
        match action {
            Action::Allow => Self::Allow,
            Action::StatefulAllow => Self::StatefulAllow,
            Action::Deny => Self::Deny,
            Action::HandlePacket => Self::HandlePacket,
            Action::Meta(ma) => Self::Meta(ma.to_string()),
            Action::Static(sa) => Self::Static(sa.to_string()),
            Action::Stateful(sa) => Self::Stateful(sa.to_string()),
            Action::Hairpin(ha) => Self::Hairpin(ha.to_string()),
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Allow => write!(f, "Allow"),
            Self::StatefulAllow => write!(f, "Stateful Allow"),
            Self::Deny => write!(f, "Deny"),
            Self::HandlePacket => write!(f, "Handle Packet"),
            Self::Meta(a) => write!(f, "Meta: {a}"),
            Self::Static(a) => write!(f, "Static: {a}"),
            Self::Stateful(a) => write!(f, "Stateful: {a}"),
            Self::Hairpin(a) => write!(f, "Hairpin: {a}"),
        }
    }
}

impl fmt::Debug for Action {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "todo: implement Debug for Action")
    }
}

// TODO Use const generics to make this array?
#[derive(Clone, Debug)]
pub struct RulePredicates {
    hdr_preds: Vec<Predicate>,
    data_preds: Vec<DataPredicate>,
}

impl PartialEq for RulePredicates {
    /// Rule predicates are equal when both contain identical sets of
    /// header and data predicates.
    fn eq(&self, other: &Self) -> bool {
        if self.hdr_preds.len() != other.hdr_preds.len() {
            return false;
        }

        if self.data_preds.len() != other.data_preds.len() {
            return false;
        }

        for hp in &self.hdr_preds {
            if !other.hdr_preds.contains(hp) {
                return false;
            }
        }

        for dp in &self.data_preds {
            if !other.data_preds.contains(dp) {
                return false;
            }
        }

        true
    }
}

impl Eq for RulePredicates {}

pub trait RuleState {}

#[derive(Clone, Debug)]
pub struct Ready {
    hdr_preds: Vec<Predicate>,
    data_preds: Vec<DataPredicate>,
}
impl RuleState for Ready {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finalized {
    preds: Option<RulePredicates>,
}
impl RuleState for Finalized {}

#[derive(Clone, Debug)]
pub struct Rule<S: RuleState> {
    state: S,
    action: Action,
    priority: u16,
}

impl PartialEq for Rule<Finalized> {
    fn eq(&self, other: &Self) -> bool {
        self.state.preds == other.state.preds
    }
}

impl Eq for Rule<Finalized> {}

impl<S: RuleState> Rule<S> {
    pub fn action(&self) -> &Action {
        &self.action
    }
}

impl Rule<Ready> {
    /// Create a new rule.
    ///
    /// Create a new rule with the given priority and [`Action`]. Add
    /// any implicit predicates dictated by the action. Additional
    /// predicates may be added along with the action's implicit ones.
    pub fn new(priority: u16, action: Action) -> Self {
        let (hdr_preds, data_preds) = action.implicit_preds();

        Rule { state: Ready { hdr_preds, data_preds }, action, priority }
    }

    /// Create a new rule that matches anything.
    ///
    /// The same as [`Rule::new()`] + [`Rule::clear_preds()`] with the
    /// additional effect of moving directly to the [`Finalized`]
    /// state; preventing any chance for adding a predicate. This is
    /// useful for making intentions clear that this rule is to match
    /// anything.
    pub fn match_any(priority: u16, action: Action) -> Rule<Finalized> {
        Rule { state: Finalized { preds: None }, action, priority }
    }

    /// Add a single [`Predicate`] to the end of the list.
    pub fn add_predicate(&mut self, pred: Predicate) {
        self.state.hdr_preds.push(pred);
    }

    /// Append a list of [`Predicate`]s to the existing list.
    pub fn add_predicates(&mut self, preds: Vec<Predicate>) {
        for p in preds {
            self.state.hdr_preds.push(p);
        }
    }

    /// Add a single [`DataPredicate`] to the end of the list.
    pub fn add_data_predicate(&mut self, pred: DataPredicate) {
        self.state.data_preds.push(pred)
    }

    /// Clear all header and data predicates.
    ///
    /// For the rare occasion that you want to disregard an [`Action`]'s
    /// implicit predicates.
    pub fn clear_preds(&mut self) {
        self.state.hdr_preds.clear();
        self.state.data_preds.clear();
    }

    /// Finalize the rule; locking all predicates in stone.
    pub fn finalize(self) -> Rule<Finalized> {
        let preds = if self.state.hdr_preds.is_empty()
            && self.state.data_preds.is_empty()
        {
            None
        } else {
            Some(RulePredicates {
                hdr_preds: self.state.hdr_preds,
                data_preds: self.state.data_preds,
            })
        };

        Rule {
            state: Finalized { preds },
            priority: self.priority,
            action: self.action,
        }
    }
}

impl Rule<Finalized> {
    pub fn is_match(
        &self,
        meta: &MblkPacketData,
        action_meta: &ActionMeta,
    ) -> bool {
        #[cfg(debug_assertions)]
        {
            if let Some(preds) = &self.state.preds
                && preds.hdr_preds.is_empty()
                && preds.data_preds.is_empty()
            {
                panic!(
                    "bug: RulePredicates must have at least one \
                        predicate"
                );
            }
        }

        match &self.state.preds {
            // A rule with no predicates always matches.
            None => true,

            Some(preds) => {
                for p in &preds.hdr_preds {
                    if !p.is_match(meta, action_meta) {
                        return false;
                    }
                }

                for p in &preds.data_preds {
                    if !p.is_match(meta) {
                        return false;
                    }
                }

                true
            }
        }
    }

    pub fn priority(&self) -> u16 {
        self.priority
    }
}

impl From<&Rule<Finalized>> for RuleDump {
    fn from(rule: &Rule<Finalized>) -> Self {
        let predicates = rule.state.preds.as_ref().map_or(vec![], |rp| {
            rp.hdr_preds.iter().map(ToString::to_string).collect()
        });
        let data_predicates = rule.state.preds.as_ref().map_or(vec![], |rp| {
            rp.data_preds.iter().map(|v| v.to_string()).collect()
        });

        RuleDump {
            priority: rule.priority,
            predicates,
            data_predicates,
            action: rule.action.to_string(),
        }
    }
}

#[test]
fn rule_matching() {
    use crate::engine::GenericUlp;
    use crate::engine::ip::v4::Ipv4;
    use crate::engine::ip::v4::Ipv4Mut;
    use crate::engine::predicate::Ipv4AddrMatch;
    use crate::engine::predicate::Predicate;
    use ingot::ethernet::Ethertype;
    use ingot::ip::IpProtocol;
    use ingot::tcp::Tcp;
    use ingot::types::HeaderLen;

    let action = Identity::new("rule_matching");
    let mut r1 = Rule::new(1, Action::Static(Arc::new(action)));
    let src_ip = "10.11.11.100".parse().unwrap();
    let src_port = "1026".parse().unwrap();
    let dst_ip = "52.10.128.69".parse().unwrap();
    let dst_port = "443".parse().unwrap();
    // There is no DataPredicate usage in this test, so this pkt/rdr
    // can be bogus.
    let tcp = Tcp {
        source: src_port,
        destination: dst_port,
        window_size: 64240,
        ..Default::default()
    };
    let ip4 = Ipv4 {
        source: src_ip,
        destination: dst_ip,
        protocol: IpProtocol::TCP,
        total_len: (Ipv4::MINIMUM_LENGTH + tcp.packet_length()) as u16,
        ..Default::default()
    };

    let eth = Ethernet { ethertype: Ethertype::IPV4, ..Default::default() };

    let mut pkt_m = MsgBlk::new_ethernet_pkt((&eth, &ip4, &tcp));
    let mut pkt = Packet::parse_outbound(pkt_m.iter_mut(), GenericUlp {})
        .unwrap()
        .to_full_meta();
    pkt.compute_checksums();
    let meta = pkt.meta();

    r1.add_predicate(Predicate::InnerSrcIp4(vec![Ipv4AddrMatch::Exact(
        src_ip,
    )]));
    let r1 = r1.finalize();

    let ameta = ActionMeta::new();
    assert!(r1.is_match(meta, &ameta));

    let new_src_ip = "10.11.11.99".parse().unwrap();

    let meta = pkt.meta_mut();
    if let Some(L3::Ipv4(v4)) = &mut meta.headers.inner_l3 {
        v4.set_source(new_src_ip);
    }

    assert!(!r1.is_match(meta, &ameta));
}
