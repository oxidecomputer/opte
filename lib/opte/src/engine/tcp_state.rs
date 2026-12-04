// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Copyright 2025 Oxide Computer Company

//! Basic TCP state machine.

use super::packet::InnerFlowId;
use core::ffi::CStr;
use core::fmt;
use core::fmt::Display;
#[cfg(all(not(feature = "std"), not(test)))]
use illumos_sys_hdrs::uintptr_t;
use ingot::tcp::TcpFlags as IngotTcpFlags;
use ingot::tcp::TcpRef;
use opte_api::Direction;
use opte_api::TcpFlowStateDump;
use opte_api::TcpState;
use zerocopy::ByteSlice;

/// An error processing a TCP flow.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TcpFlowStateError {
    /// Encountered an unexpected TCP segment.
    ///
    /// We have either mishandled state based on reordered/duplicate packets,
    /// or hosts are exhbiting behaviour not accounted for. Such packets should
    /// be logged and allowed to progress.
    UnexpectedSegment {
        direction: Direction,
        flow_id: InnerFlowId,
        state: TcpState,
        flags: u8,
    },
    /// Either side has chosen to send a SYN-carrying packet and establish
    /// a new flow.
    ///
    /// Handlers should clear any flow-specific stats and establish a new
    /// state machine.
    NewFlow {
        direction: Direction,
        flow_id: InnerFlowId,
        state: TcpState,
        flags: u8,
    },
}

impl fmt::Display for TcpFlowStateError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TcpFlowStateError::UnexpectedSegment {
                direction,
                flow_id,
                state,
                flags,
            } => {
                write!(
                    f,
                    "Unexpected TCP segment, \
                    direction: {direction}, flow: {flow_id}, \
                    state: {state}, flags: 0x{flags:x}",
                )
            }
            TcpFlowStateError::NewFlow { direction, flow_id, state, flags } => {
                write!(
                    f,
                    "Flow was reopened early by endpoint, \
                    direction: {direction}, flow: {flow_id}, \
                    state: {state}, flags: 0x{flags:x}",
                )
            }
        }
    }
}

/// Tracks TCP-specific flow state. Specifically it tracks which TCP
/// state the flow is currently in as well as the seq/ack values in
/// each direction.
///
/// The choice of wrapping the seq/ack numbers in `Option` might seem
/// odd. The idea is to prevent bugs as much as possible. When a new
/// connection starts, the SYN will contain the ISN for the side that
/// sent the initial segment. For the other side's ISN we could use 0
/// as a sentinel value, and that would probably be fine, but 0 is
/// also a valid sequence number. Using `Option` means we know for
/// sure if a seq/ack number has actually been set.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TcpFlowState {
    tcp_state: TcpState,
    guest_seq: Option<u32>,
    guest_ack: Option<u32>,
    remote_seq: Option<u32>,
    remote_ack: Option<u32>,
}

impl From<TcpFlowState> for TcpFlowStateDump {
    fn from(tfs: TcpFlowState) -> Self {
        Self {
            tcp_state: tfs.tcp_state,
            guest_seq: tfs.guest_seq,
            guest_ack: tfs.guest_ack,
            remote_seq: tfs.remote_seq,
            remote_ack: tfs.remote_ack,
        }
    }
}

impl Display for TcpFlowState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{} {:?} {:?} {:?} {:?}",
            self.tcp_state,
            self.guest_seq,
            self.guest_ack,
            self.remote_seq,
            self.remote_ack
        )
    }
}

impl Default for TcpFlowState {
    fn default() -> Self {
        Self::new()
    }
}

/// Packet fields the TCP state machine reads. Building this does not
/// touch the original packet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TcpSegmentInfo {
    pub flags: IngotTcpFlags,
    pub seq: u32,
    pub ack: u32,
}

/// Counter increments for one segment. Applied only when the caller
/// commits a [`TcpTransition`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TcpCounterDelta {
    pub segs_in: u64,
    pub segs_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl TcpCounterDelta {
    fn for_segment(dir: Direction, pkt_len: u64) -> Self {
        match dir {
            Direction::In => {
                Self { segs_in: 1, bytes_in: pkt_len, ..Self::default() }
            }
            Direction::Out => {
                Self { segs_out: 1, bytes_out: pkt_len, ..Self::default() }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn apply(
        self,
        segs_in: &mut u64,
        segs_out: &mut u64,
        bytes_in: &mut u64,
        bytes_out: &mut u64,
    ) {
        *segs_in += self.segs_in;
        *segs_out += self.segs_out;
        *bytes_in += self.bytes_in;
        *bytes_out += self.bytes_out;
    }
}

/// What a committed transition does to the flow, including seq/ack
/// updates that historically landed before an error return.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum TcpTransitionOutcome {
    /// The FSM accepts the segment. `state` may equal the previous state.
    Advanced(TcpState),
    /// The segment starts a replacement flow. Seq/ack are still updated.
    NewFlow(TcpFlowStateError),
    /// The segment is unexpected. Seq/ack are still updated and the
    /// FSM state is left unchanged.
    UnexpectedSegment(TcpFlowStateError),
}

/// A diagnostic that must be emitted only while publishing a transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpFlowProbe {
    /// `tcp-flow-state`. `from` is the FSM state before publication.
    StateChange { from: TcpState, to: TcpState },
    /// `tcp-flow-drop`. Emitted after seq/ack are stored and while the
    /// FSM field is still the pre-transition state.
    Drop { flags: u8 },
}

/// Private result of running one segment against a snapshot.
///
/// Holding this value has no effect on shared flow state, probes, or
/// flow-table entries.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct TcpTransition {
    /// State after seq/ack updates and, on [`TcpTransitionOutcome::Advanced`],
    /// the FSM write.
    pub next: TcpFlowState,
    pub counters: TcpCounterDelta,
    pub direction: Direction,
    pub outcome: TcpTransitionOutcome,
    /// Flow probe emitted by [`TcpFlowState::publish`], if any.
    pub flow_probe: Option<TcpFlowProbe>,
    /// `tcp-err` payload. The port emits this after the atomic state
    /// mirror is stored, while both directional locks are still held.
    pub error_probe: Option<TcpFlowStateError>,
}

impl TcpFlowState {
    /// Transition the TCP state machine based on the inbound packet
    /// metadata and the current TCP state. If an unexpected
    /// transition occurs, then an error is returned.
    ///
    /// You might notice that we could remove all of the instances of
    /// `return None` and replace them with a single `None` value at
    /// the end of the function; but the author finds it useful to be
    /// explicit for each case.
    fn flow_in(&self, flags: IngotTcpFlags, tcp_ack: u32) -> Option<TcpState> {
        use TcpState::*;

        if flags.contains(IngotTcpFlags::RST) {
            return Some(Closed);
        }

        match self.tcp_state {
            Closed => {
                // We potentially have a legitimate inbound data
                // segment for an ESTABLISHED connection that
                // previously expired in OPTE but is still active in
                // the guest. We immediately move this to the
                // ESTABLISHED state even though that might be a lie.
                // We rely on the fact that the guest will immediately
                // respond with an ACK or RST. In the future we could
                // instead keep this in some type of probationary
                // state (or separate table).
                //
                // Alternately, we've received a SYN-ACK, but don't have
                // state indicating that we sent an initial SYN because
                // the remote half took longer than the incipient expiry
                // period to respond. In this case, this is identical to
                // the transition from `SynSent`.
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(Established);
                }

                // We have a new inbound SYN. We assume for now the
                // guest is listening on the given port by moving to
                // the LISTEN state.
                if flags.contains(IngotTcpFlags::SYN) {
                    return Some(Listen);
                }

                None
            }

            Listen => {
                // If the guest doesn't respond to the first SYN, or
                // the sender never sees the guest's ACK, then the
                // sender may send more SYNs.
                if flags.contains(IngotTcpFlags::SYN) {
                    return Some(Listen);
                }

                None
            }

            // The guest is in active open and waiting for the
            // remote's SYN+ACK.
            SynSent => {
                if flags.contains(IngotTcpFlags::SYN | IngotTcpFlags::ACK) {
                    Some(Established)
                } else {
                    // Could be simultaneous open, but not worrying
                    // about that for now.
                    None
                }
            }

            // The guest is in passive open and waiting for the
            // remote's ACK.
            SynRcvd => {
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(Established);
                }

                // In this case the client is retransmitting its SYN;
                // probably because the guest's SYN+ACK reply got lost
                // or stuck in a buffer somewhere.
                if flags.contains(IngotTcpFlags::SYN) {
                    return Some(SynRcvd);
                }

                // TODO I imagine we could see a retrans of the
                // remote's SYN here.
                None
            }

            Established => {
                if flags.contains(IngotTcpFlags::FIN) {
                    // In this case remote end has initiated the close
                    // and the guest is entering passive close.
                    return Some(CloseWait);
                }

                if flags.contains(IngotTcpFlags::SYN) {
                    // We may have gotten stuck in `Established` due to
                    // a delayed FIN+ACK/ACK at connection close, or
                    // unexpected OS reset/panic.
                    return None;
                }

                // Normal traffic on an ESTABLISHED connection.
                Some(Established)
            }

            // The guest is in passive close.
            CloseWait => {
                // In this case the guest sent an ACK for the remote's
                // FIN, but for some reason the remote didn't get it
                // and did a retransmit. Allow this packet to pass to
                // the guest can know to send another ACK.
                //
                // We could also see an ACK for previous data sent
                // from the guest.
                if flags.intersects(IngotTcpFlags::FIN | IngotTcpFlags::ACK) {
                    return Some(CloseWait);
                }

                None
            }

            // The guest is in passive close.
            LastAck => {
                // There are two potential reasons for this ACK:
                //
                //  1. The remote side is acknowledging our FIN and
                //     this connection should now be considered
                //     CLOSED. This is the case if the remote's ack
                //     covers the guest's seq.
                //
                //  2. We are seeing an ACK from the remote for a
                //     previous data segment. Pass it up to the guest
                //     so it can log the duplicate ACK.
                if flags.contains(IngotTcpFlags::ACK) {
                    if tcp_ack == self.guest_seq.unwrap() + 1 {
                        return Some(Closed);
                    }

                    return Some(LastAck);
                }

                None
            }

            // The guest is in active close.
            FinWait1 => {
                // The remote sent its FIN+ACK together, go straight
                // to TIME_WAIT. The connection is essentially CLOSED
                // at this point.
                //
                // TODO Verify ack number.
                if flags.contains(IngotTcpFlags::FIN | IngotTcpFlags::ACK) {
                    return Some(TimeWait);
                }

                // The remote sent its ACK for out active FIN. We now
                // need to wait for the remote to passive close and
                // send its FIN.
                if flags.contains(IngotTcpFlags::ACK)
                    && tcp_ack == self.guest_seq.unwrap() + 1
                {
                    return Some(FinWait2);
                }

                // Presumably an ACK for some previous data. Let the
                // guest decide.
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(FinWait1);
                }

                // TODO This could be a simultaneous close.
                None
            }

            // The guest is in active close.
            FinWait2 => {
                if flags.contains(IngotTcpFlags::FIN)
                    && tcp_ack == self.guest_seq.unwrap() + 1
                {
                    // In this case the guest was the active closer,
                    // has sent its FIN, and has seen an ACK for that
                    // FIN from the passive side. This is the passive
                    // side's FIN. In this case the connection is
                    // officially closed and we enter TIME_WAIT.
                    return Some(TimeWait);
                }

                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(FinWait2);
                }

                None
            }

            // The guest is in active close.
            TimeWait => {
                // The guest is receiving additional copies of FIN for
                // remote's passive close.
                if flags.contains(IngotTcpFlags::FIN) {
                    return Some(TimeWait);
                }

                // TODO We haven't implemented simultaneous close yet,
                // so I'm not sure why we would get an ACK in the
                // TIME_WAIT state. But for now I allow it to make
                // progress.
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(TimeWait);
                }

                None
            }
        }
    }

    /// You might notice that we could remove all of the instances of
    /// `return None` and replace them with a single `None` value at
    /// the end of the function; but the author finds it useful to be
    /// explicit for each case.
    fn flow_out(&self, flags: IngotTcpFlags) -> Option<TcpState> {
        use TcpState::*;

        if flags.contains(IngotTcpFlags::RST) {
            return Some(Closed);
        }

        match self.tcp_state {
            Closed => {
                // The guest is trying to create a new outbound
                // connection.
                if flags.contains(IngotTcpFlags::SYN) {
                    return Some(SynSent);
                }

                // The guest is responding to a data segment,
                // immediately move to established.
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(Established);
                }

                None
            }

            // This is our initial state for a potential passive open.
            // In this case the guest process is responding to the
            // remote client with SYN+ACK.
            Listen => {
                if flags.contains(IngotTcpFlags::SYN | IngotTcpFlags::ACK) {
                    return Some(SynRcvd);
                }

                None
            }

            SynSent => {
                // In this case we are retransmitting the SYN packet.
                if flags.contains(IngotTcpFlags::SYN) {
                    return Some(SynSent);
                }

                None
            }

            SynRcvd => {
                // In this case the guest is retransmitting the
                // SYN+ACK from its SYN_RCVD state.
                if flags.contains(IngotTcpFlags::SYN | IngotTcpFlags::ACK) {
                    return Some(SynRcvd);
                }

                None
            }

            // TODO passive close
            Established => {
                if flags.contains(IngotTcpFlags::FIN) {
                    return Some(FinWait1);
                }

                if flags.contains(IngotTcpFlags::SYN) {
                    return None;
                }

                Some(Established)
            }

            // The guest is in active close.
            FinWait1 => {
                // The guest is resending its FIN to the remote to
                // indicate its active close.
                if flags.contains(IngotTcpFlags::FIN) {
                    return Some(FinWait1);
                }

                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(FinWait1);
                }

                None
            }

            // The guest in in active close.
            FinWait2 => {
                // The guest has closed its side but the remote might
                // still be sending data, make sure to allow ACKs get
                // out.
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(FinWait2);
                }

                None
            }

            // The guest is in active close.
            TimeWait => {
                // As far was the guest is concerned this connection
                // is CLOSED. However, while in this state the guest
                // will send ACKs to let the remote know we got its
                // passive FIN. Eventually this connection will time
                // out on the guest and in that case an RST reply is
                // sent. Or this flow will expire.
                if flags.contains(IngotTcpFlags::ACK) {
                    return Some(TimeWait);
                }

                None
            }

            // The guest is in a passive close state.
            CloseWait => {
                // The guest is performing its half of the passive
                // close now.
                if flags.contains(IngotTcpFlags::FIN) {
                    return Some(LastAck);
                }

                // The guest could be sending ACKs or data here while
                // it finishes up its half of the connection. I'm not
                // sure there's anything else to really check for
                // explicitly.
                Some(CloseWait)
            }

            // The guest is in a passive close state.
            LastAck => {
                // The guest is either reacknowledging the remote's
                // FIN or resending its own FIN to the remote.
                if flags.intersects(IngotTcpFlags::FIN | IngotTcpFlags::ACK) {
                    return Some(LastAck);
                }

                None
            }
        }
    }

    pub fn new() -> Self {
        Self {
            tcp_state: TcpState::Closed,
            guest_seq: None,
            guest_ack: None,
            remote_seq: None,
            remote_ack: None,
        }
    }

    /// Compute the effect of one segment on a private copy.
    ///
    /// This does not modify `self`, emit probes, or publish shared
    /// state. The caller applies the result with [`Self::publish`]
    /// while it holds the locks that result requires. There is no
    /// compare-and-swap and no in-flight speculative commit.
    ///
    /// `pkt_len` is included only in [`TcpTransition::counters`]. The
    /// FSM result does not depend on it. Sequence and acknowledgement
    /// numbers are updated in `transition.next` even when the outcome
    /// is [`TcpTransitionOutcome::UnexpectedSegment`] or
    /// [`TcpTransitionOutcome::NewFlow`].
    pub(crate) fn speculate(
        &self,
        segment: &TcpSegmentInfo,
        dir: Direction,
        flow_id: &InnerFlowId,
        pkt_len: u64,
    ) -> TcpTransition {
        let curr_state = self.tcp_state;
        let flags = segment.flags;
        let ack = segment.ack;

        // `flow_in` / `flow_out` only read the FSM and stored seq/ack.
        // A `None` result is an unexpected transition. `Some` may name
        // the same state the flow is already in.
        let decision = match dir {
            Direction::In => self.flow_in(flags, ack),
            Direction::Out => self.flow_out(flags),
        };

        let mut next = *self;
        match dir {
            Direction::In => {
                next.remote_seq = Some(segment.seq);
                if flags.contains(IngotTcpFlags::ACK) {
                    next.remote_ack = Some(ack);
                }
            }
            Direction::Out => {
                next.guest_seq = Some(segment.seq);
                if flags.contains(IngotTcpFlags::ACK) {
                    next.guest_ack = Some(ack);
                }
            }
        }

        let counters = TcpCounterDelta::for_segment(dir, pkt_len);

        match decision {
            Some(new_state) => {
                let flow_probe = (new_state != curr_state).then_some(
                    TcpFlowProbe::StateChange {
                        from: curr_state,
                        to: new_state,
                    },
                );
                next.tcp_state = new_state;
                TcpTransition {
                    next,
                    counters,
                    direction: dir,
                    outcome: TcpTransitionOutcome::Advanced(new_state),
                    flow_probe,
                    error_probe: None,
                }
            }

            // The guest/other endpoint has determined it's safe to reuse
            // a port combination for a new flow before OPTE did.
            // This can come from several sources:
            // - Linux / Illumos default the TIME-WAIT state to 60s
            //   vs. our/Win/Mac's (conservative) 120s. This could
            //   be tuned lower still by users.
            // - Application code in the guest sets SO_REUSEADDR.
            // - `tcp_tw_reuse`, or other timestamp-based checks
            //   recommended in RFC 6191.
            // We could theoretically parse and replicate timestamp
            // based logic, but we can't predict how a guest
            // will behave with regard to a static timer.
            // We don't care about direction because any guest-initiated
            // close (active or simul) will leave a flow in TIME-WAIT, which
            // is the most common case. If the guest is not yet ready, we expect
            // it will send its own RST in response.
            None if flags.contains(IngotTcpFlags::SYN) => {
                let error = TcpFlowStateError::NewFlow {
                    direction: dir,
                    flow_id: *flow_id,
                    state: curr_state,
                    flags: flags.bits(),
                };
                TcpTransition {
                    next,
                    counters,
                    direction: dir,
                    outcome: TcpTransitionOutcome::NewFlow(error),
                    flow_probe: None,
                    error_probe: None,
                }
            }

            None => {
                let error = TcpFlowStateError::UnexpectedSegment {
                    direction: dir,
                    flow_id: *flow_id,
                    state: curr_state,
                    flags: flags.bits(),
                };
                TcpTransition {
                    next,
                    counters,
                    direction: dir,
                    outcome: TcpTransitionOutcome::UnexpectedSegment(error),
                    flow_probe: Some(TcpFlowProbe::Drop {
                        flags: flags.bits(),
                    }),
                    error_probe: Some(error),
                }
            }
        }
    }

    /// Store `transition` and emit its flow probe, if it has one.
    ///
    /// Seq/ack are stored before the probe. The FSM field is stored
    /// after the probe, so a state-change probe still observes the
    /// previous state. This does not emit `tcp-err`, mark the flow
    /// dead, or touch the UFT.
    pub(crate) fn publish(
        &mut self,
        port: &CStr,
        flow_id: &InnerFlowId,
        transition: &TcpTransition,
    ) -> Result<TcpState, TcpFlowStateError> {
        self.guest_seq = transition.next.guest_seq;
        self.guest_ack = transition.next.guest_ack;
        self.remote_seq = transition.next.remote_seq;
        self.remote_ack = transition.next.remote_ack;

        if let Some(probe) = transition.flow_probe {
            match probe {
                TcpFlowProbe::StateChange { to, .. } => {
                    self.tcp_flow_state_probe(port, flow_id, to);
                }
                TcpFlowProbe::Drop { flags } => {
                    self.tcp_flow_drop_probe(
                        port,
                        flow_id,
                        transition.direction,
                        flags,
                    );
                }
            }
        }

        self.tcp_state = transition.next.tcp_state;

        match transition.outcome {
            TcpTransitionOutcome::Advanced(state) => Ok(state),
            TcpTransitionOutcome::NewFlow(error)
            | TcpTransitionOutcome::UnexpectedSegment(error) => Err(error),
        }
    }

    /// Run one segment and publish it immediately.
    ///
    /// This is the historical entry point. Counter updates and the
    /// `tcp-err` probe are applied by the flow-table caller, which has
    /// the packet length and emits `tcp-err` after the state mirror.
    pub fn process<V: ByteSlice>(
        &mut self,
        port: &CStr,
        dir: Direction,
        flow_id: &InnerFlowId,
        tcp: &impl TcpRef<V>,
    ) -> Result<TcpState, TcpFlowStateError> {
        let segment = TcpSegmentInfo {
            flags: tcp.flags(),
            seq: tcp.sequence(),
            ack: tcp.acknowledgement(),
        };
        let transition = self.speculate(&segment, dir, flow_id, 0);
        self.publish(port, flow_id, &transition)
    }

    // This probe fires anytime the TCP state machine determines a
    // packet should be dropped.
    pub fn tcp_flow_drop_probe(
        &self,
        port: &CStr,
        flow_id: &InnerFlowId,
        dir: Direction,
        flags: u8,
    ) {
        #[cfg(test)]
        tests::record_drop_probe(self.tcp_state, flags);

        cfg_if! {
            if #[cfg(all(not(feature = "std"), not(test)))] {
                let state = tcp_flow_state_sdt_arg::from(self);

                __dtrace_probe_tcp__flow__drop(
                    port.as_ptr() as uintptr_t,
                    flow_id,
                    &state as *const tcp_flow_state_sdt_arg as uintptr_t,
                    dir as uintptr_t,
                    flags as uintptr_t,
                );
            } else if #[cfg(feature = "usdt")] {
                use std::string::ToString;

                let port_s = port.to_str().unwrap();
                let flow_s = flow_id.to_string();
                let state_s = self.to_string();
                let dir_s = dir.to_string();
                let flags_s = flags.to_string();

                crate::opte_provider::tcp__flow__state!(
                    || (port_s, flow_s, state_s, dir_s, flags_s)
                );
            } else {
                let (..) = (port, flow_id, dir, flags);
            }
        }
    }

    // This probe fires anytime the TCP flow changes state.
    fn tcp_flow_state_probe(
        &self,
        port: &CStr,
        flow_id: &InnerFlowId,
        new_state: TcpState,
    ) {
        #[cfg(test)]
        tests::record_state_probe(self.tcp_state, new_state);

        cfg_if! {
            if #[cfg(all(not(feature = "std"), not(test)))] {
                __dtrace_probe_tcp__flow__state(
                    port.as_ptr() as uintptr_t,
                    flow_id,
                    self.tcp_state as uintptr_t,
                    new_state as uintptr_t,
                );
            } else if #[cfg(feature = "usdt")] {
                use std::string::ToString;

                let port_s = port.to_str().unwrap();
                let flow_s = flow_id.to_string();
                let curr_s = self.tcp_state.to_string();
                let new_s = new_state.to_string();
                crate::opte_provider::tcp__flow__state!(
                    || (port_s, flow_s, curr_s, new_s)
                );
            } else {
                let (..) = (port, flow_id, new_state);
            }
        }
    }

    pub fn tcp_state(&self) -> TcpState {
        self.tcp_state
    }

    pub(crate) fn guest_seq(&self) -> Option<u32> {
        self.guest_seq
    }

    pub(crate) fn guest_ack(&self) -> Option<u32> {
        self.guest_ack
    }

    pub(crate) fn remote_seq(&self) -> Option<u32> {
        self.remote_seq
    }

    pub(crate) fn remote_ack(&self) -> Option<u32> {
        self.remote_ack
    }

    /// Rebuild a flow snapshot from the directional records.
    ///
    /// The port keeps sequence numbers under separate locks. This
    /// assembles the value `speculate` and `publish` already understand.
    pub(crate) fn from_stored(
        tcp_state: TcpState,
        guest_seq: Option<u32>,
        guest_ack: Option<u32>,
        remote_seq: Option<u32>,
        remote_ack: Option<u32>,
    ) -> Self {
        Self { tcp_state, guest_seq, guest_ack, remote_seq, remote_ack }
    }
}

#[cfg(all(not(feature = "std"), not(test)))]
#[repr(C)]
struct tcp_flow_state_sdt_arg {
    pub tcp_state: u8,
    pub guest_seq: u32,
    pub guest_ack: u32,
    pub remote_seq: u32,
    pub remote_ack: u32,
}

#[cfg(all(not(feature = "std"), not(test)))]
impl From<&TcpFlowState> for tcp_flow_state_sdt_arg {
    fn from(state: &TcpFlowState) -> Self {
        tcp_flow_state_sdt_arg {
            tcp_state: state.tcp_state as u8,
            guest_seq: state.guest_seq.unwrap_or(0),
            guest_ack: state.guest_ack.unwrap_or(0),
            remote_seq: state.remote_seq.unwrap_or(0),
            remote_ack: state.remote_ack.unwrap_or(0),
        }
    }
}

#[cfg(all(not(feature = "std"), not(test)))]
unsafe extern "C" {
    pub safe fn __dtrace_probe_tcp__flow__state(
        port: uintptr_t,
        flow_id: *const InnerFlowId,
        prev_state: uintptr_t,
        curr_state: uintptr_t,
    );

    pub safe fn __dtrace_probe_tcp__flow__drop(
        port: uintptr_t,
        flow_id: *const InnerFlowId,
        flow_state: uintptr_t,
        dir: uintptr_t,
        flags: uintptr_t,
    );
}

#[cfg(test)]
pub(crate) use tests::Emitted as TcpEmittedProbe;
#[cfg(test)]
pub(crate) use tests::take_probes as take_tcp_emitted_probes;

#[cfg(test)]
mod tests {
    use super::TcpCounterDelta;
    use super::TcpFlowProbe;
    use super::TcpFlowState;
    use super::TcpFlowStateError;
    use super::TcpSegmentInfo;
    use super::TcpTransition;
    use super::TcpTransitionOutcome;
    use crate::api::PortInfo;
    use crate::engine::packet::AddrPair;
    use crate::engine::packet::InnerFlowId;
    use ingot::tcp::TcpFlags as IngotTcpFlags;
    use ingot::tcp::TcpRef;
    use opte_api::Direction;
    use opte_api::TcpFlowStateDump;
    use opte_api::TcpState;
    use std::cell::RefCell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Emitted {
        State { from: TcpState, to: TcpState },
        Drop { state: TcpState, flags: u8 },
    }

    thread_local! {
        static EMITTED: RefCell<Vec<Emitted>> =
            const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record_state_probe(from: TcpState, to: TcpState) {
        EMITTED.with(|log| log.borrow_mut().push(Emitted::State { from, to }));
    }

    pub(super) fn record_drop_probe(state: TcpState, flags: u8) {
        EMITTED
            .with(|log| log.borrow_mut().push(Emitted::Drop { state, flags }));
    }

    pub(crate) fn take_probes() -> Vec<Emitted> {
        EMITTED.with(|log| core::mem::take(&mut *log.borrow_mut()))
    }

    fn flow_id() -> InnerFlowId {
        InnerFlowId {
            proto: ingot::ip::IpProtocol::TCP.0,
            addrs: AddrPair::V4 {
                src: "10.0.0.1".parse().unwrap(),
                dst: "10.0.0.2".parse().unwrap(),
            },
            proto_info: PortInfo { src_port: 40000, dst_port: 80 }.into(),
        }
    }

    fn seg(flags: IngotTcpFlags, seq: u32, ack: u32) -> TcpSegmentInfo {
        TcpSegmentInfo { flags, seq, ack }
    }

    fn dump(state: &TcpFlowState) -> TcpFlowStateDump {
        TcpFlowStateDump::from(*state)
    }

    /// Speculate, prove the input is unchanged, then publish.
    fn commit(
        state: &mut TcpFlowState,
        dir: Direction,
        segment: &TcpSegmentInfo,
        pkt_len: u64,
    ) -> TcpTransition {
        let before = *state;
        let id = flow_id();
        let transition = state.speculate(segment, dir, &id, pkt_len);
        assert_eq!(*state, before, "speculate modified shared state");
        let probes_after_speculate = take_probes();
        assert!(
            probes_after_speculate.is_empty(),
            "speculate emitted a probe: {probes_after_speculate:?}"
        );
        state.publish(c"port", &id, &transition).ok();
        transition
    }

    fn assert_published_matches(
        state: &TcpFlowState,
        transition: &TcpTransition,
    ) {
        assert_eq!(*state, transition.next);
    }

    #[test]
    fn speculate_alone_does_not_mutate_or_probe() {
        let mut state = TcpFlowState::new();
        let id = flow_id();
        let opened = seg(IngotTcpFlags::SYN, 10, 0);
        state
            .publish(
                c"port",
                &id,
                &state.speculate(&opened, Direction::Out, &id, 40),
            )
            .unwrap();
        take_probes();

        let before = state;
        // SynSent accepts an inbound SYN-ACK. An outbound ACK does not.
        let established = seg(IngotTcpFlags::SYN | IngotTcpFlags::ACK, 50, 11);
        let transition = state.speculate(&established, Direction::In, &id, 40);
        assert_eq!(state, before);
        assert!(take_probes().is_empty());
        assert_eq!(transition.counters.segs_in, 1);
        assert_eq!(transition.counters.bytes_in, 40);
        assert_eq!(transition.counters.segs_out, 0);
        assert_eq!(transition.counters.bytes_out, 0);
        assert_eq!(dump(&transition.next).tcp_state, TcpState::Established);
        assert_eq!(dump(&transition.next).remote_seq, Some(50));
        assert_eq!(dump(&transition.next).remote_ack, Some(11));
        assert_eq!(dump(&before).tcp_state, TcpState::SynSent);
        assert_eq!(dump(&before).remote_seq, None);
    }

    #[test]
    fn process_matches_speculate_then_publish() {
        let id = flow_id();
        let hdr = ingot::tcp::Tcp {
            flags: IngotTcpFlags::SYN | IngotTcpFlags::ACK,
            sequence: 500,
            acknowledgement: 11,
            ..Default::default()
        };
        let mut via_process = TcpFlowState::new();
        // Reach SynSent the same way on both copies first.
        let syn = ingot::tcp::Tcp {
            flags: IngotTcpFlags::SYN,
            sequence: 10,
            ..Default::default()
        };
        via_process
            .process::<&[u8]>(c"port", Direction::Out, &id, &syn)
            .unwrap();
        let mut via_split = via_process;
        take_probes();

        let process_res =
            via_process.process::<&[u8]>(c"port", Direction::In, &id, &hdr);
        let process_probes = take_probes();

        let segment = TcpSegmentInfo {
            flags: TcpRef::<&[u8]>::flags(&hdr),
            seq: TcpRef::<&[u8]>::sequence(&hdr),
            ack: TcpRef::<&[u8]>::acknowledgement(&hdr),
        };
        // `via_split` is still SynSent. Speculate must not move it.
        let before_split = via_split;
        let transition = via_split.speculate(&segment, Direction::In, &id, 0);
        assert_eq!(via_split, before_split);
        let split_res = via_split.publish(c"port", &id, &transition);
        assert_eq!(process_res, split_res);
        assert_eq!(via_process, via_split);
        assert_eq!(via_split, transition.next);
        assert_eq!(take_probes(), process_probes);
        assert_eq!(
            process_probes,
            vec![Emitted::State {
                from: TcpState::SynSent,
                to: TcpState::Established,
            }]
        );
    }

    #[test]
    fn active_open_established_traffic_and_active_close() {
        let mut state = TcpFlowState::new();
        let mut segs_in = 0;
        let mut segs_out = 0;
        let mut bytes_in = 0;
        let mut bytes_out = 0;

        let steps = [
            (
                Direction::Out,
                seg(IngotTcpFlags::SYN, 1000, 0),
                40,
                TcpState::SynSent,
                true,
            ),
            (
                Direction::In,
                seg(IngotTcpFlags::SYN | IngotTcpFlags::ACK, 5000, 1001),
                40,
                TcpState::Established,
                true,
            ),
            (
                Direction::Out,
                seg(IngotTcpFlags::ACK, 1001, 5001),
                20,
                TcpState::Established,
                false,
            ),
            (
                Direction::Out,
                seg(IngotTcpFlags::ACK | IngotTcpFlags::PSH, 1001, 5001),
                100,
                TcpState::Established,
                false,
            ),
            (
                Direction::In,
                seg(IngotTcpFlags::ACK, 5001, 1101),
                20,
                TcpState::Established,
                false,
            ),
            (
                Direction::Out,
                seg(IngotTcpFlags::FIN | IngotTcpFlags::ACK, 1101, 5001),
                20,
                TcpState::FinWait1,
                true,
            ),
            (
                Direction::In,
                seg(IngotTcpFlags::ACK, 5001, 1102),
                20,
                TcpState::FinWait2,
                true,
            ),
            (
                Direction::In,
                seg(IngotTcpFlags::FIN | IngotTcpFlags::ACK, 5001, 1102),
                20,
                TcpState::TimeWait,
                true,
            ),
            (
                Direction::Out,
                seg(IngotTcpFlags::ACK, 1102, 5002),
                20,
                TcpState::TimeWait,
                false,
            ),
            (
                Direction::In,
                seg(IngotTcpFlags::RST, 5002, 0),
                20,
                TcpState::Closed,
                true,
            ),
        ];

        for (dir, segment, len, expect, state_changes) in steps {
            let before = dump(&state);
            let transition = commit(&mut state, dir, &segment, len);
            transition.counters.apply(
                &mut segs_in,
                &mut segs_out,
                &mut bytes_in,
                &mut bytes_out,
            );
            assert_published_matches(&state, &transition);
            let after = dump(&state);
            assert_eq!(after.tcp_state, expect);
            let probes = take_probes();
            if state_changes {
                assert_eq!(
                    probes,
                    vec![Emitted::State { from: before.tcp_state, to: expect }]
                );
                assert!(matches!(
                    transition.flow_probe,
                    Some(TcpFlowProbe::StateChange { .. })
                ));
                assert!(transition.error_probe.is_none());
            } else {
                assert!(probes.is_empty());
                assert!(transition.flow_probe.is_none());
            }
            match dir {
                Direction::Out => {
                    assert_eq!(after.guest_seq, Some(segment.seq));
                    if segment.flags.contains(IngotTcpFlags::ACK) {
                        assert_eq!(after.guest_ack, Some(segment.ack));
                    } else {
                        assert_eq!(after.guest_ack, before.guest_ack);
                    }
                    assert_eq!(after.remote_seq, before.remote_seq);
                    assert_eq!(after.remote_ack, before.remote_ack);
                }
                Direction::In => {
                    assert_eq!(after.remote_seq, Some(segment.seq));
                    if segment.flags.contains(IngotTcpFlags::ACK) {
                        assert_eq!(after.remote_ack, Some(segment.ack));
                    } else {
                        assert_eq!(after.remote_ack, before.remote_ack);
                    }
                    assert_eq!(after.guest_seq, before.guest_seq);
                    assert_eq!(after.guest_ack, before.guest_ack);
                }
            }
        }

        assert_eq!(segs_out, 5);
        assert_eq!(segs_in, 5);
        // 40+20+100+20+20 out, 40+20+20+20+20 in.
        assert_eq!(bytes_out, 200);
        assert_eq!(bytes_in, 120);
        assert_eq!(dump(&state).guest_seq, Some(1102));
        assert_eq!(dump(&state).remote_seq, Some(5002));
    }

    #[test]
    fn unexpected_segment_updates_seq_and_defers_drop_probe() {
        let mut state = TcpFlowState::new();
        let id = flow_id();
        let syn = seg(IngotTcpFlags::SYN, 1, 0);
        state
            .publish(
                c"port",
                &id,
                &state.speculate(&syn, Direction::In, &id, 40),
            )
            .unwrap();
        assert_eq!(dump(&state).tcp_state, TcpState::Listen);
        take_probes();

        let before = state;
        let ack = seg(IngotTcpFlags::ACK, 50, 2);
        let transition = state.speculate(&ack, Direction::In, &id, 20);
        assert_eq!(state, before);
        assert!(take_probes().is_empty());

        let next = dump(&transition.next);
        assert_eq!(next.tcp_state, TcpState::Listen);
        assert_eq!(next.remote_seq, Some(50));
        assert_eq!(next.remote_ack, Some(2));
        assert_eq!(
            transition.counters,
            TcpCounterDelta {
                segs_in: 1,
                bytes_in: 20,
                ..TcpCounterDelta::default()
            }
        );
        assert_eq!(
            transition.flow_probe,
            Some(TcpFlowProbe::Drop { flags: IngotTcpFlags::ACK.bits() })
        );
        let TcpTransitionOutcome::UnexpectedSegment(error) = transition.outcome
        else {
            panic!("expected unexpected-segment outcome");
        };
        assert_eq!(transition.error_probe, Some(error));
        assert_eq!(
            error,
            TcpFlowStateError::UnexpectedSegment {
                direction: Direction::In,
                flow_id: id,
                state: TcpState::Listen,
                flags: IngotTcpFlags::ACK.bits(),
            }
        );

        let published = state.publish(c"port", &id, &transition);
        assert_eq!(published, Err(error));
        assert_eq!(state, transition.next);
        assert_eq!(
            take_probes(),
            vec![Emitted::Drop {
                state: TcpState::Listen,
                flags: IngotTcpFlags::ACK.bits(),
            }]
        );
    }

    #[test]
    fn syn_on_established_is_a_new_flow_and_still_updates_seq() {
        let mut state = TcpFlowState::new();
        let id = flow_id();
        // Closed + ACK is the shortcut into Established.
        let ack = seg(IngotTcpFlags::ACK, 9, 1);
        state
            .publish(
                c"port",
                &id,
                &state.speculate(&ack, Direction::In, &id, 20),
            )
            .unwrap();
        take_probes();

        let before = state;
        let syn = seg(IngotTcpFlags::SYN, 100, 0);
        let transition = state.speculate(&syn, Direction::In, &id, 40);
        assert_eq!(state, before);
        assert!(take_probes().is_empty());
        assert!(transition.flow_probe.is_none());
        assert!(transition.error_probe.is_none());
        assert_eq!(dump(&transition.next).tcp_state, TcpState::Established);
        assert_eq!(dump(&transition.next).remote_seq, Some(100));
        assert_eq!(dump(&transition.next).remote_ack, dump(&before).remote_ack);
        let TcpTransitionOutcome::NewFlow(error) = transition.outcome else {
            panic!("expected new-flow outcome");
        };
        assert_eq!(
            error,
            TcpFlowStateError::NewFlow {
                direction: Direction::In,
                flow_id: id,
                state: TcpState::Established,
                flags: IngotTcpFlags::SYN.bits(),
            }
        );

        assert_eq!(state.publish(c"port", &id, &transition), Err(error));
        assert_eq!(state, transition.next);
        assert!(take_probes().is_empty());
    }

    #[test]
    fn rst_preempts_syn_and_closes() {
        let mut state = TcpFlowState::new();
        let id = flow_id();
        let ack = seg(IngotTcpFlags::ACK, 1, 1);
        state
            .publish(
                c"port",
                &id,
                &state.speculate(&ack, Direction::Out, &id, 20),
            )
            .unwrap();
        take_probes();

        let flags = IngotTcpFlags::RST | IngotTcpFlags::SYN;
        let transition =
            commit(&mut state, Direction::In, &seg(flags, 8, 0), 20);
        assert_eq!(dump(&state).tcp_state, TcpState::Closed);
        assert!(matches!(
            transition.outcome,
            TcpTransitionOutcome::Advanced(TcpState::Closed)
        ));
        assert_eq!(
            take_probes(),
            vec![Emitted::State {
                from: TcpState::Established,
                to: TcpState::Closed,
            }]
        );
    }

    #[test]
    fn closed_shortcuts_and_same_state_rst_have_no_state_probe() {
        let cases = [
            (Direction::In, IngotTcpFlags::SYN, TcpState::Listen),
            (Direction::In, IngotTcpFlags::ACK, TcpState::Established),
            (Direction::Out, IngotTcpFlags::SYN, TcpState::SynSent),
            (Direction::Out, IngotTcpFlags::ACK, TcpState::Established),
        ];
        for (dir, flags, expect) in cases {
            let mut state = TcpFlowState::new();
            let transition = commit(&mut state, dir, &seg(flags, 3, 1), 40);
            assert_eq!(dump(&state).tcp_state, expect);
            assert_eq!(
                take_probes(),
                vec![Emitted::State { from: TcpState::Closed, to: expect }]
            );
            assert!(transition.error_probe.is_none());
        }

        let mut state = TcpFlowState::new();
        let transition = commit(
            &mut state,
            Direction::In,
            &seg(IngotTcpFlags::RST, 4, 0),
            20,
        );
        assert_eq!(dump(&state).tcp_state, TcpState::Closed);
        assert_eq!(dump(&state).remote_seq, Some(4));
        assert!(transition.flow_probe.is_none());
        assert!(take_probes().is_empty());
        assert_eq!(
            transition.outcome,
            TcpTransitionOutcome::Advanced(TcpState::Closed)
        );
    }

    #[test]
    fn passive_close_and_finwait_ack_coverage() {
        let mut state = TcpFlowState::new();
        let id = flow_id();
        // Inbound SYN -> Listen, outbound SYN|ACK -> SynRcvd,
        // inbound ACK -> Established, inbound FIN -> CloseWait,
        // outbound FIN -> LastAck.
        let setup = [
            (Direction::In, IngotTcpFlags::SYN, 10, 0),
            (Direction::Out, IngotTcpFlags::SYN | IngotTcpFlags::ACK, 20, 11),
            (Direction::In, IngotTcpFlags::ACK, 11, 21),
            (Direction::In, IngotTcpFlags::FIN | IngotTcpFlags::ACK, 11, 21),
        ];
        for (dir, flags, seq, ack) in setup {
            state
                .publish(
                    c"port",
                    &id,
                    &state.speculate(&seg(flags, seq, ack), dir, &id, 20),
                )
                .unwrap();
        }
        assert_eq!(dump(&state).tcp_state, TcpState::CloseWait);
        take_probes();

        let fin = seg(IngotTcpFlags::FIN | IngotTcpFlags::ACK, 21, 12);
        let transition = commit(&mut state, Direction::Out, &fin, 20);
        assert_eq!(dump(&state).tcp_state, TcpState::LastAck);
        assert_eq!(dump(&state).guest_seq, Some(21));
        assert!(matches!(
            transition.outcome,
            TcpTransitionOutcome::Advanced(TcpState::LastAck)
        ));
        take_probes();

        // ACK that does not cover guest_seq + 1 stays in LastAck.
        let stay = seg(IngotTcpFlags::ACK, 12, 21);
        let transition = commit(&mut state, Direction::In, &stay, 20);
        assert_eq!(dump(&state).tcp_state, TcpState::LastAck);
        assert!(transition.flow_probe.is_none());
        assert!(take_probes().is_empty());

        // ACK of the guest FIN moves LastAck to Closed.
        let close = seg(IngotTcpFlags::ACK, 12, 22);
        let transition = commit(&mut state, Direction::In, &close, 20);
        assert_eq!(dump(&state).tcp_state, TcpState::Closed);
        assert_eq!(
            take_probes(),
            vec![Emitted::State {
                from: TcpState::LastAck,
                to: TcpState::Closed,
            }]
        );
        assert!(transition.error_probe.is_none());
    }
}
