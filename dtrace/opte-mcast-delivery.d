/*
 * Track multicast packet delivery through OPTE/XDE.
 *
 * Usage:
 *   dtrace -L ./lib -I . -Cqs ./opte-mcast-delivery.d
 *
 * Configuration (set in BEGIN block):
 *   suppress_output = 1  - Suppress per-event output, show only aggregations
 *   flow_debug = 1       - Enable multicast Tx/Rx function entry/exit tracing
 *   show_summary = 1     - Show aggregated summary at END (default: enabled)
 */
#include "common.h"

/* Local print formats (avoid colliding with common.h FLOW_FMT macros) */
#define	M_HDR_FMT      "%-12s %-6s %-39s %-39s\n"
#define	M_LINE_FMT     "%-12s %-6u %-39s %-39s\n"
#define	M_FWD_HDR_FMT  "%-12s %-6s %-39s %-39s\n"
#define	M_FWD_LINE_FMT "%-12s %-6u %-39s %-39s\n"
#define	M_FILT_FMT     "%-12s %-6u %-39s %-39s src=%-15s mode=%s\n"
#define	M_DROP_FMT     "%-12s %-6u %-39s %-39s reason=%s\n"
#define	DBG_LINE_FMT   "%-20s %-30s %s\n"

/* Macro to reduce code duplication for group address formatting */
#define MCAST_GROUP_STR(af, ptr) \
	((af) == AF_INET ? inet_ntoa((ipaddr_t *)(ptr)) : \
			   inet_ntoa6((in6_addr_t *)(ptr)))

/* Configurable header reprint interval */
#define HEADER_REPRINT_INTERVAL 10

/*
 * OPTE command numbers for multicast-related ioctls (see crates/opte-api/src/cmd.rs).
 */
#define CMD_SET_MCAST_FWD         100
#define CMD_CLEAR_MCAST_FWD       101
#define CMD_DUMP_MCAST_FWD        102
#define CMD_MCAST_SUBSCRIBE       103
#define CMD_MCAST_UNSUBSCRIBE     104
#define CMD_SET_M2P               105
#define CMD_CLEAR_M2P             106
#define CMD_DUMP_MCAST_SUBS       107
#define CMD_MCAST_UNSUBSCRIBE_ALL 108

BEGIN {
	flow_debug = 0;  /* Set to 1 to enable detailed flow debugging */
	suppress_output = 0;  /* Set to 1 to suppress per-event output (aggregations only) */
	show_summary = 1;  /* Set to 1 to show aggregated summary at END */

	num = 0;

	printf("OPTE Multicast Delivery Tracker\n");
	printf("Configuration:\n");
	printf("  flow_debug      = %d\n", flow_debug);
	printf("  suppress_output = %d\n", suppress_output);
	printf("  show_summary    = %d\n", show_summary);
	printf("\n");
}

BEGIN
/!suppress_output/
{
	printf(M_HDR_FMT, "EVENT", "VNI", "GROUP/DST", "PORT/NEXTHOP");
}

/* Multicast Tx function entry/exit (optional detailed debugging) */
xde_mc_tx:entry
/flow_debug/
{
	printf(DBG_LINE_FMT, "xde_mc_tx-entry", "", "");
}

xde_mc_tx:return
/flow_debug/
{
	printf(DBG_LINE_FMT, "xde_mc_tx-return", "", "");
}

mcast-tx {
	/* arg0=af, arg1=addr_ptr, arg2=vni */
	this->af = arg0;
	this->group_ptr = arg1;
	this->vni = arg2;
	this->group_str = MCAST_GROUP_STR(this->af, this->group_ptr);

	/* Always track aggregations (even when suppressing output) */
	@by_event["TX"] = count();
	@by_vni["TX", this->vni] = count();
	@by_group["TX", this->group_str] = count();
}

mcast-tx
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_HDR_FMT, "EVENT", "VNI", "GROUP/DST", "PORT/NEXTHOP");
		num = 0;
	}

	printf(M_LINE_FMT, "TX", this->vni, this->group_str, "-");
	num++;
}

mcast-rx {
	/* arg0=af, arg1=addr_ptr, arg2=vni */
	this->af = arg0;
	this->group_ptr = arg1;
	this->vni = arg2;
	this->group_str = MCAST_GROUP_STR(this->af, this->group_ptr);

	/* Always track aggregations (even when suppressing output) */
	@by_event["RX"] = count();
	@by_vni["RX", this->vni] = count();
	@by_group["RX", this->group_str] = count();
}

mcast-rx
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_HDR_FMT, "EVENT", "VNI", "GROUP/DST", "PORT/NEXTHOP");
		num = 0;
	}

	printf(M_LINE_FMT, "RX", this->vni, this->group_str, "-");
	num++;
}

mcast-local-delivery {
	/* arg0=af, arg1=addr_ptr, arg2=vni, arg3=port */
	this->af = arg0;
	this->group_ptr = arg1;
	this->vni = arg2;
	this->port = stringof(arg3);
	this->group_str = MCAST_GROUP_STR(this->af, this->group_ptr);

	/* Always track aggregations (even when suppressing output) */
	@by_event["DELIVER"] = count();
	@by_vni["DELIVER", this->vni] = count();
	@by_port[this->port] = count();
	@by_group["DELIVER", this->group_str] = count();

	/* Per-(port,group,vni) delivery matrix for end-to-end fan-out verification. */
	@deliver_by_port_group[this->port, this->group_str, this->vni] = count();
}

mcast-local-delivery
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_HDR_FMT, "EVENT", "VNI", "GROUP/DST", "PORT/NEXTHOP");
		num = 0;
	}

	printf(M_LINE_FMT, "DELIVER", this->vni, this->group_str, this->port);
	num++;
}

mcast-underlay-fwd {
	/* arg0=af, arg1=addr_ptr (underlay mcast), arg2=vni, arg3=next_hop (unicast switch) */
	this->af = arg0;
	this->underlay_ptr = arg1;
	this->vni = arg2;
	this->next_hop_unicast = (in6_addr_t *)arg3;
	this->underlay_str = MCAST_GROUP_STR(this->af, this->underlay_ptr);
	this->next_hop_str = inet_ntoa6(this->next_hop_unicast);

	/* Always track aggregations (even when suppressing output) */
	@by_event["UNDERLAY"] = count();
	@by_vni["UNDERLAY", this->vni] = count();
	@by_underlay["UNDERLAY", this->underlay_str] = count();
	@by_nexthop_unicast[this->next_hop_str] = count();

	/* Per-(group,vni,next-hop) fan-out; cross-checks ddm-peers rear-port count. */
	@fwd_by_group_nh[this->underlay_str, this->vni, this->next_hop_str] = count();
}

mcast-underlay-fwd
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_FWD_HDR_FMT, "EVENT", "VNI", "UNDERLAY_MCAST", "ROUTE_UNICAST");
		num = 0;
	}

	printf(M_FWD_LINE_FMT, "UNDERLAY", this->vni, this->underlay_str, this->next_hop_str);
	num++;
}

mcast-external-fwd {
	/* arg0=af, arg1=addr_ptr (underlay mcast), arg2=vni, arg3=next_hop (unicast switch) */
	this->af = arg0;
	this->underlay_ptr = arg1;
	this->vni = arg2;
	this->next_hop_unicast = (in6_addr_t *)arg3;
	this->underlay_str = MCAST_GROUP_STR(this->af, this->underlay_ptr);
	this->next_hop_str = inet_ntoa6(this->next_hop_unicast);

	/* Always track aggregations (even when suppressing output) */
	@by_event["EXTERNAL"] = count();
	@by_vni["EXTERNAL", this->vni] = count();
	@by_underlay["EXTERNAL", this->underlay_str] = count();
	@by_nexthop_unicast[this->next_hop_str] = count();
}

mcast-external-fwd
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_FWD_HDR_FMT, "EVENT", "VNI", "UNDERLAY_MCAST", "ROUTE_UNICAST");
		num = 0;
	}

	printf(M_FWD_LINE_FMT, "EXTERNAL", this->vni, this->underlay_str, this->next_hop_str);
	num++;
}

/* Control-plane config operations via ioctl */
xde_ioc_opte_cmd:entry
{
	this->ioc = (opte_cmd_ioctl_t *)arg0;
	this->cmd = this->ioc->cmd;
	/* Only track multicast-related commands */
	this->name =
		this->cmd == CMD_SET_M2P ? "CFG SET_M2P" :
		this->cmd == CMD_CLEAR_M2P ? "CFG CLEAR_M2P" :
		this->cmd == CMD_SET_MCAST_FWD ? "CFG SET_FWD" :
		this->cmd == CMD_CLEAR_MCAST_FWD ? "CFG CLEAR_FWD" :
		this->cmd == CMD_DUMP_MCAST_FWD ? "CFG DUMP_FWD" :
		this->cmd == CMD_DUMP_MCAST_SUBS ? "CFG DUMP_SUBS" :
		this->cmd == CMD_MCAST_SUBSCRIBE ? "CFG SUBSCRIBE" :
		this->cmd == CMD_MCAST_UNSUBSCRIBE ? "CFG UNSUBSCRIBE" :
		this->cmd == CMD_MCAST_UNSUBSCRIBE_ALL ? "CFG UNSUB_ALL" :
		NULL;

	/* Always track aggregations for multicast ops */
	if (this->name != NULL) {
		@cfg_counts[this->name] = count();
	}
}

xde_ioc_opte_cmd:entry
/!suppress_output && this->name != NULL/
{
	printf(DBG_LINE_FMT, this->name, "", "");
}

/* Dedicated control-plane probes (if present) */
mcast-map-set {
	/* arg0=af, arg1=group_ptr, arg2=underlay_ptr, arg3=vni */
	this->af = arg0;
	this->group_ptr = arg1;
	this->underlay = (in6_addr_t *)arg2;
	this->vni = arg3;

	/* Always track aggregations */
	@cfg_counts["MAP_SET"] = count();
}

mcast-map-set
/!suppress_output/
{
	this->group = MCAST_GROUP_STR(this->af, this->group_ptr);
	this->ul = inet_ntoa6(this->underlay);
	printf(M_LINE_FMT, "CFG MAP-SET", this->vni, this->group, this->ul);
}

mcast-map-clear {
	/* arg0=af, arg1=group_ptr, arg2=underlay_ptr, arg3=vni, arg4=cleared */
	this->af = arg0;
	this->group_ptr = arg1;
	this->underlay = (in6_addr_t *)arg2;
	this->vni = arg3;
	this->cleared = arg4;

	/* Always track aggregations */
	@cfg_counts[this->cleared ? "MAP_CLEAR" : "MAP_CLEAR_NO_OP"] = count();
}

mcast-map-clear
/!suppress_output/
{
	this->group = MCAST_GROUP_STR(this->af, this->group_ptr);
	this->ul = inet_ntoa6(this->underlay);
	printf(M_LINE_FMT,
	    this->cleared ? "CFG MAP-CLEAR" : "CFG MAP-CLEAR-NO-OP",
	    this->vni, this->group, this->ul);
}

mcast-fwd-set {
	/* arg0=underlay_ptr, arg1=count, arg2=vni */
	this->underlay = (in6_addr_t *)arg0;
	this->count = arg1;
	this->vni = arg2;

	/* Always track aggregations */
	@cfg_counts["FWD_SET"] = count();
}

mcast-fwd-set
/!suppress_output/
{
	this->ul = inet_ntoa6(this->underlay);
	printf(M_LINE_FMT, "CFG FWD-SET", this->vni, "-", this->ul);
}

mcast-fwd-clear {
	/* arg0=underlay_ptr, arg1=vni */
	this->underlay = (in6_addr_t *)arg0;
	this->vni = arg1;

	/* Always track aggregations */
	@cfg_counts["FWD_CLEAR"] = count();
}

mcast-fwd-clear
/!suppress_output/
{
	this->ul = inet_ntoa6(this->underlay);
	printf(M_LINE_FMT, "CFG FWD-CLEAR", this->vni, "-", this->ul);
}

mcast-subscribe {
	/* arg0=port_cstr, arg1=af, arg2=group_ptr, arg3=vni */
	this->port = stringof(arg0);
	this->af = arg1;
	this->group_ptr = arg2;
	this->vni = arg3;

	/* Always track aggregations */
	@cfg_counts["SUBSCRIBE"] = count();
}

mcast-subscribe
/!suppress_output/
{
	this->group = MCAST_GROUP_STR(this->af, this->group_ptr);
	printf(M_LINE_FMT, "SUBSCRIBE", this->vni, this->group, this->port);
}

mcast-unsubscribe {
	/* arg0=port_cstr, arg1=af, arg2=group_ptr, arg3=vni */
	this->port = stringof(arg0);
	this->af = arg1;
	this->group_ptr = arg2;
	this->vni = arg3;

	/* Always track aggregations */
	@cfg_counts["UNSUBSCRIBE"] = count();
}

mcast-unsubscribe
/!suppress_output/
{
	this->group = MCAST_GROUP_STR(this->af, this->group_ptr);
	printf(M_LINE_FMT, "UNSUBSCR", this->vni, this->group, this->port);
}

mcast-unsubscribe-all {
	/* arg0=af, arg1=group_ptr, arg2=vni */
	this->af = arg0;
	this->group_ptr = arg1;
	this->vni = arg2;

	/* Always track aggregations */
	@cfg_counts["UNSUB_ALL"] = count();
}

mcast-unsubscribe-all
/!suppress_output/
{
	this->group = MCAST_GROUP_STR(this->af, this->group_ptr);
	printf(M_LINE_FMT, "UNSUB_ALL", this->vni, this->group, "ALL");
}

/* Dataplane failure probes */
mcast-tx-pullup-fail {
	/* arg0=len */
	this->len = arg0;

	/* Always track aggregations */
	@by_event["TX_FAIL"] = count();
}

mcast-tx-pullup-fail
/!suppress_output/
{
	printf(M_LINE_FMT, "TX_FAIL", 0, "-", "-");
}

mcast-rx-pullup-fail {
	/* arg0=len */
	this->len = arg0;

	/* Always track aggregations */
	@by_event["RX_FAIL"] = count();
}

mcast-rx-pullup-fail
/!suppress_output/
{
	printf(M_LINE_FMT, "RX_FAIL", 0, "-", "-");
}

mcast-tx-no-inner-ip {
	/* arg0=mblk_addr */

	/* Always track aggregations */
	@by_event["TX_NO_IP"] = count();
}

mcast-tx-no-inner-ip
/!suppress_output/
{
	printf(M_LINE_FMT, "TX_NO_IP", 0, "-", "-");
}

mcast-source-filtered {
	/* arg0=af, arg1=inner_src, arg2=inner_dst, arg3=vni, arg4=port, arg5=filter_mode */
	this->af = arg0;
	this->src_ptr = arg1;
	this->dst_ptr = arg2;
	this->vni = arg3;
	this->port = stringof(arg4);
	this->filter_mode = arg5;
	this->src_str = MCAST_GROUP_STR(this->af, this->src_ptr);
	this->dst_str = MCAST_GROUP_STR(this->af, this->dst_ptr);
	this->mode_str = this->filter_mode == 0 ? "INCLUDE" : "EXCLUDE";

	/* Always track aggregations */
	@by_event["FILTERED"] = count();
	@by_vni["FILTERED", this->vni] = count();
	@by_port[this->port] = count();
	@filtered_by_mode[this->mode_str] = count();

	/* The scope is overlay for the inner destination and underlay for the
	 * outer delivery address. */
	@drops["FILTERED", "overlay", this->dst_str, this->vni] = count();
}

mcast-source-filtered
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_HDR_FMT, "EVENT", "VNI", "GROUP/DST", "PORT/NEXTHOP");
		num = 0;
	}

	printf(M_FILT_FMT, "FILTERED", this->vni, this->dst_str, this->port,
		this->src_str, this->mode_str);
	num++;
}

mcast-fwd-source-filtered {
	/* arg0=af, arg1=inner_src, arg2=inner_dst, arg3=vni, arg4=next_hop, arg5=filter_mode */
	this->af = arg0;
	this->src_ptr = arg1;
	this->dst_ptr = arg2;
	this->vni = arg3;
	this->next_hop = (in6_addr_t *)arg4;
	this->filter_mode = arg5;
	this->src_str = MCAST_GROUP_STR(this->af, this->src_ptr);
	this->dst_str = MCAST_GROUP_STR(this->af, this->dst_ptr);
	this->next_hop_str = inet_ntoa6(this->next_hop);
	this->mode_str = this->filter_mode == 0 ? "INCLUDE" : "EXCLUDE";

	/* Always track aggregations */
	@by_event["FWD_FILT"] = count();
	@by_vni["FWD_FILT", this->vni] = count();
	@by_nexthop_unicast[this->next_hop_str] = count();
	@filtered_by_mode[this->mode_str] = count();

	/* Per-(event,scope,group,vni) drops; see mcast-source-filtered. */
	@drops["FWD_FILT", "overlay", this->dst_str, this->vni] = count();
}

mcast-fwd-source-filtered
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_FWD_HDR_FMT, "EVENT", "VNI", "UNDERLAY_MCAST", "ROUTE_UNICAST");
		num = 0;
	}

	printf(M_FILT_FMT, "FWD_FILT", this->vni, this->dst_str, this->next_hop_str,
		this->src_str, this->mode_str);
	num++;
}

mcast-no-fwd-entry {
	/* arg0=underlay_ptr, arg1=vni */
	this->underlay = (in6_addr_t *)arg0;
	this->vni = arg1;
	this->underlay_str = inet_ntoa6(this->underlay);

	/* Always track aggregations */
	@by_event["NOFWD"] = count();

	/* Per-(event,scope,group,vni) drops; see mcast-source-filtered. */
	@drops["NOFWD", "underlay", this->underlay_str, this->vni] = count();
}

mcast-no-fwd-entry
/!suppress_output/
{
	this->ul = inet_ntoa6(this->underlay);
	printf(M_LINE_FMT, "NOFWD", this->vni, "-", this->ul);
}

mcast-rx-drop {
	/* arg0=af, arg1=inner_dst, arg2=vni, arg3=reason */
	this->af = arg0;
	this->dst_ptr = arg1;
	this->vni = arg2;
	this->reason = stringof(arg3);
	this->dst_str = MCAST_GROUP_STR(this->af, this->dst_ptr);

	/* Always track aggregations */
	@by_event["RX_DROP"] = count();
	@by_vni["RX_DROP", this->vni] = count();
	@rx_drop_by_reason[this->reason] = count();

	/* The address is the inner destination, which can be unicast. */
	@drops["RX_DROP", "overlay", this->dst_str, this->vni] = count();
}

mcast-rx-drop
/!suppress_output/
{
	if (num >= HEADER_REPRINT_INTERVAL) {
		printf(M_HDR_FMT, "EVENT", "VNI", "GROUP/DST", "PORT/NEXTHOP");
		num = 0;
	}

	printf(M_DROP_FMT, "RX_DROP", this->vni, this->dst_str, "-",
		this->reason);
	num++;
}

/* Print aggregated summary when the script ends (if enabled) */
END
/show_summary/
{
	printf("\nSummary by event:\n");
	printa(@by_event);
	printf("\nSummary by event and VNI:\n");
	printa(@by_vni);
	printf("\nSummary by overlay group (TX/RX/DELIVER):\n");
	printa(@by_group);
	printf("\nSummary by underlay multicast address (UNDERLAY/EXTERNAL):\n");
	printa(@by_underlay);
	printf("\nLocal delivery by port:\n");
	printa(@by_port);
	printf("\nDelivery matrix (port, group, vni):\n");
	printa(@deliver_by_port_group);
	printf("\nForwarding by unicast next hop (routing address):\n");
	printa(@by_nexthop_unicast);
	printf("\nForwarding fan-out (underlay group, vni, next hop):\n");
	printa(@fwd_by_group_nh);
	printf("\nSource filtering by mode:\n");
	printa(@filtered_by_mode);
	printf("\nRx drops by reason:\n");
	printa(@rx_drop_by_reason);
	printf("\nDrops (event, scope, address, vni):\n");
	printa(@drops);
	printf("\nConfig ops:\n");
	printa(@cfg_counts);
}
