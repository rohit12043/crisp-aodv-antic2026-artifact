/*
 * Copyright (c) 2009 IITP RAS
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Based on
 *      NS-2 AODV model developed by the CMU/MONARCH group and optimized and
 *      tuned by Samir Das and Mahesh Marina, University of Cincinnati;
 *
 *      AODV-UU implementation by Erik Nordström of Uppsala University
 *      https://web.archive.org/web/20100527072022/http://core.it.uu.se/core/index.php/AODV-UU
 *
 * Authors: Elena Buchatskaia <borovkovaes@iitp.ru>
 *          Pavel Boyko <boyko@iitp.ru>
 */

#include "aodv-routing-protocol.h"

#include "ns3/adhoc-wifi-mac.h"
#include "ns3/boolean.h"
#include "ns3/double.h"
#include "ns3/inet-socket-address.h"
#include "ns3/ipv4-header.h"
#include "ns3/log.h"
#include "ns3/mobility-model.h"
#include "ns3/node-list.h"
#include "ns3/pointer.h"
#include "ns3/random-variable-stream.h"
#include "ns3/string.h"
#include "crisp-sha256.h"
#include <cstring>
#include <vector>
#include <map>

namespace
{
// Trusted pre-flight registry used only to model mission provisioning in ns-3.
// Runtime verification reads each node's local m_crispAnchorCache, which is
// populated from this registry at startup and refreshed by HELLO anchor
// advertisements after rekey. This avoids modeling physically impossible shared
// memory as the verifier's live anchor source.
static std::map<std::pair<ns3::Ipv4Address, uint16_t>, uint64_t> g_crispPreflightAnchors;

static uint64_t
CrispHash64(uint64_t x)
{
    return crisp_crypto::Sha256Trunc64(reinterpret_cast<const uint8_t*>(&x), sizeof(uint64_t));
}
} // namespace
#include "ns3/trace-source-accessor.h"
#include "ns3/uinteger.h"
#include "ns3/udp-header.h"
#include "ns3/udp-l4-protocol.h"
#include "ns3/udp-socket-factory.h"
#include "ns3/wifi-mpdu.h"
#include "ns3/wifi-net-device.h"

#include <algorithm>
#include <cmath>
#include <limits>

#undef NS_LOG_APPEND_CONTEXT
#define NS_LOG_APPEND_CONTEXT                                                                      \
    if (m_ipv4)                                                                                    \
    {                                                                                              \
        std::clog << "[node " << m_ipv4->GetObject<Node>()->GetId() << "] ";                       \
    }

namespace ns3
{

NS_LOG_COMPONENT_DEFINE("AodvRoutingProtocol");

namespace aodv
{
NS_OBJECT_ENSURE_REGISTERED(RoutingProtocol);

/// UDP Port for AODV control traffic
const uint32_t RoutingProtocol::AODV_PORT = 654;

// Corroboration state is stored per protocol instance.

/**
 * @ingroup aodv
 * @brief Tag used by AODV implementation
 */
class DeferredRouteOutputTag : public Tag
{
  public:
    /**
     * @brief Constructor
     * @param o the output interface
     */
    DeferredRouteOutputTag(int32_t o = -1)
        : Tag(),
          m_oif(o)
    {
    }

    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("ns3::aodv::DeferredRouteOutputTag")
                                .SetParent<Tag>()
                                .SetGroupName("Aodv")
                                .AddConstructor<DeferredRouteOutputTag>();
        return tid;
    }

    TypeId GetInstanceTypeId() const override
    {
        return GetTypeId();
    }

    /**
     * @brief Get the output interface
     * @return the output interface
     */
    int32_t GetInterface() const
    {
        return m_oif;
    }

    /**
     * @brief Set the output interface
     * @param oif the output interface
     */
    void SetInterface(int32_t oif)
    {
        m_oif = oif;
    }

    uint32_t GetSerializedSize() const override
    {
        return sizeof(int32_t);
    }

    void Serialize(TagBuffer i) const override
    {
        i.WriteU32(m_oif);
    }

    void Deserialize(TagBuffer i) override
    {
        m_oif = i.ReadU32();
    }

    void Print(std::ostream& os) const override
    {
        os << "DeferredRouteOutputTag: output interface = " << m_oif;
    }

  private:
    /// Positive if output device is fixed in RouteOutput
    int32_t m_oif;
};

NS_OBJECT_ENSURE_REGISTERED(DeferredRouteOutputTag);

/**
 * @ingroup aodv
 * @brief MAHR decoy marker carried as packet tag.
 */

//-----------------------------------------------------------------------------
RoutingProtocol::RoutingProtocol()
    : m_rreqRetries(2),
      m_ttlStart(1),
      m_ttlIncrement(2),
      m_ttlThreshold(7),
      m_timeoutBuffer(2),
      m_rreqRateLimit(10),
      m_rerrRateLimit(10),
      m_activeRouteTimeout(Seconds(3)),
      m_netDiameter(35),
      m_nodeTraversalTime(MilliSeconds(40)),
      m_netTraversalTime(Time((2 * m_netDiameter) * m_nodeTraversalTime)),
      m_pathDiscoveryTime(Time(2 * m_netTraversalTime)),
      m_myRouteTimeout(Time(2 * std::max(m_pathDiscoveryTime, m_activeRouteTimeout))),
      m_helloInterval(Seconds(1)),
      m_allowedHelloLoss(2),
      m_deletePeriod(Time(5 * std::max(m_activeRouteTimeout, m_helloInterval))),
      m_nextHopWait(m_nodeTraversalTime + MilliSeconds(10)),
      m_blackListTimeout(Time(m_rreqRetries * m_netTraversalTime)),
      m_maxQueueLen(64),
      m_maxQueueTime(Seconds(30)),
      m_destinationOnly(false),
      m_gratuitousReply(false),
      m_enableHello(false),
      m_enableBroadcast(true),
      m_routingTable(m_deletePeriod),
      m_queue(m_maxQueueLen, m_maxQueueTime),
      m_requestId(0),
      m_seqNo(0),
      m_rreqIdCache(m_pathDiscoveryTime),
      m_dpd(m_pathDiscoveryTime),
      m_nb(m_helloInterval),
      m_rreqCount(0),
      m_rerrCount(0),
      m_htimer(Timer::CANCEL_ON_DESTROY),
      m_rreqRateLimitTimer(Timer::CANCEL_ON_DESTROY),
      m_rerrRateLimitTimer(Timer::CANCEL_ON_DESTROY),
      m_lastBcastTime(Seconds(0)),
      m_enableCrisp(false),
      m_enableMobilityFilterAodv(false),
      m_seqNoHardThreshold(5000),
      m_seqCorroborationWindow(200),
      m_seqJumpSoftThreshold(100),
      m_seqQuorumWeight(1.6),
      m_seqQuorumPhiXCutoff(0.2),
      m_seqQuorumDecayRate(0.025),
      m_seqQuorumMinWeight(0.8),
      m_hardViolationWeight(8.0),
      m_tokenBucketRate(10.0),
      m_tokenBucketBurst(20.0),
      m_thetaSuspect(0.6),
      m_thetaSoft(10),
      m_windowIntervalCount(4),
      m_windowIntervalDuration(Seconds(5)),
      m_tMinPackets(10),
      m_pMaxReassoc(3),
      m_compositeAlpha(0.5),
      m_linkLifetimeTmax(10.0),
      m_kinematicStaleThreshold(Seconds(3)),
      m_evalTimerInterval(Seconds(5)),
      m_sFloor(0.3),
      m_sFloorK(2),
      m_evalTimer(),
      m_lastEvalTime(Seconds(0)),
      m_attackDroppedPackets(0),
      m_attackForgedReplies(0),
      m_routeFlaps(0)
{
    m_nb.SetCallback(MakeCallback(&RoutingProtocol::SendRerrWhenBreaksLinkToNextHop, this));
}

TypeId
RoutingProtocol::GetTypeId()
{
    static TypeId tid =
        TypeId("ns3::aodv::RoutingProtocol")
            .SetParent<Ipv4RoutingProtocol>()
            .SetGroupName("Aodv")
            .AddConstructor<RoutingProtocol>()
            .AddAttribute("HelloInterval",
                          "HELLO messages emission interval.",
                          TimeValue(Seconds(1)),
                          MakeTimeAccessor(&RoutingProtocol::m_helloInterval),
                          MakeTimeChecker())
            .AddAttribute("TtlStart",
                          "Initial TTL value for RREQ.",
                          UintegerValue(1),
                          MakeUintegerAccessor(&RoutingProtocol::m_ttlStart),
                          MakeUintegerChecker<uint16_t>())
            .AddAttribute("TtlIncrement",
                          "TTL increment for each attempt using the expanding ring search for RREQ "
                          "dissemination.",
                          UintegerValue(2),
                          MakeUintegerAccessor(&RoutingProtocol::m_ttlIncrement),
                          MakeUintegerChecker<uint16_t>())
            .AddAttribute("TtlThreshold",
                          "Maximum TTL value for expanding ring search, TTL = NetDiameter is used "
                          "beyond this value.",
                          UintegerValue(7),
                          MakeUintegerAccessor(&RoutingProtocol::m_ttlThreshold),
                          MakeUintegerChecker<uint16_t>())
            .AddAttribute("TimeoutBuffer",
                          "Provide a buffer for the timeout.",
                          UintegerValue(2),
                          MakeUintegerAccessor(&RoutingProtocol::m_timeoutBuffer),
                          MakeUintegerChecker<uint16_t>())
            .AddAttribute("RreqRetries",
                          "Maximum number of retransmissions of RREQ to discover a route",
                          UintegerValue(2),
                          MakeUintegerAccessor(&RoutingProtocol::m_rreqRetries),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("RreqRateLimit",
                          "Maximum number of RREQ per second.",
                          UintegerValue(10),
                          MakeUintegerAccessor(&RoutingProtocol::m_rreqRateLimit),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("RerrRateLimit",
                          "Maximum number of RERR per second.",
                          UintegerValue(10),
                          MakeUintegerAccessor(&RoutingProtocol::m_rerrRateLimit),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("NodeTraversalTime",
                          "Conservative estimate of the average one hop traversal time for packets "
                          "and should include "
                          "queuing delays, interrupt processing times and transfer times.",
                          TimeValue(MilliSeconds(40)),
                          MakeTimeAccessor(&RoutingProtocol::m_nodeTraversalTime),
                          MakeTimeChecker())
            .AddAttribute(
                "NextHopWait",
                "Period of our waiting for the neighbour's RREP_ACK = 10 ms + NodeTraversalTime",
                TimeValue(MilliSeconds(50)),
                MakeTimeAccessor(&RoutingProtocol::m_nextHopWait),
                MakeTimeChecker())
            .AddAttribute("ActiveRouteTimeout",
                          "Period of time during which the route is considered to be valid",
                          TimeValue(Seconds(3)),
                          MakeTimeAccessor(&RoutingProtocol::m_activeRouteTimeout),
                          MakeTimeChecker())
            .AddAttribute("MyRouteTimeout",
                          "Value of lifetime field in RREP generating by this node = 2 * "
                          "max(ActiveRouteTimeout, PathDiscoveryTime)",
                          TimeValue(Seconds(11.2)),
                          MakeTimeAccessor(&RoutingProtocol::m_myRouteTimeout),
                          MakeTimeChecker())
            .AddAttribute("BlackListTimeout",
                          "Time for which the node is put into the blacklist = RreqRetries * "
                          "NetTraversalTime",
                          TimeValue(Seconds(5.6)),
                          MakeTimeAccessor(&RoutingProtocol::m_blackListTimeout),
                          MakeTimeChecker())
            .AddAttribute("DeletePeriod",
                          "DeletePeriod is intended to provide an upper bound on the time for "
                          "which an upstream node A "
                          "can have a neighbor B as an active next hop for destination D, while B "
                          "has invalidated the route to D."
                          " = 5 * max (HelloInterval, ActiveRouteTimeout)",
                          TimeValue(Seconds(15)),
                          MakeTimeAccessor(&RoutingProtocol::m_deletePeriod),
                          MakeTimeChecker())
            .AddAttribute("NetDiameter",
                          "Net diameter measures the maximum possible number of hops between two "
                          "nodes in the network",
                          UintegerValue(35),
                          MakeUintegerAccessor(&RoutingProtocol::m_netDiameter),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute(
                "NetTraversalTime",
                "Estimate of the average net traversal time = 2 * NodeTraversalTime * NetDiameter",
                TimeValue(Seconds(2.8)),
                MakeTimeAccessor(&RoutingProtocol::m_netTraversalTime),
                MakeTimeChecker())
            .AddAttribute(
                "PathDiscoveryTime",
                "Estimate of maximum time needed to find route in network = 2 * NetTraversalTime",
                TimeValue(Seconds(5.6)),
                MakeTimeAccessor(&RoutingProtocol::m_pathDiscoveryTime),
                MakeTimeChecker())
            .AddAttribute("MaxQueueLen",
                          "Maximum number of packets that we allow a routing protocol to buffer.",
                          UintegerValue(64),
                          MakeUintegerAccessor(&RoutingProtocol::SetMaxQueueLen,
                                               &RoutingProtocol::GetMaxQueueLen),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("MaxQueueTime",
                          "Maximum time packets can be queued (in seconds)",
                          TimeValue(Seconds(30)),
                          MakeTimeAccessor(&RoutingProtocol::SetMaxQueueTime,
                                           &RoutingProtocol::GetMaxQueueTime),
                          MakeTimeChecker())
            .AddAttribute("AllowedHelloLoss",
                          "Number of hello messages which may be loss for valid link.",
                          UintegerValue(2),
                          MakeUintegerAccessor(&RoutingProtocol::m_allowedHelloLoss),
                          MakeUintegerChecker<uint16_t>())
            .AddAttribute("GratuitousReply",
                          "Indicates whether a gratuitous RREP should be unicast to the node "
                          "originated route discovery.",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RoutingProtocol::SetGratuitousReplyFlag,
                                              &RoutingProtocol::GetGratuitousReplyFlag),
                          MakeBooleanChecker())
            .AddAttribute("DestinationOnly",
                          "Indicates only the destination may respond to this RREQ.",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RoutingProtocol::SetDestinationOnlyFlag,
                                              &RoutingProtocol::GetDestinationOnlyFlag),
                          MakeBooleanChecker())
            .AddAttribute("EnableHello",
                          "Indicates whether a hello messages enable.",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RoutingProtocol::SetHelloEnable,
                                              &RoutingProtocol::GetHelloEnable),
                          MakeBooleanChecker())
            .AddAttribute("EnableBroadcast",
                          "Indicates whether a broadcast data packets forwarding enable.",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RoutingProtocol::SetBroadcastEnable,
                                              &RoutingProtocol::GetBroadcastEnable),
                          MakeBooleanChecker())
            .AddAttribute("UniformRv",
                          "Access to the underlying UniformRandomVariable",
                          StringValue("ns3::UniformRandomVariable"),
                          MakePointerAccessor(&RoutingProtocol::m_uniformRandomVariable),
                          MakePointerChecker<UniformRandomVariable>())
            .AddAttribute("EnableCrisp",
                          "Enable CRISP kinematic trust evaluation.",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RoutingProtocol::m_enableCrisp),
                          MakeBooleanChecker())
            .AddAttribute("EnableMobilityFilterAODV",
                          "Enable MDA-AODV-style RREQ speed filtering and RREP relay selection.",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RoutingProtocol::m_enableMobilityFilterAodv),
                          MakeBooleanChecker())
            .AddAttribute("CrispAuthEnabled",
                          "Phase-2 Objective Freshness Authority: verify RREP hash-chain auth tags.",
                          BooleanValue(true),
                          MakeBooleanAccessor(&RoutingProtocol::m_crispAuthEnabled),
                          MakeBooleanChecker())
            .AddAttribute("CrispChainLen",
                          "Hash-chain length N (pre-flight, per node) for the SEAD-style OFA.",
                          UintegerValue(10000),
                          MakeUintegerAccessor(&RoutingProtocol::m_crispChainLen),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("SeqNoHardThreshold",
                          "Stage 1: Theta_hard (max plausible seqno jump).",
                          UintegerValue(5000),
                          MakeUintegerAccessor(&RoutingProtocol::m_seqNoHardThreshold),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("SeqCorroborationWindow",
                          "Stage 2: Max seqno difference for bootstrap corroboration.",
                          UintegerValue(200),
                          MakeUintegerAccessor(&RoutingProtocol::m_seqCorroborationWindow),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("SeqJumpSoftThreshold",
                          "Stage 2b: Max post-promotion seqno jump accepted without corroboration.",
                          UintegerValue(100),
                          MakeUintegerAccessor(&RoutingProtocol::m_seqJumpSoftThreshold),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("SeqQuorumWeight",
                          "Stage 2 Revised: Sum of corroborator weights required to promote baseline/jump.",
                          DoubleValue(1.6),
                          MakeDoubleAccessor(&RoutingProtocol::m_seqQuorumWeight),
                          MakeDoubleChecker<double>())
            .AddAttribute("SeqQuorumPhiXCutoff",
                          "Stage 2 Revised: Phi_X threshold above which weight is zero.",
                          DoubleValue(0.2),
                          MakeDoubleAccessor(&RoutingProtocol::m_seqQuorumPhiXCutoff),
                          MakeDoubleChecker<double>())
            .AddAttribute("SeqQuorumDecayRate",
                          "Stage 2 Revised: Weight threshold decay per second (floor reached at (initial-floor)/rate).",
                          DoubleValue(0.025),
                          MakeDoubleAccessor(&RoutingProtocol::m_seqQuorumDecayRate),
                          MakeDoubleChecker<double>())
            .AddAttribute("SeqQuorumMinWeight",
                          "Stage 2 Revised: Floor weight threshold; never drops below this (requires >= 1 eligible corroborator).",
                          DoubleValue(0.8),
                          MakeDoubleAccessor(&RoutingProtocol::m_seqQuorumMinWeight),
                          MakeDoubleChecker<double>())
            .AddAttribute("HardViolationWeight",
                          "Stage 2 Revised: Anomaly score weight added to m_intervalA per hard violation. "
                          "Replaces instant Malicious transition; repeat forgers cross Theta_suspect within 1 window.",
                          DoubleValue(8.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_hardViolationWeight),
                          MakeDoubleChecker<double>())
            .AddAttribute("TokenBucketRate",
                          "Stage 1: R (tokens per second).",
                          DoubleValue(10.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_tokenBucketRate),
                          MakeDoubleChecker<double>())
            .AddAttribute("TokenBucketBurst",
                          "Stage 1: B (max tokens).",
                          DoubleValue(20.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_tokenBucketBurst),
                          MakeDoubleChecker<double>())
            .AddAttribute("ThetaSuspect",
                          "Stage 2: Theta_suspect.",
                          DoubleValue(0.6),
                          MakeDoubleAccessor(&RoutingProtocol::m_thetaSuspect),
                          MakeDoubleChecker<double>())
            .AddAttribute("ThetaSoft",
                          "Stage 2: Theta_soft.",
                          UintegerValue(10),
                          MakeUintegerAccessor(&RoutingProtocol::m_thetaSoft),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("WindowIntervalCount",
                          "Stage 2: W (number of intervals).",
                          UintegerValue(4),
                          MakeUintegerAccessor(&RoutingProtocol::m_windowIntervalCount),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("WindowIntervalDuration",
                          "Stage 2: interval duration.",
                          TimeValue(Seconds(5)),
                          MakeTimeAccessor(&RoutingProtocol::m_windowIntervalDuration),
                          MakeTimeChecker())
            .AddAttribute("TMinPackets",
                          "Stage 2: T_min.",
                          UintegerValue(10),
                          MakeUintegerAccessor(&RoutingProtocol::m_tMinPackets),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("PMaxReassoc",
                          "Stage 2: P_max.",
                          UintegerValue(3),
                          MakeUintegerAccessor(&RoutingProtocol::m_pMaxReassoc),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("CompositeAlpha",
                          "Stage 3: alpha (trust weight).",
                          DoubleValue(0.5),
                          MakeDoubleAccessor(&RoutingProtocol::m_compositeAlpha),
                          MakeDoubleChecker<double>())
            .AddAttribute("LinkLifetimeTmax",
                          "Stage 3: T_max.",
                          DoubleValue(10.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_linkLifetimeTmax),
                          MakeDoubleChecker<double>())
            .AddAttribute("KinematicStaleThreshold",
                          "Stage 3: T_stale.",
                          TimeValue(Seconds(3)),
                          MakeTimeAccessor(&RoutingProtocol::m_kinematicStaleThreshold),
                          MakeTimeChecker())
            .AddAttribute("EvalTimerInterval",
                          "Stage 3: T_eval.",
                          TimeValue(Seconds(5)),
                          MakeTimeAccessor(&RoutingProtocol::m_evalTimerInterval),
                          MakeTimeChecker())
            .AddAttribute("SFloor",
                          "Stage 3: S_floor.",
                          DoubleValue(0.3),
                          MakeDoubleAccessor(&RoutingProtocol::m_sFloor),
                          MakeDoubleChecker<double>())
            .AddAttribute("SFloorK",
                          "Stage 3: Sub-floor K limit.",
                          UintegerValue(2),
                          MakeUintegerAccessor(&RoutingProtocol::m_sFloorK),
                          MakeUintegerChecker<uint32_t>())
            .AddAttribute("MaxRange",
                          "Max radio range for link lifetime calculation.",
                          DoubleValue(250.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_maxRange),
                          MakeDoubleChecker<double>())
            .AddAttribute("MdaSparseDensityNeighborCount",
                          "MDA adaptive threshold density scale: lower local density relaxes speed filtering.",
                          DoubleValue(3.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_mdaSparseDensityNeighborCount),
                          MakeDoubleChecker<double>())
            .AddAttribute("MdaMaxPlausibleSpeed",
                          "MDA kinematic sanity bound for reported neighbor speed in meters/second.",
                          DoubleValue(80.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_mdaMaxPlausibleSpeed),
                          MakeDoubleChecker<double>())
            .AddAttribute("MdaMaxPlausibleAcceleration",
                          "MDA kinematic sanity bound for acceleration implied by successive HELLO reports.",
                          DoubleValue(60.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_mdaMaxPlausibleAcceleration),
                          MakeDoubleChecker<double>())
            .AddAttribute("IsBlackhole",
                          "Whether this node acts as a blackhole.",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RoutingProtocol::m_isBlackhole),
                          MakeBooleanChecker())
            .AddAttribute("BlackholeDropRate",
                          "Drop rate when acting as a blackhole.",
                          DoubleValue(1.0),
                          MakeDoubleAccessor(&RoutingProtocol::m_blackholeDropRate),
                          MakeDoubleChecker<double>())
            .AddAttribute("UseValidTagReplay",
                          "When true the blackhole node sniffs and replays observed valid OFA "
                          "tags instead of sending tag=0, bypassing OFA so only behavioral "
                          "stages can detect it.",
                          BooleanValue(false),
                          MakeBooleanAccessor(&RoutingProtocol::m_useValidTagReplay),
                          MakeBooleanChecker())
            .AddTraceSource("DemoEvent",
                            "Structured protocol event for visualization; does not modify protocol state.",
                            MakeTraceSourceAccessor(&RoutingProtocol::m_demoEventTrace),
                            "ns3::aodv::RoutingProtocol::DemoEventCallback");
    return tid;
}

void
RoutingProtocol::SetMaxQueueLen(uint32_t len)
{
    m_maxQueueLen = len;
    m_queue.SetMaxQueueLen(len);
}

void
RoutingProtocol::SetMaxQueueTime(Time t)
{
    m_maxQueueTime = t;
    m_queue.SetQueueTimeout(t);
}

void
RoutingProtocol::AddColluder(Ipv4Address addr)
{
    m_colluders.insert(addr);
}

void
RoutingProtocol::AddDiagnosticColluder(Ipv4Address addr)
{
    m_colluders.insert(addr);
}

uint64_t
RoutingProtocol::GetAttackDroppedPackets() const
{
    return m_attackDroppedPackets;
}

uint64_t
RoutingProtocol::GetAttackForgedReplies() const
{
    return m_attackForgedReplies;
}

uint64_t
RoutingProtocol::GetCrispConfirmedCount() const
{
    return m_confirmedMalicious.size();
}

uint64_t
RoutingProtocol::GetRouteFlaps() const
{
    return m_routeFlaps;
}

uint64_t
RoutingProtocol::GetMdaDataRoutesViaConfirmedMalicious() const
{
    return m_mdaDataRoutesViaConfirmedMalicious;
}

uint64_t
RoutingProtocol::GetMdaDataRouteDecisions() const
{
    return m_mdaDataRouteDecisions;
}

uint64_t
RoutingProtocol::GetMdaMaliciousRelaySelections() const
{
    return m_mdaMaliciousRelaySelections;
}

uint64_t
RoutingProtocol::GetMdaRelaySelections() const
{
    return m_mdaRelaySelections;
}

uint64_t
RoutingProtocol::GetMdaKinematicRejects() const
{
    return m_mdaKinematicRejects;
}

uint64_t
RoutingProtocol::GetMdaRreqSuppressedBySpeed() const
{
    return m_mdaRreqSuppressedBySpeed;
}

std::map<Ipv4Address, uint64_t>
RoutingProtocol::GetMdaRelaySelectionCounts() const
{
    return m_mdaRelaySelectionsByNeighbor;
}

std::set<Ipv4Address>
RoutingProtocol::GetCrispConfirmedNeighbors() const
{
    std::set<Ipv4Address> maliciousSet;
    for (const auto& [addr, kclass] : m_crispClass)
    {
        if (kclass == CrispClass::Malicious)
        {
            maliciousSet.insert(addr);
        }
    }
    return maliciousSet;
}

RoutingProtocol::~RoutingProtocol()
{
}

void
RoutingProtocol::DoDispose()
{
    m_evalTimer.Cancel();
    m_ipv4 = nullptr;
    for (auto iter = m_socketAddresses.begin(); iter != m_socketAddresses.end(); iter++)
    {
        iter->first->Close();
    }
    m_socketAddresses.clear();
    for (auto iter = m_socketSubnetBroadcastAddresses.begin();
         iter != m_socketSubnetBroadcastAddresses.end();
         iter++)
    {
        iter->first->Close();
    }
    m_socketSubnetBroadcastAddresses.clear();
    Ipv4RoutingProtocol::DoDispose();
}

void
RoutingProtocol::PrintRoutingTable(Ptr<OutputStreamWrapper> stream, Time::Unit unit) const
{
    *stream->GetStream() << "Node: " << m_ipv4->GetObject<Node>()->GetId()
                         << "; Time: " << Now().As(unit)
                         << ", Local time: " << m_ipv4->GetObject<Node>()->GetLocalTime().As(unit)
                         << ", AODV Routing table" << std::endl;

    m_routingTable.Print(stream, unit);
    *stream->GetStream() << std::endl;
}

int64_t
RoutingProtocol::AssignStreams(int64_t stream)
{
    NS_LOG_FUNCTION(this << stream);
    m_uniformRandomVariable->SetStream(stream);
    return 1;
}

void
RoutingProtocol::Start()
{
    NS_LOG_FUNCTION(this);
    if (m_enableHello)
    {
        m_nb.ScheduleTimer();
    }
    m_rreqRateLimitTimer.SetFunction(&RoutingProtocol::RreqRateLimitTimerExpire, this);
    m_rreqRateLimitTimer.Schedule(Seconds(1));

    m_rerrRateLimitTimer.SetFunction(&RoutingProtocol::RerrRateLimitTimerExpire, this);
    m_rerrRateLimitTimer.Schedule(Seconds(1));
}

Ptr<Ipv4Route>
RoutingProtocol::RouteOutput(Ptr<Packet> p,
                             const Ipv4Header& header,
                             Ptr<NetDevice> oif,
                             Socket::SocketErrno& sockerr)
{
    NS_LOG_FUNCTION(this << header << (oif ? oif->GetIfIndex() : 0));
    if (!p)
    {
        NS_LOG_DEBUG("Packet is == 0");
        return LoopbackRoute(header, oif); // later
    }
    if (m_socketAddresses.empty())
    {
        sockerr = Socket::ERROR_NOROUTETOHOST;
        NS_LOG_LOGIC("No aodv interfaces");
        Ptr<Ipv4Route> route;
        return route;
    }
    sockerr = Socket::ERROR_NOTERROR;
    Ptr<Ipv4Route> route;
    Ipv4Address dst = header.GetDestination();
    RoutingTableEntry rt;
    if (m_routingTable.LookupValidRoute(dst, rt))
    {
        route = rt.GetRoute();
        NS_ASSERT(route);
        NS_LOG_DEBUG("Exist route to " << route->GetDestination() << " from interface "
                                       << route->GetSource());
        if (oif && route->GetOutputDevice() != oif)
        {
            NS_LOG_DEBUG("Output device doesn't match. Dropped.");
            sockerr = Socket::ERROR_NOROUTETOHOST;
            return Ptr<Ipv4Route>();
        }
        UpdateRouteLifeTime(dst, m_activeRouteTimeout);
        UpdateRouteLifeTime(route->GetGateway(), m_activeRouteTimeout);
        MdaNoteDataRouteGateway(route->GetGateway());
        return route;
    }

    // Valid route not found, in this case we return loopback.
    // Actual route request will be deferred until packet will be fully formed,
    // routed to loopback, received from loopback and passed to RouteInput (see below)
    uint32_t iif = (oif ? m_ipv4->GetInterfaceForDevice(oif) : -1);
    DeferredRouteOutputTag tag(iif);
    NS_LOG_DEBUG("Valid Route not found");
    if (!p->PeekPacketTag(tag))
    {
        p->AddPacketTag(tag);
    }
    return LoopbackRoute(header, oif);
}

void
RoutingProtocol::DeferredRouteOutput(Ptr<const Packet> p,
                                     const Ipv4Header& header,
                                     UnicastForwardCallback ucb,
                                     ErrorCallback ecb)
{
    NS_LOG_FUNCTION(this << p << header);
    NS_ASSERT(p && p != Ptr<Packet>());

    QueueEntry newEntry(p, header, ucb, ecb);
    bool result = m_queue.Enqueue(newEntry);
    if (result)
    {
        NS_LOG_LOGIC("Add packet " << p->GetUid() << " to queue. Protocol "
                                   << (uint16_t)header.GetProtocol());
        RoutingTableEntry rt;
        bool result = m_routingTable.LookupRoute(header.GetDestination(), rt);
        if (!result || ((rt.GetFlag() != IN_SEARCH) && result))
        {
            NS_LOG_LOGIC("Send new RREQ for outbound packet to " << header.GetDestination());
            SendRequest(header.GetDestination());
        }
    }
}

bool
RoutingProtocol::RouteInput(Ptr<const Packet> p,
                            const Ipv4Header& header,
                            Ptr<const NetDevice> idev,
                            const UnicastForwardCallback& ucb,
                            const MulticastForwardCallback& mcb,
                            const LocalDeliverCallback& lcb,
                            const ErrorCallback& ecb)
{
    NS_LOG_FUNCTION(this << p->GetUid() << header.GetDestination() << idev->GetAddress());
    if (m_socketAddresses.empty())
    {
        NS_LOG_LOGIC("No aodv interfaces");
        return false;
    }
    NS_ASSERT(m_ipv4);
    NS_ASSERT(p);
    // Check if input device supports IP
    NS_ASSERT(m_ipv4->GetInterfaceForDevice(idev) >= 0);
    int32_t iif = m_ipv4->GetInterfaceForDevice(idev);

    Ipv4Address dst = header.GetDestination();
    Ipv4Address origin = header.GetSource();

    // Deferred route request
    if (idev == m_lo)
    {
        DeferredRouteOutputTag tag;
        if (p->PeekPacketTag(tag))
        {
            DeferredRouteOutput(p, header, ucb, ecb);
            return true;
        }
    }

    // Duplicate of own packet
    if (IsMyOwnAddress(origin))
    {
        return true;
    }

    // AODV is not a multicast routing protocol
    if (dst.IsMulticast())
    {
        return false;
    }

    // Broadcast local delivery/forwarding
    for (auto j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
    {
        Ipv4InterfaceAddress iface = j->second;
        if (m_ipv4->GetInterfaceForAddress(iface.GetLocal()) == iif)
        {
            if (dst == iface.GetBroadcast() || dst.IsBroadcast())
            {
                if (m_dpd.IsDuplicate(p, header))
                {
                    NS_LOG_DEBUG("Duplicated packet " << p->GetUid() << " from " << origin
                                                      << ". Drop.");
                    return true;
                }
                UpdateRouteLifeTime(origin, m_activeRouteTimeout);
                Ptr<Packet> packet = p->Copy();
                if (!lcb.IsNull())
                {
                    NS_LOG_LOGIC("Broadcast local delivery to " << iface.GetLocal());
                    lcb(p, header, iif);
                    // Fall through to additional processing
                }
                else
                {
                    NS_LOG_ERROR("Unable to deliver packet locally due to null callback "
                                 << p->GetUid() << " from " << origin);
                    ecb(p, header, Socket::ERROR_NOROUTETOHOST);
                }
                if (!m_enableBroadcast)
                {
                    return true;
                }
                if (header.GetProtocol() == UdpL4Protocol::PROT_NUMBER)
                {
                    UdpHeader udpHeader;
                    p->PeekHeader(udpHeader);
                    if (udpHeader.GetDestinationPort() == AODV_PORT)
                    {
                        // AODV packets sent in broadcast are already managed
                        return true;
                    }
                }
                if (header.GetTtl() > 1)
                {
                    NS_LOG_LOGIC("Forward broadcast. TTL " << (uint16_t)header.GetTtl());
                    RoutingTableEntry toBroadcast;
                    if (m_routingTable.LookupRoute(dst, toBroadcast))
                    {
                        Ptr<Ipv4Route> route = toBroadcast.GetRoute();
                        ucb(route, packet, header);
                    }
                    else
                    {
                        NS_LOG_DEBUG("No route to forward broadcast. Drop packet " << p->GetUid());
                    }
                }
                else
                {
                    NS_LOG_DEBUG("TTL exceeded. Drop packet " << p->GetUid());
                }
                return true;
            }
        }
    }

    // Unicast local delivery
    if (m_ipv4->IsDestinationAddress(dst, iif))
    {
        UpdateRouteLifeTime(origin, m_activeRouteTimeout);
        RoutingTableEntry toOrigin;
        if (m_routingTable.LookupValidRoute(origin, toOrigin))
        {
            UpdateRouteLifeTime(toOrigin.GetNextHop(), m_activeRouteTimeout);
            m_nb.Update(toOrigin.GetNextHop(), m_activeRouteTimeout);
        }
        if (!lcb.IsNull())
        {
            NS_LOG_LOGIC("Unicast local delivery to " << dst);
            lcb(p, header, iif);
        }
        else
        {
            NS_LOG_ERROR("Unable to deliver packet locally due to null callback "
                         << p->GetUid() << " from " << origin);
            ecb(p, header, Socket::ERROR_NOROUTETOHOST);
        }
        return true;
    }

    // Check if input device supports IP forwarding
    if (!m_ipv4->IsForwarding(iif))
    {
        NS_LOG_LOGIC("Forwarding disabled for this interface");
        ecb(p, header, Socket::ERROR_NOROUTETOHOST);
        return true;
    }

    // Forwarding
    return Forwarding(p, header, ucb, ecb);
}

bool
RoutingProtocol::Forwarding(Ptr<const Packet> p,
                            const Ipv4Header& header,
                            UnicastForwardCallback ucb,
                            ErrorCallback ecb)
{
    NS_LOG_FUNCTION(this);
    Ipv4Address dst = header.GetDestination();
    Ipv4Address origin = header.GetSource();
    m_routingTable.Purge();
    RoutingTableEntry toDst;
    if (m_routingTable.LookupRoute(dst, toDst))
    {
        if (toDst.GetFlag() == VALID)
        {
            Ptr<Ipv4Route> route = toDst.GetRoute();
            NS_LOG_LOGIC(route->GetSource() << " forwarding to " << dst << " from " << origin
                                            << " packet " << p->GetUid());
            if (m_isBlackhole)
            {
                bool isAodvControl = false;
                if (header.GetProtocol() == UdpL4Protocol::PROT_NUMBER)
                {
                    UdpHeader udpHeader;
                    if (p->PeekHeader(udpHeader))
                    {
                        isAodvControl = (udpHeader.GetDestinationPort() == AODV_PORT ||
                                         udpHeader.GetSourcePort() == AODV_PORT);
                    }
                }
                if (!isAodvControl && m_uniformRandomVariable->GetValue(0.0, 1.0) < m_blackholeDropRate)
                {
                    ++m_attackDroppedPackets;
                    m_demoEventTrace("BLACKHOLE_DROP",
                                     CrispSelfIp(),
                                     origin,
                                     dst,
                                     p->GetUid(),
                                     p->GetSize());
                    return true;
                }
            }

            /*
             *  Each time a route is used to forward a data packet, its Active Route
             *  Lifetime field of the source, destination and the next hop on the
             *  path to the destination is updated to be no less than the current
             *  time plus ActiveRouteTimeout.
             */
            UpdateRouteLifeTime(origin, m_activeRouteTimeout);
            UpdateRouteLifeTime(dst, m_activeRouteTimeout);
            UpdateRouteLifeTime(route->GetGateway(), m_activeRouteTimeout);
            MdaNoteDataRouteGateway(route->GetGateway());
            /*
             *  Since the route between each originator and destination pair is expected to be
             * symmetric, the Active Route Lifetime for the previous hop, along the reverse path
             * back to the IP source, is also updated to be no less than the current time plus
             * ActiveRouteTimeout
             */
            RoutingTableEntry toOrigin;
            m_routingTable.LookupRoute(origin, toOrigin);
            UpdateRouteLifeTime(toOrigin.GetNextHop(), m_activeRouteTimeout);

            m_nb.Update(route->GetGateway(), m_activeRouteTimeout);
            m_nb.Update(toOrigin.GetNextHop(), m_activeRouteTimeout);

            ucb(route, p, header);
            return true;
        }
        else
        {
            if (toDst.GetValidSeqNo())
            {
                SendRerrWhenNoRouteToForward(dst, toDst.GetSeqNo(), origin);
                NS_LOG_DEBUG("Drop packet " << p->GetUid() << " because no route to forward it.");
                return false;
            }
        }
    }
    NS_LOG_LOGIC("route not found to " << dst << ". Send RERR message.");
    NS_LOG_DEBUG("Drop packet " << p->GetUid() << " because no route to forward it.");
    SendRerrWhenNoRouteToForward(dst, 0, origin);
    return false;
}

void
RoutingProtocol::SetIpv4(Ptr<Ipv4> ipv4)
{
    NS_ASSERT(ipv4);
    NS_ASSERT(!m_ipv4);

    m_ipv4 = ipv4;

    // Create lo route. It is asserted that the only one interface up for now is loopback
    NS_ASSERT(m_ipv4->GetNInterfaces() == 1 &&
              m_ipv4->GetAddress(0, 0).GetLocal() == Ipv4Address("127.0.0.1"));
    m_lo = m_ipv4->GetNetDevice(0);
    NS_ASSERT(m_lo);
    // Remember lo route
    RoutingTableEntry rt(
        /*dev=*/m_lo,
        /*dst=*/Ipv4Address::GetLoopback(),
        /*vSeqNo=*/true,
        /*seqNo=*/0,
        /*iface=*/Ipv4InterfaceAddress(Ipv4Address::GetLoopback(), Ipv4Mask("255.0.0.0")),
        /*hops=*/1,
        /*nextHop=*/Ipv4Address::GetLoopback(),
        /*lifetime=*/Simulator::GetMaximumSimulationTime());
    m_routingTable.AddRoute(rt);

    Simulator::ScheduleNow(&RoutingProtocol::Start, this);
}

void
RoutingProtocol::NotifyInterfaceUp(uint32_t i)
{
    NS_LOG_FUNCTION(this << m_ipv4->GetAddress(i, 0).GetLocal());
    Ptr<Ipv4L3Protocol> l3 = m_ipv4->GetObject<Ipv4L3Protocol>();
    if (l3->GetNAddresses(i) > 1)
    {
        NS_LOG_WARN("AODV does not work with more then one address per each interface.");
    }
    Ipv4InterfaceAddress iface = l3->GetAddress(i, 0);
    if (iface.GetLocal() == Ipv4Address("127.0.0.1"))
    {
        return;
    }

    // Create a socket to listen only on this interface
    Ptr<Socket> socket = Socket::CreateSocket(GetObject<Node>(), UdpSocketFactory::GetTypeId());
    NS_ASSERT(socket);
    socket->SetRecvCallback(MakeCallback(&RoutingProtocol::RecvAodv, this));
    socket->BindToNetDevice(l3->GetNetDevice(i));
    socket->Bind(InetSocketAddress(iface.GetLocal(), AODV_PORT));
    socket->SetAllowBroadcast(true);
    socket->SetIpRecvTtl(true);
    m_socketAddresses.insert(std::make_pair(socket, iface));

    // create also a subnet broadcast socket
    socket = Socket::CreateSocket(GetObject<Node>(), UdpSocketFactory::GetTypeId());
    NS_ASSERT(socket);
    socket->SetRecvCallback(MakeCallback(&RoutingProtocol::RecvAodv, this));
    socket->BindToNetDevice(l3->GetNetDevice(i));
    socket->Bind(InetSocketAddress(iface.GetBroadcast(), AODV_PORT));
    socket->SetAllowBroadcast(true);
    socket->SetIpRecvTtl(true);
    m_socketSubnetBroadcastAddresses.insert(std::make_pair(socket, iface));

    if (m_enableCrisp && m_crispAuthEnabled)
    {
        CrispInitChain();
        Simulator::Schedule(MilliSeconds(1), &RoutingProtocol::CrispInstallKnownAnchors, this);
    }

    // Add local broadcast record to the routing table
    Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(iface.GetLocal()));
    RoutingTableEntry rt(/*dev=*/dev,
                         /*dst=*/iface.GetBroadcast(),
                         /*vSeqNo=*/true,
                         /*seqNo=*/0,
                         /*iface=*/iface,
                         /*hops=*/1,
                         /*nextHop=*/iface.GetBroadcast(),
                         /*lifetime=*/Simulator::GetMaximumSimulationTime());
    m_routingTable.AddRoute(rt);

    if (l3->GetInterface(i)->GetArpCache())
    {
        m_nb.AddArpCache(l3->GetInterface(i)->GetArpCache());
    }

    // Allow neighbor manager use this interface for layer 2 feedback if possible
    Ptr<WifiNetDevice> wifi = dev->GetObject<WifiNetDevice>();
    if (!wifi)
    {
        return;
    }
    Ptr<WifiMac> mac = wifi->GetMac();
    if (!mac)
    {
        return;
    }

    mac->TraceConnectWithoutContext("DroppedMpdu",
                                    MakeCallback(&RoutingProtocol::NotifyTxError, this));
}

void
RoutingProtocol::NotifyTxError(WifiMacDropReason reason, Ptr<const WifiMpdu> mpdu)
{
    m_nb.GetTxErrorCallback()(mpdu->GetHeader());
}

void
RoutingProtocol::NotifyInterfaceDown(uint32_t i)
{
    NS_LOG_FUNCTION(this << m_ipv4->GetAddress(i, 0).GetLocal());

    // Disable layer 2 link state monitoring (if possible)
    Ptr<Ipv4L3Protocol> l3 = m_ipv4->GetObject<Ipv4L3Protocol>();
    Ptr<NetDevice> dev = l3->GetNetDevice(i);
    Ptr<WifiNetDevice> wifi = dev->GetObject<WifiNetDevice>();
    if (wifi)
    {
        Ptr<WifiMac> mac = wifi->GetMac()->GetObject<AdhocWifiMac>();
        if (mac)
        {
            mac->TraceDisconnectWithoutContext("DroppedMpdu",
                                               MakeCallback(&RoutingProtocol::NotifyTxError, this));
            m_nb.DelArpCache(l3->GetInterface(i)->GetArpCache());
        }
    }

    // Close socket
    Ptr<Socket> socket = FindSocketWithInterfaceAddress(m_ipv4->GetAddress(i, 0));
    NS_ASSERT(socket);
    socket->Close();
    m_socketAddresses.erase(socket);

    // Close socket
    socket = FindSubnetBroadcastSocketWithInterfaceAddress(m_ipv4->GetAddress(i, 0));
    NS_ASSERT(socket);
    socket->Close();
    m_socketSubnetBroadcastAddresses.erase(socket);

    if (m_socketAddresses.empty())
    {
        NS_LOG_LOGIC("No aodv interfaces");
        m_htimer.Cancel();
        m_nb.Clear();
        m_routingTable.Clear();
        return;
    }
    m_routingTable.DeleteAllRoutesFromInterface(m_ipv4->GetAddress(i, 0));
}

void
RoutingProtocol::NotifyAddAddress(uint32_t i, Ipv4InterfaceAddress address)
{
    NS_LOG_FUNCTION(this << " interface " << i << " address " << address);
    Ptr<Ipv4L3Protocol> l3 = m_ipv4->GetObject<Ipv4L3Protocol>();
    if (!l3->IsUp(i))
    {
        return;
    }
    if (l3->GetNAddresses(i) == 1)
    {
        Ipv4InterfaceAddress iface = l3->GetAddress(i, 0);
        Ptr<Socket> socket = FindSocketWithInterfaceAddress(iface);
        if (!socket)
        {
            if (iface.GetLocal() == Ipv4Address("127.0.0.1"))
            {
                return;
            }
            // Create a socket to listen only on this interface
            Ptr<Socket> socket =
                Socket::CreateSocket(GetObject<Node>(), UdpSocketFactory::GetTypeId());
            NS_ASSERT(socket);
            socket->SetRecvCallback(MakeCallback(&RoutingProtocol::RecvAodv, this));
            socket->BindToNetDevice(l3->GetNetDevice(i));
            socket->Bind(InetSocketAddress(iface.GetLocal(), AODV_PORT));
            socket->SetAllowBroadcast(true);
            m_socketAddresses.insert(std::make_pair(socket, iface));

            // create also a subnet directed broadcast socket
            socket = Socket::CreateSocket(GetObject<Node>(), UdpSocketFactory::GetTypeId());
            NS_ASSERT(socket);
            socket->SetRecvCallback(MakeCallback(&RoutingProtocol::RecvAodv, this));
            socket->BindToNetDevice(l3->GetNetDevice(i));
            socket->Bind(InetSocketAddress(iface.GetBroadcast(), AODV_PORT));
            socket->SetAllowBroadcast(true);
            socket->SetIpRecvTtl(true);
            m_socketSubnetBroadcastAddresses.insert(std::make_pair(socket, iface));

            // Add local broadcast record to the routing table
            Ptr<NetDevice> dev =
                m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(iface.GetLocal()));
            RoutingTableEntry rt(/*dev=*/dev,
                                 /*dst=*/iface.GetBroadcast(),
                                 /*vSeqNo=*/true,
                                 /*seqNo=*/0,
                                 /*iface=*/iface,
                                 /*hops=*/1,
                                 /*nextHop=*/iface.GetBroadcast(),
                                 /*lifetime=*/Simulator::GetMaximumSimulationTime());
            m_routingTable.AddRoute(rt);
        }
    }
    else
    {
        NS_LOG_LOGIC("AODV does not work with more then one address per each interface. Ignore "
                     "added address");
    }
}

void
RoutingProtocol::NotifyRemoveAddress(uint32_t i, Ipv4InterfaceAddress address)
{
    NS_LOG_FUNCTION(this);
    Ptr<Socket> socket = FindSocketWithInterfaceAddress(address);
    if (socket)
    {
        m_routingTable.DeleteAllRoutesFromInterface(address);
        socket->Close();
        m_socketAddresses.erase(socket);

        Ptr<Socket> unicastSocket = FindSubnetBroadcastSocketWithInterfaceAddress(address);
        if (unicastSocket)
        {
            unicastSocket->Close();
            m_socketAddresses.erase(unicastSocket);
        }

        Ptr<Ipv4L3Protocol> l3 = m_ipv4->GetObject<Ipv4L3Protocol>();
        if (l3->GetNAddresses(i))
        {
            Ipv4InterfaceAddress iface = l3->GetAddress(i, 0);
            // Create a socket to listen only on this interface
            Ptr<Socket> socket =
                Socket::CreateSocket(GetObject<Node>(), UdpSocketFactory::GetTypeId());
            NS_ASSERT(socket);
            socket->SetRecvCallback(MakeCallback(&RoutingProtocol::RecvAodv, this));
            // Bind to any IP address so that broadcasts can be received
            socket->BindToNetDevice(l3->GetNetDevice(i));
            socket->Bind(InetSocketAddress(iface.GetLocal(), AODV_PORT));
            socket->SetAllowBroadcast(true);
            socket->SetIpRecvTtl(true);
            m_socketAddresses.insert(std::make_pair(socket, iface));

            // create also a unicast socket
            socket = Socket::CreateSocket(GetObject<Node>(), UdpSocketFactory::GetTypeId());
            NS_ASSERT(socket);
            socket->SetRecvCallback(MakeCallback(&RoutingProtocol::RecvAodv, this));
            socket->BindToNetDevice(l3->GetNetDevice(i));
            socket->Bind(InetSocketAddress(iface.GetBroadcast(), AODV_PORT));
            socket->SetAllowBroadcast(true);
            socket->SetIpRecvTtl(true);
            m_socketSubnetBroadcastAddresses.insert(std::make_pair(socket, iface));

            // Add local broadcast record to the routing table
            Ptr<NetDevice> dev =
                m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(iface.GetLocal()));
            RoutingTableEntry rt(/*dev=*/dev,
                                 /*dst=*/iface.GetBroadcast(),
                                 /*vSeqNo=*/true,
                                 /*seqNo=*/0,
                                 /*iface=*/iface,
                                 /*hops=*/1,
                                 /*nextHop=*/iface.GetBroadcast(),
                                 /*lifetime=*/Simulator::GetMaximumSimulationTime());
            m_routingTable.AddRoute(rt);
        }
        if (m_socketAddresses.empty())
        {
            NS_LOG_LOGIC("No aodv interfaces");
            m_htimer.Cancel();
            m_nb.Clear();
            m_routingTable.Clear();
            return;
        }
    }
    else
    {
        NS_LOG_LOGIC("Remove address not participating in AODV operation");
    }
}

bool
RoutingProtocol::IsMyOwnAddress(Ipv4Address src)
{
    NS_LOG_FUNCTION(this << src);
    for (auto j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
    {
        Ipv4InterfaceAddress iface = j->second;
        if (src == iface.GetLocal())
        {
            return true;
        }
    }
    return false;
}

Ptr<Ipv4Route>
RoutingProtocol::LoopbackRoute(const Ipv4Header& hdr, Ptr<NetDevice> oif) const
{
    NS_LOG_FUNCTION(this << hdr);
    NS_ASSERT(m_lo);
    Ptr<Ipv4Route> rt = Create<Ipv4Route>();
    rt->SetDestination(hdr.GetDestination());
    //
    // Source address selection here is tricky.  The loopback route is
    // returned when AODV does not have a route; this causes the packet
    // to be looped back and handled (cached) in RouteInput() method
    // while a route is found. However, connection-oriented protocols
    // like TCP need to create an endpoint four-tuple (src, src port,
    // dst, dst port) and create a pseudo-header for checksumming.  So,
    // AODV needs to guess correctly what the eventual source address
    // will be.
    //
    // For single interface, single address nodes, this is not a problem.
    // When there are possibly multiple outgoing interfaces, the policy
    // implemented here is to pick the first available AODV interface.
    // If RouteOutput() caller specified an outgoing interface, that
    // further constrains the selection of source address
    //
    auto j = m_socketAddresses.begin();
    if (oif)
    {
        // Iterate to find an address on the oif device
        for (j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
        {
            Ipv4Address addr = j->second.GetLocal();
            int32_t interface = m_ipv4->GetInterfaceForAddress(addr);
            if (oif == m_ipv4->GetNetDevice(static_cast<uint32_t>(interface)))
            {
                rt->SetSource(addr);
                break;
            }
        }
    }
    else
    {
        rt->SetSource(j->second.GetLocal());
    }
    NS_ASSERT_MSG(rt->GetSource() != Ipv4Address(), "Valid AODV source address not found");
    rt->SetGateway(Ipv4Address("127.0.0.1"));
    rt->SetOutputDevice(m_lo);
    return rt;
}

void
RoutingProtocol::SendRequest(Ipv4Address dst)
{
    NS_LOG_FUNCTION(this << dst);
    // A node SHOULD NOT originate more than RREQ_RATELIMIT RREQ messages per second.
    if (m_rreqCount == m_rreqRateLimit)
    {
        Simulator::Schedule(m_rreqRateLimitTimer.GetDelayLeft() + MicroSeconds(100),
                            &RoutingProtocol::SendRequest,
                            this,
                            dst);
        return;
    }
    else
    {
        m_rreqCount++;
    }
    // Create RREQ header
    RreqHeader rreqHeader;
    rreqHeader.SetDst(dst);

    RoutingTableEntry rt;
    // Using the Hop field in Routing Table to manage the expanding ring search
    uint16_t ttl = m_ttlStart;
    if (m_routingTable.LookupRoute(dst, rt))
    {
        if (rt.GetFlag() != IN_SEARCH)
        {
            ttl = std::min<uint16_t>(rt.GetHop() + m_ttlIncrement, m_netDiameter);
        }
        else
        {
            ttl = rt.GetHop() + m_ttlIncrement;
            if (ttl > m_ttlThreshold)
            {
                ttl = m_netDiameter;
            }
        }
        if (ttl == m_netDiameter)
        {
            rt.IncrementRreqCnt();
        }
        if (rt.GetValidSeqNo())
        {
            rreqHeader.SetDstSeqno(rt.GetSeqNo());
        }
        else
        {
            rreqHeader.SetUnknownSeqno(true);
        }
        rt.SetHop(ttl);
        rt.SetFlag(IN_SEARCH);
        rt.SetLifeTime(m_pathDiscoveryTime);
        m_routingTable.Update(rt);
    }
    else
    {
        rreqHeader.SetUnknownSeqno(true);
        Ptr<NetDevice> dev = nullptr;
        RoutingTableEntry newEntry(/*dev=*/dev,
                                   /*dst=*/dst,
                                   /*vSeqNo=*/false,
                                   /*seqNo=*/0,
                                   /*iface=*/Ipv4InterfaceAddress(),
                                   /*hops=*/ttl,
                                   /*nextHop=*/Ipv4Address(),
                                   /*lifetime=*/m_pathDiscoveryTime);
        // Check if TtlStart == NetDiameter
        if (ttl == m_netDiameter)
        {
            newEntry.IncrementRreqCnt();
        }
        newEntry.SetFlag(IN_SEARCH);
        m_routingTable.AddRoute(newEntry);
    }

    if (m_gratuitousReply)
    {
        rreqHeader.SetGratuitousRrep(true);
    }
    if (m_destinationOnly)
    {
        rreqHeader.SetDestinationOnly(true);
    }

    m_seqNo++;
    rreqHeader.SetOriginSeqno(m_seqNo);
    m_requestId++;
    rreqHeader.SetId(m_requestId);

    // Send RREQ as subnet directed broadcast from each interface used by aodv
    for (auto j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
    {
        Ptr<Socket> socket = j->first;
        Ipv4InterfaceAddress iface = j->second;

        rreqHeader.SetOrigin(iface.GetLocal());
        m_rreqIdCache.IsDuplicate(iface.GetLocal(), m_requestId);

        Ptr<Packet> packet = Create<Packet>();
        SocketIpTtlTag tag;
        tag.SetTtl(ttl);
        packet->AddPacketTag(tag);
        packet->AddHeader(rreqHeader);
        TypeHeader tHeader(AODVTYPE_RREQ);
        packet->AddHeader(tHeader);
        // Send to all-hosts broadcast if on /32 addr, subnet-directed otherwise
        Ipv4Address destination;
        if (iface.GetMask() == Ipv4Mask::GetOnes())
        {
            destination = Ipv4Address("255.255.255.255");
        }
        else
        {
            destination = iface.GetBroadcast();
        }
        NS_LOG_DEBUG("Send RREQ with id " << rreqHeader.GetId() << " to socket");
        m_lastBcastTime = Simulator::Now();
        Simulator::Schedule(MilliSeconds(m_uniformRandomVariable->GetInteger(0, 10)),
                            &RoutingProtocol::SendTo,
                            this,
                            socket,
                            packet,
                            destination);
    }
    ScheduleRreqRetry(dst);
}

void
RoutingProtocol::SendTo(Ptr<Socket> socket, Ptr<Packet> packet, Ipv4Address destination)
{
    socket->SendTo(packet, 0, InetSocketAddress(destination, AODV_PORT));
}

void
RoutingProtocol::ScheduleRreqRetry(Ipv4Address dst)
{
    NS_LOG_FUNCTION(this << dst);
    if (m_addressReqTimer.find(dst) == m_addressReqTimer.end())
    {
        Timer timer(Timer::CANCEL_ON_DESTROY);
        m_addressReqTimer[dst] = timer;
    }
    m_addressReqTimer[dst].SetFunction(&RoutingProtocol::RouteRequestTimerExpire, this);
    m_addressReqTimer[dst].Cancel();
    m_addressReqTimer[dst].SetArguments(dst);
    RoutingTableEntry rt;
    m_routingTable.LookupRoute(dst, rt);
    Time retry;
    if (rt.GetHop() < m_netDiameter)
    {
        retry = 2 * m_nodeTraversalTime * (rt.GetHop() + m_timeoutBuffer);
    }
    else
    {
        NS_ABORT_MSG_UNLESS(rt.GetRreqCnt() > 0, "Unexpected value for GetRreqCount ()");
        uint16_t backoffFactor = rt.GetRreqCnt() - 1;
        // Cap the backoff factor to prevent 32-bit shift overflow and crazy time scheduling
        backoffFactor = std::min<uint16_t>(backoffFactor, 14);
        NS_LOG_LOGIC("Applying binary exponential backoff factor " << backoffFactor);
        retry = m_netTraversalTime * (1 << backoffFactor);
    }
    m_addressReqTimer[dst].Schedule(retry);
    NS_LOG_LOGIC("Scheduled RREQ retry in " << retry.As(Time::S));
}

void
RoutingProtocol::RecvAodv(Ptr<Socket> socket)
{
    NS_LOG_FUNCTION(this << socket);
    Address sourceAddress;
    Ptr<Packet> packet = socket->RecvFrom(sourceAddress);
    InetSocketAddress inetSourceAddr = InetSocketAddress::ConvertFrom(sourceAddress);
    Ipv4Address sender = inetSourceAddr.GetIpv4();
    Ipv4Address receiver;

    if (m_socketAddresses.find(socket) != m_socketAddresses.end())
    {
        receiver = m_socketAddresses[socket].GetLocal();
    }
    else if (m_socketSubnetBroadcastAddresses.find(socket) !=
             m_socketSubnetBroadcastAddresses.end())
    {
        receiver = m_socketSubnetBroadcastAddresses[socket].GetLocal();
    }
    else
    {
        NS_ASSERT_MSG(false, "Received a packet from an unknown socket");
    }
    NS_LOG_DEBUG("AODV node " << this << " received a AODV packet from " << sender << " to "
                              << receiver);

    UpdateRouteToNeighbor(sender, receiver);
    TypeHeader tHeader(AODVTYPE_RREQ);
    packet->RemoveHeader(tHeader);
    if (!tHeader.IsValid())
    {
        NS_LOG_DEBUG("AODV message " << packet->GetUid() << " with unknown type received: "
                                     << tHeader.Get() << ". Drop");
        return; // drop
    }
    switch (tHeader.Get())
    {
    case AODVTYPE_RREQ: {
        RecvRequest(packet, receiver, sender);
        break;
    }
    case AODVTYPE_RREP: {
        RecvReply(packet, receiver, sender);
        break;
    }
    case AODVTYPE_RERR: {
        RecvError(packet, sender);
        break;
    }
    case AODVTYPE_RREP_ACK: {
        RecvReplyAck(sender);
        break;
    }
    }
}

bool
RoutingProtocol::UpdateRouteLifeTime(Ipv4Address addr, Time lifetime)
{
    NS_LOG_FUNCTION(this << addr << lifetime);
    RoutingTableEntry rt;
    if (m_routingTable.LookupRoute(addr, rt))
    {
        if (rt.GetFlag() == VALID)
        {
            NS_LOG_DEBUG("Updating VALID route");
            rt.SetRreqCnt(0);
            rt.SetLifeTime(std::max(lifetime, rt.GetLifeTime()));
            m_routingTable.Update(rt);
            return true;
        }
    }
    return false;
}

void
RoutingProtocol::UpdateRouteToNeighbor(Ipv4Address sender, Ipv4Address receiver)
{
    NS_LOG_FUNCTION(this << "sender " << sender << " receiver " << receiver);
    RoutingTableEntry toNeighbor;
    if (!m_routingTable.LookupRoute(sender, toNeighbor))
    {
        Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver));
        RoutingTableEntry newEntry(
            /*dev=*/dev,
            /*dst=*/sender,
            /*vSeqNo=*/false,
            /*seqNo=*/0,
            /*iface=*/m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0),
            /*hops=*/1,
            /*nextHop=*/sender,
            /*lifetime=*/m_activeRouteTimeout);
        m_routingTable.AddRoute(newEntry);
    }
    else
    {
        Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver));
        if (toNeighbor.GetValidSeqNo() && (toNeighbor.GetHop() == 1) &&
            (toNeighbor.GetOutputDevice() == dev))
        {
            toNeighbor.SetLifeTime(std::max(m_activeRouteTimeout, toNeighbor.GetLifeTime()));
        }
        else
        {
            RoutingTableEntry newEntry(
                /*dev=*/dev,
                /*dst=*/sender,
                /*vSeqNo=*/false,
                /*seqNo=*/0,
                /*iface=*/m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0),
                /*hops=*/1,
                /*nextHop=*/sender,
                /*lifetime=*/std::max(m_activeRouteTimeout, toNeighbor.GetLifeTime()));
            m_routingTable.Update(newEntry);
        }
    }
}

void
RoutingProtocol::RecvRequest(Ptr<Packet> p, Ipv4Address receiver, Ipv4Address src)
{
    NS_LOG_FUNCTION(this);
    RreqHeader rreqHeader;
    p->RemoveHeader(rreqHeader);

    // A node ignores all RREQs received from any node in its blacklist
    RoutingTableEntry toPrev;
    if (m_routingTable.LookupRoute(src, toPrev))
    {
        if (toPrev.IsUnidirectional())
        {
            NS_LOG_DEBUG("Ignoring RREQ from node in blacklist");
            return;
        }
    }

    uint32_t id = rreqHeader.GetId();
    Ipv4Address origin = rreqHeader.GetOrigin();
    m_demoEventTrace("RREQ_RX", CrispSelfIp(), src, rreqHeader.GetDst(), p->GetUid(), id);

    MdaRecordSeenRreq(origin, id, src);

    /*
     *  Node checks to determine whether it has received a RREQ with the same Originator IP Address
     * and RREQ ID. If such a RREQ has been received, the node silently discards the newly received
     * RREQ.
     */
    if (m_rreqIdCache.IsDuplicate(origin, id))
    {
        NS_LOG_DEBUG("Ignoring RREQ due to duplicate");
        return;
    }

    // Increment RREQ hop count
    uint8_t hop = rreqHeader.GetHopCount() + 1;
    rreqHeader.SetHopCount(hop);

    if (m_enableMobilityFilterAodv && !IsMyOwnAddress(rreqHeader.GetDst()))
    {
        const double selfSpeed = MdaGetSelfSpeed();
        const double threshold = MdaComputeAdaptiveSpeedThreshold();
        if (selfSpeed > threshold)
        {
            ++m_mdaRreqSuppressedBySpeed;
            m_demoEventTrace("MDA_RREQ_SUPPRESS",
                             CrispSelfIp(),
                             src,
                             rreqHeader.GetDst(),
                             p->GetUid(),
                             id);
            NS_LOG_WARN("MDA-RREQ-SUPPRESS self=" << CrispSelfIp() << " speed=" << selfSpeed
                        << " threshold=" << threshold << " origin=" << origin << " id=" << id);
            return;
        }
    }

    if (m_isBlackhole && !IsMyOwnAddress(rreqHeader.GetDst()))
    {
        uint32_t forgedSeq = std::max<uint32_t>(rreqHeader.GetDstSeqno() + 1000, m_seqNo + 1000);
        RrepHeader forgedRrep(/*prefixSize=*/0,
                              /*hopCount=*/1,
                              /*dst=*/rreqHeader.GetDst(),
                              /*dstSeqNo=*/forgedSeq,
                              /*origin=*/rreqHeader.GetOrigin(),
                              /*lifetime=*/Seconds(10));
        if (m_enableMobilityFilterAodv)
        {
            forgedRrep.SetMdaFloodingIdExtension(true);
            forgedRrep.SetMdaFloodingId(rreqHeader.GetId());
        }
        // Outsider threat model: the colluder does NOT hold any node's secret
        // chain seed, so it cannot produce a valid authenticator. Stamp an
        // invalid tag (0) so the receiver's OFA verification rejects this RREP.
        // Exception: in valid-tag-replay mode, if we have sniffed a legitimate
        // (seq, tag, epoch) tuple for this destination, we reuse it to bypass OFA.
        // The forged sequence number is adjusted to match the sniffed sequence so
        // the replay is actually valid when checked against the chain.
        if (m_useValidTagReplay)
        {
            auto it = m_sniffedValidTags.find(rreqHeader.GetDst());
            if (it != m_sniffedValidTags.end())
            {
                const auto& [sSeq, sTag, sEpoch] = it->second;
                // Override the forged sequence to match the sniffed one — still
                // inflated relative to honest nodes because attackers sniff recent
                // high-seq RREPs, but now carries a valid chain element.
                forgedSeq = sSeq;
                forgedRrep.SetDstSeqno(forgedSeq);
                forgedRrep.SetAuthTag(sTag);
                forgedRrep.SetEpoch(sEpoch);
            }
            else
            {
                forgedRrep.SetAuthTag(0); // Zero tag until valid destination tuple is sniffed
            }
        }
        else
        {
            forgedRrep.SetAuthTag(0);
        }
        Ptr<Packet> forgedPacket = Create<Packet>();
        SocketIpTtlTag ttl;
        ttl.SetTtl(64);
        forgedPacket->AddPacketTag(ttl);
        forgedPacket->AddHeader(forgedRrep);
        forgedPacket->AddHeader(TypeHeader(AODVTYPE_RREP));
        Ptr<Socket> socket = FindSocketWithInterfaceAddress(
            m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0));
        if (socket)
        {
            socket->SendTo(forgedPacket, 0, InetSocketAddress(src, AODV_PORT));
            ++m_attackForgedReplies;
            m_demoEventTrace("MALICIOUS_RREP_TX",
                             CrispSelfIp(),
                             src,
                             rreqHeader.GetDst(),
                             forgedPacket->GetUid(),
                             forgedSeq);
        }
        return;
    }

    /*
     *  When the reverse route is created or updated, the following actions on the route are also
     * carried out:
     *  1. the Originator Sequence Number from the RREQ is compared to the corresponding destination
     * sequence number in the route table entry and copied if greater than the existing value there
     *  2. the valid sequence number field is set to true;
     *  3. the next hop in the routing table becomes the node from which the  RREQ was received
     *  4. the hop count is copied from the Hop Count in the RREQ message;
     *  5. the Lifetime is set to be the maximum of (ExistingLifetime, MinimalLifetime), where
     *     MinimalLifetime = current time + 2*NetTraversalTime - 2*HopCount*NodeTraversalTime
     */
    RoutingTableEntry toOrigin;
    if (!m_routingTable.LookupRoute(origin, toOrigin))
    {
        Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver));
        RoutingTableEntry newEntry(
            /*dev=*/dev,
            /*dst=*/origin,
            /*vSeqNo=*/true,
            /*seqNo=*/rreqHeader.GetOriginSeqno(),
            /*iface=*/m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0),
            /*hops=*/hop,
            /*nextHop=*/src,
            /*lifetime=*/Time(2 * m_netTraversalTime - 2 * hop * m_nodeTraversalTime));
        m_routingTable.AddRoute(newEntry);
    }
    else
    {
        if (toOrigin.GetValidSeqNo())
        {
            if (int32_t(rreqHeader.GetOriginSeqno()) - int32_t(toOrigin.GetSeqNo()) > 0)
            {
                toOrigin.SetSeqNo(rreqHeader.GetOriginSeqno());
            }
        }
        else
        {
            toOrigin.SetSeqNo(rreqHeader.GetOriginSeqno());
        }
        toOrigin.SetValidSeqNo(true);
        toOrigin.SetNextHop(src);
        toOrigin.SetOutputDevice(m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver)));
        toOrigin.SetInterface(m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0));
        toOrigin.SetHop(hop);
        toOrigin.SetLifeTime(std::max(Time(2 * m_netTraversalTime - 2 * hop * m_nodeTraversalTime),
                                      toOrigin.GetLifeTime()));
        m_routingTable.Update(toOrigin);
        // m_nb.Update (src, Time (AllowedHelloLoss * HelloInterval));
    }

    RoutingTableEntry toNeighbor;
    if (!m_routingTable.LookupRoute(src, toNeighbor))
    {
        NS_LOG_DEBUG("Neighbor:" << src << " not found in routing table. Creating an entry");
        Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver));
        RoutingTableEntry newEntry(dev,
                                   src,
                                   false,
                                   rreqHeader.GetOriginSeqno(),
                                   m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0),
                                   1,
                                   src,
                                   m_activeRouteTimeout);
        m_routingTable.AddRoute(newEntry);
    }
    else
    {
        toNeighbor.SetLifeTime(m_activeRouteTimeout);
        toNeighbor.SetValidSeqNo(false);
        toNeighbor.SetSeqNo(rreqHeader.GetOriginSeqno());
        toNeighbor.SetFlag(VALID);
        toNeighbor.SetOutputDevice(m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver)));
        toNeighbor.SetInterface(m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0));
        toNeighbor.SetHop(1);
        toNeighbor.SetNextHop(src);
        m_routingTable.Update(toNeighbor);
    }
    m_nb.Update(src, Time(m_allowedHelloLoss * m_helloInterval));

    NS_LOG_LOGIC(receiver << " receive RREQ with hop count "
                          << static_cast<uint32_t>(rreqHeader.GetHopCount()) << " ID "
                          << rreqHeader.GetId() << " to destination " << rreqHeader.GetDst());

    //  A node generates a RREP if either:
    //  (i)  it is itself the destination,
    if (IsMyOwnAddress(rreqHeader.GetDst()))
    {
        m_routingTable.LookupRoute(origin, toOrigin);
        NS_LOG_DEBUG("Send reply since I am the destination");
        SendReply(rreqHeader, toOrigin);
        return;
    }
    /*
     * (ii) or it has an active route to the destination, the destination sequence number in the
     * node's existing route table entry for the destination is valid and greater than or equal to
     * the Destination Sequence Number of the RREQ, and the "destination only" flag is NOT set.
     */
    RoutingTableEntry toDst;
    Ipv4Address dst = rreqHeader.GetDst();
    if (m_routingTable.LookupRoute(dst, toDst))
    {
        /*
         * Drop RREQ, This node RREP will make a loop.
         */
        if (toDst.GetNextHop() == src)
        {
            NS_LOG_DEBUG("Drop RREQ from " << src << ", dest next hop " << toDst.GetNextHop());
            return;
        }
        /*
         * The Destination Sequence number for the requested destination is set to the maximum of
         * the corresponding value received in the RREQ message, and the destination sequence value
         * currently maintained by the node for the requested destination. However, the forwarding
         * node MUST NOT modify its maintained value for the destination sequence number, even if
         * the value received in the incoming RREQ is larger than the value currently maintained by
         * the forwarding node.
         */
        if ((rreqHeader.GetUnknownSeqno() ||
             (int32_t(toDst.GetSeqNo()) - int32_t(rreqHeader.GetDstSeqno()) >= 0)) &&
            toDst.GetValidSeqNo())
        {
            if (!rreqHeader.GetDestinationOnly() && toDst.GetFlag() == VALID)
            {
                m_routingTable.LookupRoute(origin, toOrigin);
                SendReplyByIntermediateNode(toDst,
                                            toOrigin,
                                            rreqHeader.GetId(),
                                            rreqHeader.GetGratuitousRrep());
                return;
            }
            rreqHeader.SetDstSeqno(toDst.GetSeqNo());
            rreqHeader.SetUnknownSeqno(false);
        }
    }

    SocketIpTtlTag tag;
    p->RemovePacketTag(tag);
    if (tag.GetTtl() < 2)
    {
        NS_LOG_DEBUG("TTL exceeded. Drop RREQ origin " << src << " destination " << dst);
        return;
    }

    for (auto j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
    {
        Ptr<Socket> socket = j->first;
        Ipv4InterfaceAddress iface = j->second;
        Ptr<Packet> packet = Create<Packet>();
        SocketIpTtlTag ttl;
        ttl.SetTtl(tag.GetTtl() - 1);
        packet->AddPacketTag(ttl);
        packet->AddHeader(rreqHeader);
        TypeHeader tHeader(AODVTYPE_RREQ);
        packet->AddHeader(tHeader);
        // Send to all-hosts broadcast if on /32 addr, subnet-directed otherwise
        Ipv4Address destination;
        if (iface.GetMask() == Ipv4Mask::GetOnes())
        {
            destination = Ipv4Address("255.255.255.255");
        }
        else
        {
            destination = iface.GetBroadcast();
        }
        m_lastBcastTime = Simulator::Now();
        Simulator::Schedule(MilliSeconds(m_uniformRandomVariable->GetInteger(0, 10)),
                            &RoutingProtocol::SendTo,
                            this,
                            socket,
                            packet,
                            destination);
    }
}

void
RoutingProtocol::SendReply(const RreqHeader& rreqHeader, const RoutingTableEntry& toOrigin)
{
    NS_LOG_FUNCTION(this << toOrigin.GetDestination());
    NS_LOG_WARN("CRISP-SENDREPLY dst=" << rreqHeader.GetDst() << " self=" << CrispSelfIp()
                << " isDst=" << (rreqHeader.GetDst() == CrispSelfIp()));
    /*
     * Destination node MUST increment its own sequence number by one if the sequence number in the
     * RREQ packet is equal to that incremented value. Otherwise, the destination does not change
     * its sequence number before generating the  RREP message.
     */
    if (!rreqHeader.GetUnknownSeqno() && (rreqHeader.GetDstSeqno() == m_seqNo + 1))
    {
        m_seqNo++;
    }
    RrepHeader rrepHeader(/*prefixSize=*/0,
                          /*hopCount=*/0,
                          /*dst=*/rreqHeader.GetDst(),
                          /*dstSeqNo=*/m_seqNo,
                          /*origin=*/toOrigin.GetDestination(),
                           /*lifetime=*/m_myRouteTimeout);
    if (m_enableMobilityFilterAodv)
    {
        rrepHeader.SetMdaFloodingIdExtension(true);
        rrepHeader.SetMdaFloodingId(rreqHeader.GetId());
    }
    uint16_t authEpoch = 0;
    uint32_t authSeq = rrepHeader.GetDstSeqno();
    rrepHeader.SetAuthTag(CrispComputeAuthTag(rrepHeader.GetDst(), authSeq, authEpoch));
    rrepHeader.SetDstSeqno(authSeq);
    rrepHeader.SetEpoch(authEpoch);
    Ptr<Packet> packet = Create<Packet>();
    SocketIpTtlTag tag;
    tag.SetTtl(toOrigin.GetHop());
    packet->AddPacketTag(tag);
    packet->AddHeader(rrepHeader);
    TypeHeader tHeader(AODVTYPE_RREP);
    packet->AddHeader(tHeader);
    Ptr<Socket> socket = FindSocketWithInterfaceAddress(toOrigin.GetInterface());
    NS_ASSERT(socket);
    socket->SendTo(packet, 0, InetSocketAddress(toOrigin.GetNextHop(), AODV_PORT));
}

void
RoutingProtocol::SendReplyByIntermediateNode(RoutingTableEntry& toDst,
                                             RoutingTableEntry& toOrigin,
                                             uint32_t floodingId,
                                             bool gratRep)
{
    NS_LOG_FUNCTION(this);
    RrepHeader rrepHeader(/*prefixSize=*/0,
                          /*hopCount=*/toDst.GetHop(),
                          /*dst=*/toDst.GetDestination(),
                          /*dstSeqNo=*/toDst.GetSeqNo(),
                          /*origin=*/toOrigin.GetDestination(),
                           /*lifetime=*/toDst.GetLifeTime());
    if (m_enableMobilityFilterAodv)
    {
        rrepHeader.SetMdaFloodingIdExtension(true);
        rrepHeader.SetMdaFloodingId(floodingId);
    }
    // SEAD: an intermediate cannot mint the destination's chain value. AODV's
    // route core may advance the cached destination sequence number
    // independently of the cached authenticator, which would desync the
    // (seq, tag) pair and make a genuine RREP fail verification. To stay
    // consistent we stamp the EXACT (seq, tag) pair this node last VERIFIED for
    // the destination (m_crispKnown), never the possibly-stale route-entry tag.
    auto kit = m_crispKnown.find(toDst.GetDestination());
    if (kit != m_crispKnown.end())
    {
        rrepHeader.SetDstSeqno(std::get<0>(kit->second));
        rrepHeader.SetAuthTag(std::get<1>(kit->second));
        rrepHeader.SetEpoch(std::get<2>(kit->second));
    }
    else
    {
        rrepHeader.SetAuthTag(0); // Zero tag marks unverified intermediate reply
        rrepHeader.SetEpoch(0);
    }
    /* If the node we received a RREQ for is a neighbor we are
     * probably facing a unidirectional link... Better request a RREP-ack
     */
    if (toDst.GetHop() == 1)
    {
        rrepHeader.SetAckRequired(true);
        RoutingTableEntry toNextHop;
        m_routingTable.LookupRoute(toOrigin.GetNextHop(), toNextHop);
        toNextHop.m_ackTimer.SetFunction(&RoutingProtocol::AckTimerExpire, this);
        toNextHop.m_ackTimer.SetArguments(toNextHop.GetDestination(), m_blackListTimeout);
        toNextHop.m_ackTimer.SetDelay(m_nextHopWait);
    }
    toDst.InsertPrecursor(toOrigin.GetNextHop());
    toOrigin.InsertPrecursor(toDst.GetNextHop());
    m_routingTable.Update(toDst);
    m_routingTable.Update(toOrigin);

    Ptr<Packet> packet = Create<Packet>();
    SocketIpTtlTag tag;
    tag.SetTtl(toOrigin.GetHop());
    packet->AddPacketTag(tag);
    packet->AddHeader(rrepHeader);
    TypeHeader tHeader(AODVTYPE_RREP);
    packet->AddHeader(tHeader);
    Ptr<Socket> socket = FindSocketWithInterfaceAddress(toOrigin.GetInterface());
    NS_ASSERT(socket);
    socket->SendTo(packet, 0, InetSocketAddress(toOrigin.GetNextHop(), AODV_PORT));

    // Generating gratuitous RREPs
    if (gratRep)
    {
        RrepHeader gratRepHeader(/*prefixSize=*/0,
                                 /*hopCount=*/toOrigin.GetHop(),
                                 /*dst=*/toOrigin.GetDestination(),
                                 /*dstSeqNo=*/toOrigin.GetSeqNo(),
                                 /*origin=*/toDst.GetDestination(),
                                 /*lifetime=*/toOrigin.GetLifeTime());
        // A gratuitous RREP is still an intermediate-node advertisement for
        // another destination. It may only be sent when the advertised route
        // sequence has an exact OFA-verified (seq, tag, epoch) tuple. Sending a
        // stale but valid lower-seq tuple is cryptographically correct but
        // operationally harmful, while sending routeSeq with a mismatched tag
        // creates false OFA failures against honest forwarders.
        auto gkit = m_crispKnown.find(gratRepHeader.GetDst());
        if (gkit != m_crispKnown.end() && std::get<0>(gkit->second) == gratRepHeader.GetDstSeqno())
        {
            gratRepHeader.SetDstSeqno(std::get<0>(gkit->second));
            gratRepHeader.SetAuthTag(std::get<1>(gkit->second));
            gratRepHeader.SetEpoch(std::get<2>(gkit->second));

            Ptr<Packet> packetToDst = Create<Packet>();
            SocketIpTtlTag gratTag;
            gratTag.SetTtl(toDst.GetHop());
            packetToDst->AddPacketTag(gratTag);
            packetToDst->AddHeader(gratRepHeader);
            TypeHeader type(AODVTYPE_RREP);
            packetToDst->AddHeader(type);
            Ptr<Socket> socket = FindSocketWithInterfaceAddress(toDst.GetInterface());
            NS_ASSERT(socket);
            NS_LOG_LOGIC("Send gratuitous RREP " << packet->GetUid());
            socket->SendTo(packetToDst, 0, InetSocketAddress(toDst.GetNextHop(), AODV_PORT));
        }
    }
}

void
RoutingProtocol::SendReplyAck(Ipv4Address neighbor)
{
    NS_LOG_FUNCTION(this << " to " << neighbor);
    RrepAckHeader h;
    TypeHeader typeHeader(AODVTYPE_RREP_ACK);
    Ptr<Packet> packet = Create<Packet>();
    SocketIpTtlTag tag;
    tag.SetTtl(1);
    packet->AddPacketTag(tag);
    packet->AddHeader(h);
    packet->AddHeader(typeHeader);
    RoutingTableEntry toNeighbor;
    m_routingTable.LookupRoute(neighbor, toNeighbor);
    Ptr<Socket> socket = FindSocketWithInterfaceAddress(toNeighbor.GetInterface());
    NS_ASSERT(socket);
    socket->SendTo(packet, 0, InetSocketAddress(neighbor, AODV_PORT));
}

void
RoutingProtocol::RecvReply(Ptr<Packet> p, Ipv4Address receiver, Ipv4Address sender)
{
    const Ipv4Address previousHop = sender;
    NS_LOG_FUNCTION(this << " src " << previousHop);
    RrepHeader rrepHeader;
    p->RemoveHeader(rrepHeader);
    Ipv4Address dst = rrepHeader.GetDst();
    m_demoEventTrace("RREP_RX",
                     CrispSelfIp(),
                     previousHop,
                     dst,
                     p->GetUid(),
                     rrepHeader.GetDstSeqno());
    NS_LOG_LOGIC("Route destination " << dst << " Route origin " << rrepHeader.GetOrigin());

    // HELLO anchor advertisements refresh the local anchor cache before the
    // HELLO's own tag is verified. Under the link-authenticated neighbor
    // assumption, the direct sender is allowed to advertise only its own anchor.
    if (dst == rrepHeader.GetOrigin())
    {
        ProcessHello(rrepHeader, receiver, previousHop);
        return;
    }

    // Phase-2 Objective Freshness Authority (destination-owned one-way hash
    // chain, SEAD-style). Each destination D holds a PRIVATE seed and publishes
    // only its anchor hN. A genuine RREP for D at sequence s carries the revealed
    // chain element h_{N-s}; hashing it forward (s - s_known) times must yield the
    // receiver's currently trusted element h_{N-s_known} (chain continuity). A
    // colluder cannot produce any valid chain element for D because it never holds
    // D's private seed (the chain is one-way), so its forged RREP fails the math
    // check: it is dropped and recorded as a hard violation so the attacker stays
    // detectable.
    uint64_t verifiedCrispTag = 0;
    // Valid-tag-replay attacker: sniff the raw (seq, tag, epoch) from every RREP
    // this node receives, regardless of whether it passes OFA. A blackhole in
    // replay mode stores these to reuse in its own forged replies, so the forged
    // RREP carries a real chain element and passes OFA on the victim side.
    if (m_isBlackhole && m_useValidTagReplay)
    {
        const uint64_t sniffedTag = rrepHeader.GetAuthTag();
        const uint32_t sniffedSeq = rrepHeader.GetDstSeqno();
        const uint16_t sniffedEpoch = rrepHeader.GetEpoch();
        // Only store if the tag is non-zero (i.e. from a legitimate node, not another attacker).
        if (sniffedTag != 0)
        {
            m_sniffedValidTags[dst] = {sniffedSeq, sniffedTag, sniffedEpoch};
        }
    }
    if (m_enableCrisp && m_crispAuthEnabled)
    {
        const uint64_t r = rrepHeader.GetAuthTag();
        const uint32_t sClaim = rrepHeader.GetDstSeqno();
        const uint16_t epoch = rrepHeader.GetEpoch();
        if (!CrispVerifyTag(dst, sClaim, epoch, r))
        {
            ++m_crispAuthFailures;
            m_demoEventTrace("OFA_REJECT",
                             CrispSelfIp(),
                             previousHop,
                             dst,
                             p->GetUid(),
                             sClaim);
            NS_LOG_WARN("CRISP-OFA: hash-chain auth failure from " << previousHop
                        << " dst " << dst << " seq " << rrepHeader.GetDstSeqno()
                        << " epoch " << (uint32_t)epoch);
            ReputationObservation obs;
            obs.previousHop = previousHop;
            obs.destination = dst;
            obs.advertisedSeq = rrepHeader.GetDstSeqno();
            obs.hopCount = rrepHeader.GetHopCount();
            obs.hardViolation = true;
            obs.isAuthFailure = true;
            RecordObservation(obs);
            return; // drop: forged/unauthenticated RREP
        }
        // Verified: cache for intermediate forwarding (monotonic upgrade).
        CrispUpdateVerified(dst, sClaim, r, epoch);
        verifiedCrispTag = r;
    }

    const uint8_t rawHop = rrepHeader.GetHopCount();
    uint8_t hop = rawHop + 1;
    rrepHeader.SetHopCount(hop);

    if (rrepHeader.GetDst() == dst && IsMyOwnAddress(dst))
    {
        return;
    }

    // CRISP Stage 1 filter: validate RREP before accepting into routing table.
    // rawHop is the hop count as advertised in the header (before local +1 increment).
    // Per spec, checks 1/3/4/5 are "Action: Drop" — return immediately without updating
    // the routing table or forwarding. Only on pass does RecordObservation accumulate
    // the interval counters used by EvalWindowBoundary().
    if (m_enableCrisp)
    {
        ReputationObservation obs;
        bool passed = CheckStage1(previousHop, dst, rrepHeader.GetDstSeqno(), rawHop, obs);
        if (!passed)
        {
            if (obs.hardViolation)
            {
                // Hard violation (checks 1, 3): Section 14 downward challenge (if SeqDecrement)
                // is registered inside RecordObservation alongside Section 13 weighted scoring.
                RecordObservation(obs);
            }
            // Silent drop (checks 4, 5): not a valid observation — do not record
            return; // drop: do not update routing table or forward
        }
        // Passed all checks: record as a valid observation (increments m_intervalT)
        RecordObservation(obs);
    }
    m_demoEventTrace("RREP_VALID",
                     CrispSelfIp(),
                     previousHop,
                     dst,
                     p->GetUid(),
                     rrepHeader.GetDstSeqno());

    /*
     * If the route table entry to the destination is created or updated, then the following actions
     * occur:
     * -  the route is marked as active,
     * -  the destination sequence number is marked as valid,
     * -  the next hop in the route entry is assigned to be the node from which the RREP is
     * received, which is indicated by the source IP address field in the IP header,
     * -  the hop count is set to the value of the hop count from RREP message + 1
     * -  the expiry time is set to the current time plus the value of the Lifetime in the RREP
     * message,
     * -  and the destination sequence number is the Destination Sequence Number in the RREP
     * message.
     */
    Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver));
    Time lifetime = rrepHeader.GetLifeTime();
    if (m_enableCrisp && GetNeighborClass(previousHop) != CrispClass::Normal)
    {
        lifetime = std::min(lifetime, m_activeRouteTimeout);
    }
    
    RoutingTableEntry newEntry(
        /*dev=*/dev,
        /*dst=*/dst,
        /*vSeqNo=*/true,
        /*seqNo=*/rrepHeader.GetDstSeqno(),
        /*iface=*/m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0),
        /*hops=*/hop,
        /*nextHop=*/previousHop,
        /*lifetime=*/lifetime);
    // Cache the verified OFA authenticator with the forward route so that any
    // intermediate RREP we later generate for `dst` reuses the exact (seq, tag)
    // pair that was authenticated (SEAD: an intermediate cannot mint a new tag).
    newEntry.SetCrispRouteTag(verifiedCrispTag);
    RoutingTableEntry toDst;
    bool routeInstalled = false;
    if (m_routingTable.LookupRoute(dst, toDst))
    {
        // The existing entry is updated only in the following circumstances:
        if (
            // (i) the sequence number in the routing table is marked as invalid in route table
            // entry.
            (!toDst.GetValidSeqNo()) ||

            // (ii) the Destination Sequence Number in the RREP is greater than the node's copy of
            // the destination sequence number and the known value is valid,
            ((int32_t(rrepHeader.GetDstSeqno()) - int32_t(toDst.GetSeqNo())) > 0) ||

            // (iii) the sequence numbers are the same, but the route is marked as inactive.
            (rrepHeader.GetDstSeqno() == toDst.GetSeqNo() && toDst.GetFlag() != VALID) ||

            // (iv) the sequence numbers are the same, and the route is better
            (rrepHeader.GetDstSeqno() == toDst.GetSeqNo() && IsBetterRoute(previousHop, toDst.GetNextHop(), hop, toDst.GetHop())))
        {
            if (previousHop != toDst.GetNextHop())
            {
                m_routeFlaps++;
            }
            m_routingTable.Update(newEntry);
            routeInstalled = true;
        }
    }
    else
    {
        // The forward route for this destination is created if it does not already exist.
        NS_LOG_LOGIC("add new route");
        m_routingTable.AddRoute(newEntry);
        routeInstalled = true;
    }
    if (routeInstalled)
    {
        m_demoEventTrace("ROUTE_UPDATE",
                         CrispSelfIp(),
                         previousHop,
                         dst,
                         p->GetUid(),
                         hop);
    }
    // Acknowledge receipt of the RREP by sending a RREP-ACK message back
    if (rrepHeader.GetAckRequired())
    {
        SendReplyAck(previousHop);
        rrepHeader.SetAckRequired(false);
    }
    NS_LOG_LOGIC("receiver " << receiver << " origin " << rrepHeader.GetOrigin());
    if (IsMyOwnAddress(rrepHeader.GetOrigin()))
    {
        if (toDst.GetFlag() == IN_SEARCH)
        {
            m_routingTable.Update(newEntry);
            m_addressReqTimer[dst].Cancel();
            m_addressReqTimer.erase(dst);
        }
        m_routingTable.LookupRoute(dst, toDst);
        SendPacketFromQueue(dst, toDst.GetRoute());
        return;
    }

    RoutingTableEntry toOrigin;
    if (!m_routingTable.LookupRoute(rrepHeader.GetOrigin(), toOrigin) ||
        toOrigin.GetFlag() == IN_SEARCH)
    {
        return; // Impossible! drop.
    }
    toOrigin.SetLifeTime(std::max(m_activeRouteTimeout, toOrigin.GetLifeTime()));
    m_routingTable.Update(toOrigin);

    if (m_enableMobilityFilterAodv && rrepHeader.GetMdaFloodingIdExtension())
    {
        Ipv4Address selectedRelay;
        if (MdaSelectRrepRelay(rrepHeader.GetOrigin(),
                               rrepHeader.GetMdaFloodingId(),
                               selectedRelay) &&
            selectedRelay != toOrigin.GetNextHop())
        {
            RoutingTableEntry toSelectedRelay;
            if (m_routingTable.LookupRoute(selectedRelay, toSelectedRelay) &&
                toSelectedRelay.GetFlag() == VALID)
            {
                toOrigin.SetNextHop(selectedRelay);
                toOrigin.SetOutputDevice(toSelectedRelay.GetOutputDevice());
                toOrigin.SetInterface(toSelectedRelay.GetInterface());
                m_routingTable.Update(toOrigin);
                NS_LOG_WARN("MDA-RREP-RELAY source=" << rrepHeader.GetOrigin()
                            << " floodingId=" << rrepHeader.GetMdaFloodingId()
                            << " selected=" << selectedRelay);
            }
        }
    }

    // Update information about precursors
    if (m_routingTable.LookupValidRoute(rrepHeader.GetDst(), toDst))
    {
        toDst.InsertPrecursor(toOrigin.GetNextHop());
        m_routingTable.Update(toDst);

        RoutingTableEntry toNextHopToDst;
        m_routingTable.LookupRoute(toDst.GetNextHop(), toNextHopToDst);
        toNextHopToDst.InsertPrecursor(toOrigin.GetNextHop());
        m_routingTable.Update(toNextHopToDst);

        toOrigin.InsertPrecursor(toDst.GetNextHop());
        m_routingTable.Update(toOrigin);

        RoutingTableEntry toNextHopToOrigin;
        m_routingTable.LookupRoute(toOrigin.GetNextHop(), toNextHopToOrigin);
        toNextHopToOrigin.InsertPrecursor(toDst.GetNextHop());
        m_routingTable.Update(toNextHopToOrigin);
    }
    SocketIpTtlTag tag;
    p->RemovePacketTag(tag);
    if (tag.GetTtl() < 2)
    {
        NS_LOG_DEBUG("TTL exceeded. Drop RREP destination " << dst << " origin "
                                                            << rrepHeader.GetOrigin());
        return;
    }

    Ptr<Packet> packet = Create<Packet>();
    SocketIpTtlTag ttl;
    ttl.SetTtl(tag.GetTtl() - 1);
    packet->AddPacketTag(ttl);
    packet->AddHeader(rrepHeader);
    TypeHeader tHeader(AODVTYPE_RREP);
    packet->AddHeader(tHeader);
    Ptr<Socket> socket = FindSocketWithInterfaceAddress(toOrigin.GetInterface());
    NS_ASSERT(socket);
    socket->SendTo(packet, 0, InetSocketAddress(toOrigin.GetNextHop(), AODV_PORT));
}

void
RoutingProtocol::RecvReplyAck(Ipv4Address neighbor)
{
    NS_LOG_FUNCTION(this);
    RoutingTableEntry rt;
    if (m_routingTable.LookupRoute(neighbor, rt))
    {
        rt.m_ackTimer.Cancel();
        rt.SetFlag(VALID);
        m_routingTable.Update(rt);
    }
}

void
RoutingProtocol::ProcessHello(const RrepHeader& rrepHeader, Ipv4Address receiver, Ipv4Address src)
{
    NS_LOG_FUNCTION(this << "from " << rrepHeader.GetDst() << " actual source " << src);

    // Validate that the HELLO payload identity matches the verified network-layer sender
    if (rrepHeader.GetDst() != src)
    {
        NS_LOG_WARN("CRISP-OFA: Rejecting HELLO with spoofed payload identity. Expected: " 
                    << src << ", Payload: " << rrepHeader.GetDst());
        return;
    }
    /*
     *  Whenever a node receives a Hello message from a neighbor, the node
     * SHOULD make sure that it has an active route to the neighbor, and
     * create one if necessary.
     */
    // OFA: a HELLO is a trusted freshness advertisement by the sender about
    // itself (dst == sender). Verify its chain element and advance the trusted
    // pair so that later RREPs from the same sender stay consistent and are not
    // falsely rejected due to a stale (sKnown, hKnown).
    if (m_enableCrisp && m_crispAuthEnabled)
    {
        const Ipv4Address sender = rrepHeader.GetDst();
        if (rrepHeader.GetHelloExtension())
        {
            CrispCacheAnchor(sender, rrepHeader.GetEpoch(), rrepHeader.GetAnchor());
        }
        const uint64_t r = rrepHeader.GetAuthTag();
        const uint32_t sClaim = rrepHeader.GetDstSeqno();
        const uint16_t epoch = rrepHeader.GetEpoch();
        if (CrispVerifyTag(sender, sClaim, epoch, r))
        {
            CrispUpdateVerified(sender, sClaim, r, epoch);
        }
        else
        {
            ++m_crispAuthFailures;
            NS_LOG_WARN("CRISP-OFA: hash-chain auth failure on HELLO from " << sender
                        << " seq " << sClaim << " epoch " << (uint32_t)epoch);
            ReputationObservation obs;
            obs.previousHop = receiver;
            obs.destination = sender;
            obs.advertisedSeq = sClaim;
            obs.hopCount = rrepHeader.GetHopCount();
            obs.hardViolation = true;
            obs.isAuthFailure = true;
            RecordObservation(obs);
        }
    }
    RoutingTableEntry toNeighbor;
    if (!m_routingTable.LookupRoute(rrepHeader.GetDst(), toNeighbor))
    {
        Ptr<NetDevice> dev = m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver));
        RoutingTableEntry newEntry(
            /*dev=*/dev,
            /*dst=*/rrepHeader.GetDst(),
            /*vSeqNo=*/true,
            /*seqNo=*/rrepHeader.GetDstSeqno(),
            /*iface=*/m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0),
            /*hops=*/1,
            /*nextHop=*/rrepHeader.GetDst(),
            /*lifetime=*/rrepHeader.GetLifeTime());
        // Cache the OFA authenticator carried by the (already verified) HELLO so
        // the forward route keeps a valid chain element for later RREPs.
        newEntry.SetCrispRouteTag(rrepHeader.GetAuthTag());
        m_routingTable.AddRoute(newEntry);
    }
    else
    {
        toNeighbor.SetLifeTime(
            std::max(Time(m_allowedHelloLoss * m_helloInterval), toNeighbor.GetLifeTime()));
        toNeighbor.SetSeqNo(rrepHeader.GetDstSeqno());
        toNeighbor.SetValidSeqNo(true);
        toNeighbor.SetFlag(VALID);
        toNeighbor.SetOutputDevice(m_ipv4->GetNetDevice(m_ipv4->GetInterfaceForAddress(receiver)));
        toNeighbor.SetInterface(m_ipv4->GetAddress(m_ipv4->GetInterfaceForAddress(receiver), 0));
        toNeighbor.SetHop(1);
        toNeighbor.SetNextHop(rrepHeader.GetDst());
        toNeighbor.SetCrispRouteTag(rrepHeader.GetAuthTag());
        m_routingTable.Update(toNeighbor);
    }
    if (m_enableHello)
    {
        m_nb.Update(rrepHeader.GetDst(), Time(m_allowedHelloLoss * m_helloInterval));
    }

    if ((m_enableCrisp || m_enableMobilityFilterAodv) && rrepHeader.GetHelloExtension())
    {
        Ipv4Address sender = rrepHeader.GetDst();
        const double x = rrepHeader.GetKinematicX();
        const double y = rrepHeader.GetKinematicY();
        const double z = rrepHeader.GetKinematicZ();
        const double vx = rrepHeader.GetKinematicVx();
        const double vy = rrepHeader.GetKinematicVy();
        const double vz = rrepHeader.GetKinematicVz();
        if (!m_enableMobilityFilterAodv || MdaValidateKinematics(sender, x, y, z, vx, vy, vz))
        {
            CrispKinematics& kin = m_kinematics[sender];
            kin.prevX = kin.x;
            kin.prevY = kin.y;
            kin.prevZ = kin.z;
            kin.hasPrevious = kin.timestamp.IsStrictlyPositive();
            kin.x = x;
            kin.y = y;
            kin.z = z;
            kin.vx = vx;
            kin.vy = vy;
            kin.vz = vz;
            kin.timestamp = Simulator::Now();
            kin.subfloorCount = 0;
        }
    }
}

void
RoutingProtocol::RecvError(Ptr<Packet> p, Ipv4Address src)
{
    NS_LOG_FUNCTION(this << " from " << src);
    RerrHeader rerrHeader;
    p->RemoveHeader(rerrHeader);
    std::map<Ipv4Address, uint32_t> dstWithNextHopSrc;
    std::map<Ipv4Address, uint32_t> unreachable;
    m_routingTable.GetListOfDestinationWithNextHop(src, dstWithNextHopSrc);
    std::pair<Ipv4Address, uint32_t> un;
    while (rerrHeader.RemoveUnDestination(un))
    {
        for (auto i = dstWithNextHopSrc.begin(); i != dstWithNextHopSrc.end(); ++i)
        {
            if (i->first == un.first)
            {
                unreachable.insert(un);
            }
        }
    }

    std::vector<Ipv4Address> precursors;
    for (auto i = unreachable.begin(); i != unreachable.end();)
    {
        if (!rerrHeader.AddUnDestination(i->first, i->second))
        {
            TypeHeader typeHeader(AODVTYPE_RERR);
            Ptr<Packet> packet = Create<Packet>();
            SocketIpTtlTag tag;
            tag.SetTtl(1);
            packet->AddPacketTag(tag);
            packet->AddHeader(rerrHeader);
            packet->AddHeader(typeHeader);
            SendRerrMessage(packet, precursors);
            rerrHeader.Clear();
        }
        else
        {
            RoutingTableEntry toDst;
            m_routingTable.LookupRoute(i->first, toDst);
            toDst.GetPrecursors(precursors);
            ++i;
        }
    }
    if (rerrHeader.GetDestCount() != 0)
    {
        TypeHeader typeHeader(AODVTYPE_RERR);
        Ptr<Packet> packet = Create<Packet>();
        SocketIpTtlTag tag;
        tag.SetTtl(1);
        packet->AddPacketTag(tag);
        packet->AddHeader(rerrHeader);
        packet->AddHeader(typeHeader);
        SendRerrMessage(packet, precursors);
    }
    m_routingTable.InvalidateRoutesWithDst(unreachable);
}

void
RoutingProtocol::RouteRequestTimerExpire(Ipv4Address dst)
{
    NS_LOG_LOGIC(this);
    RoutingTableEntry toDst;
    if (m_routingTable.LookupValidRoute(dst, toDst))
    {
        SendPacketFromQueue(dst, toDst.GetRoute());
        NS_LOG_LOGIC("route to " << dst << " found");
        return;
    }
    /*
     *  If a route discovery has been attempted RreqRetries times at the maximum TTL without
     *  receiving any RREP, all data packets destined for the corresponding destination SHOULD be
     *  dropped from the buffer and a Destination Unreachable message SHOULD be delivered to the
     * application.
     */
    if (toDst.GetRreqCnt() == m_rreqRetries)
    {
        NS_LOG_LOGIC("route discovery to " << dst << " has been attempted RreqRetries ("
                                           << m_rreqRetries << ") times with ttl "
                                           << m_netDiameter);
        m_addressReqTimer.erase(dst);
        m_routingTable.DeleteRoute(dst);
        NS_LOG_DEBUG("Route not found. Drop all packets with dst " << dst);
        m_queue.DropPacketWithDst(dst);
        return;
    }

    if (toDst.GetFlag() == IN_SEARCH)
    {
        NS_LOG_LOGIC("Resend RREQ to " << dst << " previous ttl " << toDst.GetHop());
        SendRequest(dst);
    }
    else
    {
        NS_LOG_DEBUG("Route down. Stop search. Drop packet with destination " << dst);
        m_addressReqTimer.erase(dst);
        m_routingTable.DeleteRoute(dst);
        m_queue.DropPacketWithDst(dst);
    }
}

void
RoutingProtocol::HelloTimerExpire()
{
    NS_LOG_FUNCTION(this);

    EvalWindowBoundary();

    Time offset;
    if (m_lastBcastTime.IsStrictlyPositive())
    {
        offset = Simulator::Now() - m_lastBcastTime;
        NS_LOG_DEBUG("Hello deferred due to last bcast at:" << m_lastBcastTime);
    }
    else
    {
        SendHello();
    }
    m_htimer.Cancel();
    Time diff = m_helloInterval - offset;
    m_htimer.Schedule(std::max(Seconds(0), diff));
    m_lastBcastTime = Seconds(0);
}

void
RoutingProtocol::RreqRateLimitTimerExpire()
{
    NS_LOG_FUNCTION(this);
    m_rreqCount = 0;
    m_rreqRateLimitTimer.Schedule(Seconds(1));
}

void
RoutingProtocol::RerrRateLimitTimerExpire()
{
    NS_LOG_FUNCTION(this);
    m_rerrCount = 0;
    m_rerrRateLimitTimer.Schedule(Seconds(1));
}

void
RoutingProtocol::AckTimerExpire(Ipv4Address neighbor, Time blacklistTimeout)
{
    NS_LOG_FUNCTION(this);
    m_routingTable.MarkLinkAsUnidirectional(neighbor, blacklistTimeout);
}

void
RoutingProtocol::SendHello()
{
    NS_LOG_FUNCTION(this);
    /* Broadcast a RREP with TTL = 1 with the RREP message fields set as follows:
     *   Destination IP Address         The node's IP address.
     *   Destination Sequence Number    The node's latest sequence number.
     *   Hop Count                      0
     *   Lifetime                       AllowedHelloLoss * HelloInterval
     */
    for (auto j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
    {
        Ptr<Socket> socket = j->first;
        Ipv4InterfaceAddress iface = j->second;
        RrepHeader helloHeader(/*prefixSize=*/0,
                               /*hopCount=*/0,
                               /*dst=*/iface.GetLocal(),
                               /*dstSeqNo=*/m_seqNo,
                               /*origin=*/iface.GetLocal(),
                               /*lifetime=*/Time(m_allowedHelloLoss * m_helloInterval));
        
        const bool includeKinematics = m_enableCrisp || m_enableMobilityFilterAodv;
        helloHeader.SetHelloExtension(includeKinematics);
        if (includeKinematics)
        {
            Ptr<MobilityModel> mob = m_ipv4->GetObject<MobilityModel>();
            if (mob)
            {
                Vector pos = mob->GetPosition();
                Vector vel = mob->GetVelocity();
                helloHeader.SetKinematicX(pos.x);
                helloHeader.SetKinematicY(pos.y);
                helloHeader.SetKinematicZ(pos.z);
                helloHeader.SetKinematicVx(vel.x);
                helloHeader.SetKinematicVy(vel.y);
                helloHeader.SetKinematicVz(vel.z);
            }
        }
        uint16_t helloEpoch = 0;
        uint32_t helloSeq = helloHeader.GetDstSeqno();
        helloHeader.SetAuthTag(CrispComputeAuthTag(helloHeader.GetDst(), helloSeq, helloEpoch));
        helloHeader.SetDstSeqno(helloSeq);
        helloHeader.SetEpoch(helloEpoch);
        if (m_enableCrisp && m_crispAuthEnabled && !m_crispChain.empty())
        {
            helloHeader.SetAnchor(m_crispChain.back());
        }

        Ptr<Packet> packet = Create<Packet>();
        SocketIpTtlTag tag;
        tag.SetTtl(1);
        packet->AddPacketTag(tag);
        packet->AddHeader(helloHeader);
        TypeHeader tHeader(AODVTYPE_RREP);
        packet->AddHeader(tHeader);
        // Send to all-hosts broadcast if on /32 addr, subnet-directed otherwise
        Ipv4Address destination;
        if (iface.GetMask() == Ipv4Mask::GetOnes())
        {
            destination = Ipv4Address("255.255.255.255");
        }
        else
        {
            destination = iface.GetBroadcast();
        }
        Time jitter = MilliSeconds(m_uniformRandomVariable->GetInteger(0, 10));
        Simulator::Schedule(jitter, &RoutingProtocol::SendTo, this, socket, packet, destination);
    }
}

void
RoutingProtocol::SendPacketFromQueue(Ipv4Address dst, Ptr<Ipv4Route> route)
{
    NS_LOG_FUNCTION(this);
    QueueEntry queueEntry;
    while (m_queue.Dequeue(dst, queueEntry))
    {
        DeferredRouteOutputTag tag;
        Ptr<Packet> p = ConstCast<Packet>(queueEntry.GetPacket());
        if (p->RemovePacketTag(tag) && tag.GetInterface() != -1 &&
            tag.GetInterface() != m_ipv4->GetInterfaceForDevice(route->GetOutputDevice()))
        {
            NS_LOG_DEBUG("Output device doesn't match. Dropped.");
            return;
        }
        UnicastForwardCallback ucb = queueEntry.GetUnicastForwardCallback();
        Ipv4Header header = queueEntry.GetIpv4Header();
        header.SetSource(route->GetSource());
        header.SetTtl(header.GetTtl() +
                      1); // compensate extra TTL decrement by fake loopback routing
        ucb(route, p, header);
    }
}

void
RoutingProtocol::SendRerrWhenBreaksLinkToNextHop(Ipv4Address nextHop)
{
    NS_LOG_FUNCTION(this << nextHop);
    RerrHeader rerrHeader;
    std::vector<Ipv4Address> precursors;
    std::map<Ipv4Address, uint32_t> unreachable;

    RoutingTableEntry toNextHop;
    if (!m_routingTable.LookupRoute(nextHop, toNextHop))
    {
        return;
    }
    toNextHop.GetPrecursors(precursors);
    rerrHeader.AddUnDestination(nextHop, toNextHop.GetSeqNo());
    m_routingTable.GetListOfDestinationWithNextHop(nextHop, unreachable);
    for (auto i = unreachable.begin(); i != unreachable.end();)
    {
        if (!rerrHeader.AddUnDestination(i->first, i->second))
        {
            NS_LOG_LOGIC("Send RERR message with maximum size.");
            TypeHeader typeHeader(AODVTYPE_RERR);
            Ptr<Packet> packet = Create<Packet>();
            SocketIpTtlTag tag;
            tag.SetTtl(1);
            packet->AddPacketTag(tag);
            packet->AddHeader(rerrHeader);
            packet->AddHeader(typeHeader);
            SendRerrMessage(packet, precursors);
            rerrHeader.Clear();
        }
        else
        {
            RoutingTableEntry toDst;
            m_routingTable.LookupRoute(i->first, toDst);
            toDst.GetPrecursors(precursors);
            ++i;
        }
    }
    if (rerrHeader.GetDestCount() != 0)
    {
        TypeHeader typeHeader(AODVTYPE_RERR);
        Ptr<Packet> packet = Create<Packet>();
        SocketIpTtlTag tag;
        tag.SetTtl(1);
        packet->AddPacketTag(tag);
        packet->AddHeader(rerrHeader);
        packet->AddHeader(typeHeader);
        SendRerrMessage(packet, precursors);
    }
    unreachable.insert(std::make_pair(nextHop, toNextHop.GetSeqNo()));
    m_routingTable.InvalidateRoutesWithDst(unreachable);
}

void
RoutingProtocol::SendRerrWhenNoRouteToForward(Ipv4Address dst,
                                              uint32_t dstSeqNo,
                                              Ipv4Address origin)
{
    NS_LOG_FUNCTION(this);
    // A node SHOULD NOT originate more than RERR_RATELIMIT RERR messages per second.
    if (m_rerrCount == m_rerrRateLimit)
    {
        // Just make sure that the RerrRateLimit timer is running and will expire
        NS_ASSERT(m_rerrRateLimitTimer.IsRunning());
        // discard the packet and return
        NS_LOG_LOGIC("RerrRateLimit reached at "
                     << Simulator::Now().As(Time::S) << " with timer delay left "
                     << m_rerrRateLimitTimer.GetDelayLeft().As(Time::S) << "; suppressing RERR");
        return;
    }
    RerrHeader rerrHeader;
    rerrHeader.AddUnDestination(dst, dstSeqNo);
    RoutingTableEntry toOrigin;
    Ptr<Packet> packet = Create<Packet>();
    SocketIpTtlTag tag;
    tag.SetTtl(1);
    packet->AddPacketTag(tag);
    packet->AddHeader(rerrHeader);
    packet->AddHeader(TypeHeader(AODVTYPE_RERR));
    if (m_routingTable.LookupValidRoute(origin, toOrigin))
    {
        Ptr<Socket> socket = FindSocketWithInterfaceAddress(toOrigin.GetInterface());
        NS_ASSERT(socket);
        NS_LOG_LOGIC("Unicast RERR to the source of the data transmission");
        socket->SendTo(packet, 0, InetSocketAddress(toOrigin.GetNextHop(), AODV_PORT));
    }
    else
    {
        for (auto i = m_socketAddresses.begin(); i != m_socketAddresses.end(); ++i)
        {
            Ptr<Socket> socket = i->first;
            Ipv4InterfaceAddress iface = i->second;
            NS_ASSERT(socket);
            NS_LOG_LOGIC("Broadcast RERR message from interface " << iface.GetLocal());
            // Send to all-hosts broadcast if on /32 addr, subnet-directed otherwise
            Ipv4Address destination;
            if (iface.GetMask() == Ipv4Mask::GetOnes())
            {
                destination = Ipv4Address("255.255.255.255");
            }
            else
            {
                destination = iface.GetBroadcast();
            }
            socket->SendTo(packet->Copy(), 0, InetSocketAddress(destination, AODV_PORT));
        }
    }
}

void
RoutingProtocol::SendRerrMessage(Ptr<Packet> packet, std::vector<Ipv4Address> precursors)
{
    NS_LOG_FUNCTION(this);

    if (precursors.empty())
    {
        NS_LOG_LOGIC("No precursors");
        return;
    }
    // A node SHOULD NOT originate more than RERR_RATELIMIT RERR messages per second.
    if (m_rerrCount == m_rerrRateLimit)
    {
        // Just make sure that the RerrRateLimit timer is running and will expire
        NS_ASSERT(m_rerrRateLimitTimer.IsRunning());
        // discard the packet and return
        NS_LOG_LOGIC("RerrRateLimit reached at "
                     << Simulator::Now().As(Time::S) << " with timer delay left "
                     << m_rerrRateLimitTimer.GetDelayLeft().As(Time::S) << "; suppressing RERR");
        return;
    }
    // If there is only one precursor, RERR SHOULD be unicast toward that precursor
    if (precursors.size() == 1)
    {
        RoutingTableEntry toPrecursor;
        if (m_routingTable.LookupValidRoute(precursors.front(), toPrecursor))
        {
            Ptr<Socket> socket = FindSocketWithInterfaceAddress(toPrecursor.GetInterface());
            NS_ASSERT(socket);
            NS_LOG_LOGIC("one precursor => unicast RERR to "
                         << toPrecursor.GetDestination() << " from "
                         << toPrecursor.GetInterface().GetLocal());
            Simulator::Schedule(MilliSeconds(m_uniformRandomVariable->GetInteger(0, 10)),
                                &RoutingProtocol::SendTo,
                                this,
                                socket,
                                packet,
                                precursors.front());
            m_rerrCount++;
        }
        return;
    }

    //  Should only transmit RERR on those interfaces which have precursor nodes for the broken
    //  route
    std::vector<Ipv4InterfaceAddress> ifaces;
    RoutingTableEntry toPrecursor;
    for (auto i = precursors.begin(); i != precursors.end(); ++i)
    {
        if (m_routingTable.LookupValidRoute(*i, toPrecursor) &&
            std::find(ifaces.begin(), ifaces.end(), toPrecursor.GetInterface()) == ifaces.end())
        {
            ifaces.push_back(toPrecursor.GetInterface());
        }
    }

    for (auto i = ifaces.begin(); i != ifaces.end(); ++i)
    {
        Ptr<Socket> socket = FindSocketWithInterfaceAddress(*i);
        NS_ASSERT(socket);
        NS_LOG_LOGIC("Broadcast RERR message from interface " << i->GetLocal());
        // std::cout << "Broadcast RERR message from interface " << i->GetLocal () << std::endl;
        // Send to all-hosts broadcast if on /32 addr, subnet-directed otherwise
        Ptr<Packet> p = packet->Copy();
        Ipv4Address destination;
        if (i->GetMask() == Ipv4Mask::GetOnes())
        {
            destination = Ipv4Address("255.255.255.255");
        }
        else
        {
            destination = i->GetBroadcast();
        }
        Simulator::Schedule(MilliSeconds(m_uniformRandomVariable->GetInteger(0, 10)),
                            &RoutingProtocol::SendTo,
                            this,
                            socket,
                            p,
                            destination);
    }
}

Ptr<Socket>
RoutingProtocol::FindSocketWithInterfaceAddress(Ipv4InterfaceAddress addr) const
{
    NS_LOG_FUNCTION(this << addr);
    for (auto j = m_socketAddresses.begin(); j != m_socketAddresses.end(); ++j)
    {
        Ptr<Socket> socket = j->first;
        Ipv4InterfaceAddress iface = j->second;
        if (iface == addr)
        {
            return socket;
        }
    }
    Ptr<Socket> socket;
    return socket;
}

Ptr<Socket>
RoutingProtocol::FindSubnetBroadcastSocketWithInterfaceAddress(Ipv4InterfaceAddress addr) const
{
    NS_LOG_FUNCTION(this << addr);
    for (auto j = m_socketSubnetBroadcastAddresses.begin();
         j != m_socketSubnetBroadcastAddresses.end();
         ++j)
    {
        Ptr<Socket> socket = j->first;
        Ipv4InterfaceAddress iface = j->second;
        if (iface == addr)
        {
            return socket;
        }
    }
    Ptr<Socket> socket;
    return socket;
}

Ptr<Node>
RoutingProtocol::FindNodeByAddress(Ipv4Address address) const
{
    for (auto it = NodeList::Begin(); it != NodeList::End(); ++it)
    {
        Ptr<Node> node = *it;
        Ptr<Ipv4> ipv4 = node->GetObject<Ipv4>();
        if (!ipv4)
        {
            continue;
        }
        for (uint32_t i = 0; i < ipv4->GetNInterfaces(); ++i)
        {
            for (uint32_t j = 0; j < ipv4->GetNAddresses(i); ++j)
            {
                if (ipv4->GetAddress(i, j).GetLocal() == address)
                {
                    return node;
                }
            }
        }
    }
    return nullptr;
}

void
RoutingProtocol::EvalTimerExpire()
{
    NS_LOG_FUNCTION(this);
    
    std::set<Ipv4Address> activeNextHops;
    m_routingTable.GetActiveNextHops(activeNextHops);
    
    for (Ipv4Address nextHop : activeNextHops)
    {
        double score = ComputeScore(nextHop);
        CrispKinematics& kin = m_kinematics[nextHop];
        
        if (score < m_sFloor)
        {
            kin.subfloorCount++;
        }
        else
        {
            kin.subfloorCount = 0;
        }
        
        if (kin.subfloorCount >= m_sFloorK)
        {
            std::map<Ipv4Address, uint32_t> unreachable;
            m_routingTable.GetListOfDestinationWithNextHop(nextHop, unreachable);
            m_routingTable.InvalidateRoutesWithDst(unreachable);
            // Route rediscovery is handled on-demand by AODV's native path
            // (SendRequest triggered when a data packet next targets an invalid
            // destination), exactly as standard AODV handles any link break.
            // Proactive forced SendRequest() calls here would burst the RREQ rate
            // limiter and flood the event queue when many destinations share the
            // same invalidated next hop.
            kin.subfloorCount = 0;
        }
    }

    // Decaying Quorum Threshold (Section 12 Revised):
    // For each pending group in m_pendingSeqBaseline, compute a time-decaying required weight:
    //   W_required = max(m_seqQuorumMinWeight, m_seqQuorumWeight - m_seqQuorumDecayRate * t_pending_s)
    // Promote the group if current eligible corroborator weight sum >= W_required.
    // The floor (m_seqQuorumMinWeight = 0.8) ensures at least one rated clean neighbor must always
    // agree — the mechanism never degenerates into fully ungated promotion.
    // Accepted limitation: destinations with zero neighbors ever crossing m_tMinPackets will never
    // receive a baseline via this path; they remain unvalidated (checks 3/4 skipped) indefinitely.
    Time now = Simulator::Now();
    for (auto it = m_pendingSeqBaseline.begin(); it != m_pendingSeqBaseline.end(); )
    {
        Ipv4Address dst = it->first;
        bool promoted = false;

        for (auto& group : it->second)
        {
            double tPending = (now - group.firstSeenTime).GetSeconds();
            double wRequired = std::max(m_seqQuorumMinWeight,
                                        m_seqQuorumWeight - m_seqQuorumDecayRate * tPending);

            // Sum eligible corroborator weights, excluding the group creator
            double W = 0.0;
            for (const auto& r : group.reports)
            {
                if (r.first != group.creator && IsCorroboratorEligible(r.first))
                {
                    W += (1.0 - GetPhiX(r.first));
                }
            }

            if (W >= wRequired)
            {
                uint32_t maxSeq = 0;
                for (const auto& r : group.reports)
                {
                    maxSeq = std::max(maxSeq, r.second);
                }

                bool wasPostPromotion = (m_lastKnownSeq.find(dst) != m_lastKnownSeq.end());
                uint32_t oldSeqDq = wasPostPromotion ? m_lastKnownSeq[dst] : 0;
                m_lastKnownSeq[dst] = maxSeq;
                m_dbgDecayedQuorumPromotions++;

                NS_LOG_WARN("CRISP-TRACE | EVENT=BASELINE_UPDATE | Time=" << Simulator::Now().GetSeconds()
                            << " | Observer=" << CrispGetSelfIp()
                            << " | Dst=" << dst << " | OldSeq=" << oldSeqDq << " | NewSeq=" << maxSeq
                            << " | PrevHop=" << group.creator << " | Reason=DecayedQuorumPromotion"
                            << " | Path=Quorum | QuorumWeight=" << W << " | WReq=" << wRequired
                            << " | WasPostPromotion=" << (wasPostPromotion ? 1 : 0));

                if (wasPostPromotion)
                {
                    m_dbgPostPromotionJumps[dst].push_back({maxSeq, group.creator});
                }

                NS_LOG_WARN("CRISP Step 3: Decayed quorum promotion for dst=" << dst
                            << " seq=" << maxSeq << " W=" << W << " W_req=" << wRequired
                            << " t_pending=" << tPending << "s");
                promoted = true;
                break;
            }
        }

        if (promoted)
        {
            it = m_pendingSeqBaseline.erase(it);
            continue;
        }
        ++it;
    }
    
    m_evalTimer.Schedule(m_evalTimerInterval);
}

double
RoutingProtocol::ComputeLinkLifetime(Ipv4Address neighbor) const
{
    Ptr<Node> self = m_ipv4 ? m_ipv4->GetObject<Node>() : nullptr;
    if (!self) return 0.0;
    Ptr<MobilityModel> selfMob = self->GetObject<MobilityModel>();
    if (!selfMob) return 0.0;

    auto it = m_kinematics.find(neighbor);
    if (it == m_kinematics.end()) return 0.0;
    const CrispKinematics& kin = it->second;

    Vector p_self = selfMob->GetPosition();
    Vector v_self = selfMob->GetVelocity();

    double delta_px = kin.x - p_self.x;
    double delta_py = kin.y - p_self.y;
    double delta_pz = kin.z - p_self.z;

    double delta_vx = kin.vx - v_self.x;
    double delta_vy = kin.vy - v_self.y;
    double delta_vz = kin.vz - v_self.z;

    double a = delta_vx * delta_vx + delta_vy * delta_vy + delta_vz * delta_vz;
    double b = 2.0 * (delta_px * delta_vx + delta_py * delta_vy + delta_pz * delta_vz);
    double r = m_maxRange;
    double c = (delta_px * delta_px + delta_py * delta_py + delta_pz * delta_pz) - (r * r);

    if (a == 0.0)
    {
        return std::numeric_limits<double>::infinity();
    }
    
    double discriminant = b * b - 4.0 * a * c;
    if (discriminant < 0.0)
    {
        return (c <= 0.0) ? std::numeric_limits<double>::infinity() : 0.0;
    }

    double t = (-b + std::sqrt(discriminant)) / (2.0 * a);
    return std::max(0.0, t);
}

double
RoutingProtocol::ComputeScore(Ipv4Address addr) const
{
    CrispClass c = GetNeighborClass(addr);
    if (c == CrispClass::Malicious)
    {
        return 0.0;
    }

    double w_trust = 1.0 - GetPhiX(addr); // GetPhiX returns 0.5 if undefined, making w_trust 0.5 for Provisional
    double w_link = 0.0;
    
    auto it = m_kinematics.find(addr);
    if (it != m_kinematics.end())
    {
        Time age = Simulator::Now() - it->second.timestamp;
        if (age <= m_kinematicStaleThreshold)
        {
            double t_link = ComputeLinkLifetime(addr);
            w_link = std::min(t_link, m_linkLifetimeTmax) / m_linkLifetimeTmax;
        }
    }
    
    return (m_compositeAlpha * w_trust) + ((1.0 - m_compositeAlpha) * w_link);
}

bool
RoutingProtocol::IsRrepAnomalous(Ipv4Address sender, const RrepHeader& rrepHeader)
{
    (void)sender;
    const bool hopAnomaly = (rrepHeader.GetHopCount() <= 1);
    const Ipv4Address dst = rrepHeader.GetDst();
    const uint32_t advertised = rrepHeader.GetDstSeqno();
    uint32_t last = 0;
    auto it = m_lastKnownDstSeq.find(dst);
    if (it != m_lastKnownDstSeq.end())
    {
        last = it->second;
    }
    const bool seqAnomaly = (last > 0) && (advertised > (2 * last));
    m_lastKnownDstSeq[dst] = std::max(last, advertised);
    return hopAnomaly || seqAnomaly;
}

void
RoutingProtocol::EvaluateSuspects()
{
}

void
RoutingProtocol::ConfirmMalicious(Ipv4Address neighbor)
{
}

void
RoutingProtocol::CrispInitChain()
{
    if (!m_crispSeed.empty())
    {
        return;
    }
    // Treat initial boot identically to wrap-around rekey: generate fresh seed,
    // build chain, increment epoch, publish new (ip, epoch, anchor).  This
    // aligns first-boot state with every subsequent reboot, avoiding any
    // special-case handling for epoch 0.  No epoch-0 anchor is ever published;
    // the first anchor lives at epoch 1.
    NS_LOG_WARN("CRISP-INIT-CHAIN first boot - delegating to CrispRekey");
    CrispRekey();
}

void
RoutingProtocol::CrispRekey()
{
    // Generate a fresh 32-byte private seed for the new epoch.
    Ptr<UniformRandomVariable> rng = CreateObject<UniformRandomVariable>();
    m_crispSeed.resize(32);
    for (uint32_t i = 0; i < 32; i += 4)
    {
        const uint32_t v = rng->GetInteger(0, 0xFFFFFFFF);
        std::memcpy(&m_crispSeed[i], &v, 4);
    }
    // Rebuild the one-way hash chain from scratch.
    m_crispChain.clear();
    uint64_t h = crisp_crypto::Sha256Trunc64(m_crispSeed.data(), 32);
    m_crispChain.reserve(m_crispChainLen + 1);
    m_crispChain.push_back(h);
    for (uint32_t i = 1; i <= m_crispChainLen; ++i)
    {
        h = CrispHash64(h);
        m_crispChain.push_back(h);
    }
    // Advance epoch and publish the new anchor. Epoch 0 is reserved for
    // "uninitialized"; fail loudly instead of silently wrapping back to it.
    if (m_crispEpoch == std::numeric_limits<uint16_t>::max())
    {
        NS_FATAL_ERROR("CRISP epoch exhausted; increase the RREP epoch field width");
    }
    // Old-epoch anchors remain in the provisioning registry only for a one-epoch
    // overlap so in-flight RREPs from the prior epoch stay verifiable before
    // observers learn the new anchor.
    m_crispEpoch++;
    m_seqNo = 0;
    const Ipv4Address self = CrispSelfIp();
    g_crispPreflightAnchors[std::make_pair(self, m_crispEpoch)] = m_crispChain.back();
    CrispCacheAnchor(self, m_crispEpoch, m_crispChain.back());
    for (auto it = g_crispPreflightAnchors.begin(); it != g_crispPreflightAnchors.end();)
    {
        const bool sameNode = it->first.first == self;
        const bool keepEpoch =
            it->first.second == m_crispEpoch ||
            it->first.second == static_cast<uint16_t>(m_crispEpoch - 1);
        if (sameNode && !keepEpoch)
        {
            it = g_crispPreflightAnchors.erase(it);
        }
        else
        {
            ++it;
        }
    }
    NS_LOG_WARN("CRISP-REKEY self=" << self << " epoch=" << (uint32_t)m_crispEpoch
                << " anchor=" << m_crispChain.back() << " chainLen=" << m_crispChainLen);
}

void
RoutingProtocol::CrispInstallKnownAnchors()
{
    for (const auto& entry : g_crispPreflightAnchors)
    {
        CrispCacheAnchor(entry.first.first, entry.first.second, entry.second);
    }
}

void
RoutingProtocol::CrispCacheAnchor(Ipv4Address dst, uint16_t epoch, uint64_t anchor)
{
    if (epoch == 0 || anchor == 0)
    {
        return;
    }

    uint16_t newest = epoch;
    for (const auto& entry : m_crispAnchorCache)
    {
        if (entry.first.first == dst && entry.first.second > newest)
        {
            newest = entry.first.second;
        }
    }

    if (static_cast<uint32_t>(epoch) + 1 < newest)
    {
        return;
    }

    m_crispAnchorCache[std::make_pair(dst, epoch)] = anchor;
    for (auto it = m_crispAnchorCache.begin(); it != m_crispAnchorCache.end();)
    {
        if (it->first.first == dst && static_cast<uint32_t>(it->first.second) + 1 < newest)
        {
            it = m_crispAnchorCache.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void
RoutingProtocol::CrispUpdateVerified(Ipv4Address dst, uint32_t seq, uint64_t tag, uint16_t epoch)
{
    // Only upgrade m_crispKnown: never overwrite a newer epoch or higher seqno
    // in the same epoch. This prevents cache-downgrade attacks where a stale
    // cross-epoch RREP could replace verified state from a newer epoch.
    auto kit = m_crispKnown.find(dst);
    uint16_t cachedEpoch = 0;
    uint32_t cachedSeq = 0;
    if (kit != m_crispKnown.end())
    {
        cachedSeq = std::get<0>(kit->second);
        cachedEpoch = std::get<2>(kit->second);
    }
    if (epoch > cachedEpoch || (epoch == cachedEpoch && seq > cachedSeq))
    {
        m_crispKnown[dst] = std::make_tuple(seq, tag, epoch);
    }
    // m_crispLastTag always tracks the most recently verified (tag, epoch)
    // so intermediate nodes forward the freshest available pair.
    m_crispLastTag[dst] = std::make_pair(tag, epoch);
}

Ipv4Address
RoutingProtocol::CrispSelfIp() const
{
    if (m_ipv4)
    {
        for (uint32_t i = 0; i < m_ipv4->GetNInterfaces(); ++i)
        {
            Ipv4InterfaceAddress addr = m_ipv4->GetAddress(i, 0);
            if (addr.GetLocal() != Ipv4Address::GetLoopback())
            {
                return addr.GetLocal();
            }
        }
    }
    return Ipv4Address();
}

uint64_t
RoutingProtocol::CrispComputeAuthTag(Ipv4Address dst, uint32_t& seq, uint16_t& outEpoch)
{
    CrispInitChain();
    if (dst == CrispSelfIp())
    {
        if (seq >= m_crispChainLen)
        {
            CrispRekey();
            seq = m_seqNo;
        }

        const uint32_t idx = m_crispChainLen - seq;
        const uint64_t t = m_crispChain[idx];
        outEpoch = m_crispEpoch;

        NS_LOG_WARN("CRISP-COMPUTE self=" << CrispSelfIp()
                    << " dst=" << dst << " seq=" << seq
                    << " epoch=" << (uint32_t)outEpoch
                    << " idx=" << idx
                    << " tag=" << t);
        return t;
    }
    // Intermediate node forwarding on behalf of dst: forward the destination's
    // last verified authenticator (SEAD-style) without knowing its secret seed.
    auto it = m_crispLastTag.find(dst);
    if (it != m_crispLastTag.end())
    {
        outEpoch = it->second.second;
        return it->second.first;
    }
    outEpoch = 0;
    return 0; // unknown dst with no verified tag -> will fail verification
}

uint64_t
RoutingProtocol::GetCrispAuthFailures() const
{
    return m_crispAuthFailures;
}

bool
RoutingProtocol::CrispVerifyTag(Ipv4Address dst, uint32_t sClaim, uint16_t epoch, uint64_t r) const
{
    if (sClaim >= m_crispChainLen)
    {
        return false; // claim exceeds chain length -> bound loop before execution
    }

    // Look up the anchor in this node's local cache. Anchors are installed from
    // pre-flight provisioning and refreshed by authenticated neighbor HELLOs;
    // verification no longer reads the simulator's global provisioning map.
    const auto key = std::make_pair(dst, epoch);
    auto ait = m_crispAnchorCache.find(key);
    if (ait == m_crispAnchorCache.end())
    {
        return false; // no anchor published for (dst, epoch) -> cannot verify
    }
    const uint64_t anchor = ait->second;

    // Trusted pair (sKnown, hKnown, epochKnown).
    // Bootstrap defaults: sKnown=0, hKnown=anchor (hN for this epoch),
    // epochKnown=0 (no node publishes epoch-0 anchors, so the epoch-mismatch
    // below forces first-contact verification through the fallback path).
    uint32_t sKnown = 0;
    uint64_t hKnown = anchor;
    uint16_t epochKnown = 0;
    auto kit = m_crispKnown.find(dst);
    if (kit != m_crispKnown.end())
    {
        sKnown = std::get<0>(kit->second);
        hKnown = std::get<1>(kit->second);
        epochKnown = std::get<2>(kit->second);
        if (epoch < epochKnown)
        {
            return false;
        }
    }

    // Chain-continuity check: only valid within the same epoch. Cross-epoch
    // verification always falls through to the anchor-based fallback.
    if (epoch == epochKnown && sClaim >= sKnown)
    {
        uint64_t h = r;
        const uint32_t steps = sClaim - sKnown;
        for (uint32_t i = 0; i < steps; ++i)
        {
            h = CrispHash64(h);
        }
        if (h == hKnown)
        {
            return true;
        }
    }

    if (sClaim >= m_crispChainLen)
    {
        return false;
    }

    // Robust fallback: r is a chain element for (dst, epoch, sClaim) iff
    // hashing it forward sClaim times reaches the epoch's anchor.
    uint64_t h = r;
    for (uint32_t i = 0; i < sClaim; ++i)
    {
        h = CrispHash64(h);
    }
    return (h == anchor);
}

bool RoutingProtocol::CheckStage1(Ipv4Address prev, Ipv4Address dst, uint32_t seq, uint8_t hop, ReputationObservation& obs)
{
    NS_LOG_FUNCTION(this << prev << dst << seq << uint32_t(hop));
    // Stage 1-3 diagnostic summary
    m_dbgCheckStage1Calls++;

    // Initialize observation fields.
    obs.previousHop = prev;
    obs.destination = dst;
    obs.advertisedSeq = seq;
    obs.hopCount = hop;
    obs.hardViolation = false;
    obs.anomalyFlag = false;
    obs.timestamp = Simulator::Now();

    if (!m_enableCrisp)
    {
        return true;
    }

    // Refill token bucket unconditionally on every RREP arrival.
    UpdateTokenBucket(prev);

    uint8_t rawHop = hop;
    uint8_t incHop = rawHop + 1;

    // Hop Invariant A: 0-hop claim from a non-destination sender.
    if (rawHop == 0 && prev != dst)
    {
        obs.hardViolation = true;
        m_dbgCheck1HopInvA++;
        NS_LOG_WARN("CRISP Step 3: Hop Invariant A triggered. prev=" << prev 
                    << " dst=" << dst << " rawHop=" << uint32_t(rawHop));
        NS_LOG_WARN("CRISP-TRACE | EVENT=HARD_VIOLATION | Type=HopInvariantA | Time=" << Simulator::Now().GetSeconds()
                    << " | Observer=" << CrispGetSelfIp() << " | Accused=" << prev << " | Dst=" << dst
                    << " | AdvSeq=" << seq << " | Baseline=NA | RawHop=" << uint32_t(rawHop)
                    << " | IncHop=" << uint32_t(incHop) << " | PrevHop=" << prev << " | Rule=HopInvariantA");
        return false;
    }

    // Hop Invariant B: hop count exceeds network diameter.
    if (incHop > m_netDiameter)
    {
        obs.anomalyFlag = true;
        m_dbgCheck1HopInvB++;
        NS_LOG_WARN("CRISP Step 3: Hop Invariant B triggered. incHop=" << uint32_t(incHop) 
                    << " D_net=" << m_netDiameter);
        NS_LOG_WARN("CRISP-TRACE | EVENT=SOFT_ANOMALY | Type=HopInvariantB | Time=" << Simulator::Now().GetSeconds()
                    << " | Observer=" << CrispGetSelfIp() << " | Accused=" << prev << " | Dst=" << dst
                    << " | AdvSeq=" << seq << " | Baseline=NA | IncHop=" << uint32_t(incHop)
                    << " | PrevHop=" << prev << " | Rule=HopInvariantB | Dnet=" << m_netDiameter);
    }

    uint32_t knownSeq = 0;
    auto seqIt = m_lastKnownSeq.find(dst);
    if (seqIt != m_lastKnownSeq.end())
    {
        knownSeq = seqIt->second;
    }

    if (knownSeq > 0)
    {
        // Sequence decrement against verified baseline.
        if (seq < knownSeq)
        {
            obs.hardViolation = true;
            obs.isSeqDecrement = true;
            m_dbgCheck1SeqDecrement++;
            if (knownSeq >= DBG_HIGH_SEQ_THRESHOLD)
            {
                m_dbgSeqDecAgainstHighBaseline++;
            }
            else
            {
                m_dbgSeqDecAgainstLowBaseline++;
            }

            auto jumpIt = m_dbgPostPromotionJumps.find(dst);
            if (jumpIt != m_dbgPostPromotionJumps.end())
            {
                for (const auto& jumpEntry : jumpIt->second)
                {
                    if (jumpEntry.seqValue == knownSeq)
                    {
                        if (jumpEntry.updaterIp != prev)
                        {
                            m_dbgPostPromotionDriftPoisonCount++;
                        }
                        break;
                    }
                }
            }

            NS_LOG_WARN("CRISP Step 3: Sequence Decrement. dst=" << dst 
                        << " seq=" << seq << " knownSeq=" << knownSeq);
            NS_LOG_WARN("CRISP-TRACE | EVENT=HARD_VIOLATION | Type=SeqDecrement | Time=" << Simulator::Now().GetSeconds()
                        << " | Observer=" << CrispGetSelfIp() << " | Accused=" << prev << " | Dst=" << dst
                        << " | AdvSeq=" << seq << " | Baseline=" << knownSeq << " | RawHop=" << uint32_t(rawHop)
                        << " | IncHop=" << uint32_t(incHop) << " | PrevHop=" << prev << " | Rule=SeqDecrement");
            return false;
        }

        // Hard sequence-jump threshold violation.
        if (seq > knownSeq + m_seqNoHardThreshold)
        {
            m_dbgCheck1SeqJump++;
            NS_LOG_WARN("CRISP Step 3: Hard Sequence Jump. dst=" << dst 
                        << " seq=" << seq << " knownSeq=" << knownSeq 
                        << " threshold=" << m_seqNoHardThreshold);
            NS_LOG_WARN("CRISP-TRACE | EVENT=HARD_VIOLATION | Type=SeqJump | Time=" << Simulator::Now().GetSeconds()
                        << " | Observer=" << CrispGetSelfIp() << " | Accused=" << prev << " | Dst=" << dst
                        << " | AdvSeq=" << seq << " | Baseline=" << knownSeq << " | RawHop=" << uint32_t(rawHop)
                        << " | IncHop=" << uint32_t(incHop) << " | PrevHop=" << prev << " | Rule=SeqJump"
                        << " | HardThreshold=" << m_seqNoHardThreshold);
            return false; // drop silently, no hardViolation
        }
    }

    // Per-neighbor RREP rate limit.
    double tokens = m_tokenBucket[prev];
    if (tokens < 1.0)
    {
        m_dbgCheck1TokenFail++;
        NS_LOG_WARN("CRISP Step 3: Token Bucket underflow. prev=" << prev << " tokens=" << tokens);
        return false; // drop silently, no hardViolation
    }

    m_tokenBucket[prev] = tokens - 1.0;
    m_dbgCheck1Pass++;

    bool baselineExists = (m_lastKnownSeq.find(dst) != m_lastKnownSeq.end());

    if (baselineExists)
    {
        uint32_t trustedSeq = m_lastKnownSeq[dst];
        if (seq > trustedSeq && (seq - trustedSeq) <= m_seqJumpSoftThreshold)
        {
            m_dbgPostPromotionJumps[dst].push_back({seq, prev});
            m_dbgPostPromotionJumpImmediate++;
            uint32_t oldSeqImm = m_lastKnownSeq[dst];
            m_lastKnownSeq[dst] = seq;
            NS_LOG_WARN("CRISP-TRACE | EVENT=BASELINE_UPDATE | Time=" << Simulator::Now().GetSeconds()
                        << " | Observer=" << CrispGetSelfIp() << " | Dst=" << dst
                        << " | OldSeq=" << oldSeqImm << " | NewSeq=" << seq << " | PrevHop=" << prev
                        << " | Reason=ImmediateSmallJump | Path=Immediate");
            return true;
        }
    }

    // 2. Suspicious Jump or First-Ever Baseline
    // We check if neighbor 'prev' is eligible to corroborate.
    // If not eligible, we don't let it participate in any baseline updates.
    if (IsCorroboratorEligible(prev))
    {
        auto& pendingList = m_pendingSeqBaseline[dst];
        bool matched = false;

        for (auto& group : pendingList)
        {
            if (std::abs(int32_t(seq) - int32_t(group.baseSeq)) <= int32_t(m_seqCorroborationWindow))
            {
                group.reports[prev] = seq;
                matched = true;

                // Calculate quorum weight sum of corroborators (excluding creator)
                double W = 0.0;
                for (const auto& r : group.reports)
                {
                    if (r.first != group.creator)
                    {
                        if (IsCorroboratorEligible(r.first))
                        {
                            W += (1.0 - GetPhiX(r.first));
                        }
                    }
                }

                if (W >= m_seqQuorumWeight)
                {
                    // Quorum met! Promote to trusted baseline
                    uint32_t maxSeq = 0;
                    for (const auto& r : group.reports)
                    {
                        maxSeq = std::max(maxSeq, r.second);
                    }
                    m_lastKnownSeq[dst] = maxSeq;
                    m_dbgQuorumPromotions++;

                    uint32_t oldSeqQ = m_lastKnownSeq[dst];
                    NS_LOG_WARN("CRISP-TRACE | EVENT=BASELINE_UPDATE | Time=" << Simulator::Now().GetSeconds()
                                << " | Observer=" << CrispGetSelfIp() << " | Dst=" << dst
                                << " | OldSeq=" << oldSeqQ << " | NewSeq=" << maxSeq << " | PrevHop=" << prev
                                << " | Reason=QuorumPromotion | Path=Quorum | QuorumWeight=" << W
                                << " | WReq=" << m_seqQuorumWeight << " | WasPostPromotion=" << (baselineExists ? 1 : 0));

                    // Record jump for post-promotion analysis if it was a jump
                    if (baselineExists)
                    {
                        m_dbgPostPromotionJumps[dst].push_back({maxSeq, prev});
                    }

                    // Clear all pending entries for this dst
                    m_pendingSeqBaseline.erase(dst);
                }
                break;
            }
        }

        if (!matched)
        {
            // Create a new pending group
            PendingQuorumEntry newGroup;
            newGroup.baseSeq = seq;
            newGroup.creator = prev;
            newGroup.reports[prev] = seq;
            newGroup.firstSeenTime = Simulator::Now();
            pendingList.push_back(newGroup);
            
            m_dbgPostPromotionJumpSuspicious++;
        }
    }

    return true;
}


void
RoutingProtocol::UpdateTokenBucket(Ipv4Address prev)
{
    NS_LOG_FUNCTION(this << prev);
    Time now = Simulator::Now();
    double tokens = m_tokenBucketBurst;
    auto it = m_tokenBucket.find(prev);
    if (it != m_tokenBucket.end())
    {
        tokens = it->second;
        Time lastRefill = m_tokenLastRefill[prev];
        double deltaT = (now - lastRefill).GetSeconds();
        tokens = std::min(m_tokenBucketBurst, tokens + m_tokenBucketRate * deltaT);
    }
    m_tokenBucket[prev] = tokens;
    m_tokenLastRefill[prev] = now;
}

void
RoutingProtocol::RecordObservation(const ReputationObservation& obs)
{
    NS_LOG_FUNCTION(this << obs.previousHop);
    m_dbgRecordObsCalls++;
    Ipv4Address neighbor = obs.previousHop;

    if (obs.hardViolation)
    {
        m_dbgRecordObsHardViol++;
        m_dbgHardViolationsPerNeighbor[neighbor]++;
        // Apply W_hard only once neighbor meets T_min observations:
        // Compute sumT_before = sliding window history total + current interval total (before this +1).
        // Rated neighbors (sumT_before >= m_tMinPackets) receive full W_hard weight in A_X.
        // Unrated neighbors receive soft-anomaly weight (+1), same as any other anomaly type.
        // Malicious transition is deferred to EvalWindowBoundary (every 5s) via Phi_X check.
        // Drop semantics are unchanged: RREP was already dropped by CheckStage1.
        uint32_t sumT_before = m_intervalT[neighbor];
        auto histIt = m_windowHistory.find(neighbor);
        if (histIt != m_windowHistory.end())
        {
            for (const auto& entry : histIt->second)
            {
                sumT_before += entry.second;
            }
        }

        uint32_t weight = 1u; // Default soft weight

        if (obs.isSeqDecrement)
        {
            Ipv4Address dst = obs.destination;
            uint32_t seq = obs.advertisedSeq;

            // Prune expired groups in m_pendingHardViolationSeq[dst] (older than 20 seconds)
            auto& groups = m_pendingHardViolationSeq[dst];
            std::vector<HardViolationGroup> cleanGroups;
            for (auto& group : groups)
            {
                if (Simulator::Now() - group.firstSeenTime <= Seconds(20))
                {
                    cleanGroups.push_back(group);
                }
            }
            groups = cleanGroups;

            // Check if there is an existing group within m_seqCorroborationWindow
            bool merged = false;
            for (auto& group : groups)
            {
                uint32_t diff = (group.baseSeq >= seq) ? (group.baseSeq - seq) : (seq - group.baseSeq);
                if (diff <= m_seqCorroborationWindow)
                {
                    group.reporters.insert(neighbor);
                    group.reportTime[neighbor] = Simulator::Now();
                    if (sumT_before >= m_tMinPackets)
                    {
                        group.scoredSoft[neighbor] = true;
                    }
                    else
                    {
                        group.scoredSoft[neighbor] = false;
                    }

                    // Sum the weights of distinct eligible reporters
                    double W = 0.0;
                    for (const auto& r : group.reporters)
                    {
                        if (IsCorroboratorEligible(r))
                        {
                            W += (1.0 - GetPhiX(r));
                        }
                    }

                    if (W >= m_seqQuorumWeight)
                    {
                        if (sumT_before >= m_tMinPackets)
                        {
                            weight = static_cast<uint32_t>(m_hardViolationWeight);
                        }
                        // Upgrade previous reporters in the same group that were scored soft,
                        // but only if their observation occurred in the current open interval.
                        for (const auto& r : group.reporters)
                        {
                            if (r != neighbor && group.scoredSoft[r])
                            {
                                if (group.reportTime[r] >= m_lastEvalTime)
                                {
                                    m_intervalA[r] += 7; // Upgrade 1u to 8u (m_hardViolationWeight - 1 = 7)
                                }
                                group.scoredSoft[r] = false;
                            }
                        }
                    }
                    merged = true;
                    break;
                }
            }

            if (!merged)
            {
                // Create a new group
                HardViolationGroup newGroup;
                newGroup.baseSeq = seq;
                newGroup.reporters.insert(neighbor);
                newGroup.reportTime[neighbor] = Simulator::Now();
                newGroup.firstSeenTime = Simulator::Now();
                if (sumT_before >= m_tMinPackets)
                {
                    newGroup.scoredSoft[neighbor] = true;
                }
                else
                {
                    newGroup.scoredSoft[neighbor] = false;
                }
                groups.push_back(newGroup);
                // Weight remains 1u since W = w_neighbor <= 1.0 < m_seqQuorumWeight
            }
        }
        else
        {
            // Hop Invariant A hardViolation: corroborate purely on repeated/multiple independent local observations
            // of the same neighbor within the existing time window (20 seconds).
            auto& times = m_pendingHardViolationHop[neighbor];
            std::vector<Time> cleanTimes;
            for (Time t : times)
            {
                if (Simulator::Now() - t <= Seconds(20))
                {
                    cleanTimes.push_back(t);
                }
            }
            times = cleanTimes;

            // Add the current observation
            times.push_back(Simulator::Now());
            uint32_t count = times.size();

            double w_neighbor = IsCorroboratorEligible(neighbor) ? (1.0 - GetPhiX(neighbor)) : 0.0;
            double W = count * w_neighbor;

            if (W >= m_seqQuorumWeight)
            {
                if (sumT_before >= m_tMinPackets)
                {
                    weight = static_cast<uint32_t>(m_hardViolationWeight);
                }
            }
        }

        m_intervalA[neighbor] += weight;
        m_intervalT[neighbor]++;

        NS_LOG_WARN("CRISP-TRACE | EVENT=OBSERVATION | Time=" << Simulator::Now().GetSeconds()
                    << " | Observer=" << CrispGetSelfIp() << " | Accused=" << neighbor
                    << " | Weight=" << weight << " | Reason=" << (obs.isSeqDecrement ? "SeqDecrement" : "HopInvariantA")
                    << " | IntervalA=" << m_intervalA[neighbor] << " | IntervalT=" << m_intervalT[neighbor]);

        // Section 14: Downward Baseline Re-Correction.
        // If this hardViolation is a SeqDecrement and the neighbor is eligible (rated, Phi_X < cutoff,
        // not Probation/Malicious), register a downward challenge group for obs.destination.
        // Only SeqDecrement hardViolations are eligible; HopInvA is a genuine hard error.
        if (obs.isSeqDecrement && IsCorroboratorEligible(neighbor))
        {
            Ipv4Address dst = obs.destination;
            uint32_t challengeSeq = obs.advertisedSeq;
            double w_i = 1.0 - GetPhiX(neighbor);

            // Find an existing challenge group within m_seqCorroborationWindow of challengeSeq
            bool merged = false;
            auto& groups = m_pendingDownwardChallenge[dst];
            for (auto& group : groups)
            {
                uint32_t diff = (group.challengeSeq >= challengeSeq)
                                    ? (group.challengeSeq - challengeSeq)
                                    : (challengeSeq - group.challengeSeq);
                if (diff <= m_seqCorroborationWindow && group.reporters.count(neighbor) == 0)
                {
                    group.reporters.insert(neighbor);
                    group.cumulativeWeight += w_i;
                    // Keep the lower challengeSeq as the target correction value
                    if (challengeSeq < group.challengeSeq)
                    {
                        group.challengeSeq = challengeSeq;
                    }
                    if (group.cumulativeWeight >= m_seqQuorumWeight)
                    {
                        // Correction threshold reached: lower m_lastKnownSeq[dst]
                        NS_LOG_INFO("CRISP Section 14: Downward correction for dst " << dst
                                    << " old=" << m_lastKnownSeq[dst]
                                    << " new=" << group.challengeSeq
                                    << " W=" << group.cumulativeWeight);
                        uint32_t oldSeqDc = m_lastKnownSeq[dst];
                        m_lastKnownSeq[dst] = group.challengeSeq;
                        NS_LOG_WARN("CRISP-TRACE | EVENT=BASELINE_UPDATE | Time=" << Simulator::Now().GetSeconds()
                                    << " | Observer=" << CrispGetSelfIp() << " | Dst=" << dst
                                    << " | OldSeq=" << oldSeqDc << " | NewSeq=" << group.challengeSeq
                                    << " | PrevHop=" << neighbor << " | Reason=DownwardCorrection"
                                    << " | Path=Immediate | CumulativeWeight=" << group.cumulativeWeight
                                    << " | WReq=" << m_seqQuorumWeight);
                        m_pendingDownwardChallenge.erase(dst);
                        m_dbgDownwardCorrections++;
                    }
                    merged = true;
                    break;
                }
            }
            if (!merged)
            {
                // Start a new downward challenge group
                DownwardChallengeEntry entry;
                entry.challengeSeq = challengeSeq;
                entry.cumulativeWeight = w_i;
                entry.reporters.insert(neighbor);
                groups.push_back(entry);
            }
        }

        return;
    }

    // Packet passed Stage 1: record observation
    m_intervalT[neighbor]++;
    if (obs.anomalyFlag)
    {
        m_dbgRecordObsAnomaly++;
        m_intervalA[neighbor]++;
    }
    NS_LOG_WARN("CRISP-TRACE | EVENT=OBSERVATION | Time=" << Simulator::Now().GetSeconds()
                << " | Observer=" << CrispGetSelfIp() << " | Accused=" << neighbor
                << " | Weight=" << (obs.anomalyFlag ? 1u : 0u) << " | Reason="
                << (obs.anomalyFlag ? "SoftAnomalyPass" : "PassClean") << " | IntervalA=" << m_intervalA[neighbor]
                << " | IntervalT=" << m_intervalT[neighbor]);
}

void
RoutingProtocol::EvalWindowBoundary()
{
    NS_LOG_FUNCTION(this);

    Time now = Simulator::Now();
    if (m_lastEvalTime.IsZero())
    {
        m_lastEvalTime = now;
        return;
    }
    if (now - m_lastEvalTime < m_windowIntervalDuration)
    {
        return;
    }
    m_lastEvalTime = now;

    // Collect the union of all neighbors currently present in m_crispClass, m_intervalT, and m_windowHistory
    std::set<Ipv4Address> allNeighbors;
    for (const auto& [addr, kclass] : m_crispClass)
    {
        allNeighbors.insert(addr);
    }
    for (const auto& [addr, count] : m_intervalT)
    {
        allNeighbors.insert(addr);
    }
    for (const auto& [addr, history] : m_windowHistory)
    {
        allNeighbors.insert(addr);
    }

    for (const auto& addr : allNeighbors)
    {
        // Skip interval evaluation for neighbors that are already Malicious (managed by quarantine timer)
        if (GetNeighborClass(addr) == CrispClass::Malicious)
        {
            continue;
        }

        uint32_t a = m_intervalA[addr];
        uint32_t t = m_intervalT[addr];

        // Push current interval to sliding-window history
        m_windowHistory[addr].push_back(std::make_pair(a, t));
        if (m_windowHistory[addr].size() > m_windowIntervalCount)
        {
            m_windowHistory[addr].pop_front();
        }

        // Reset current interval counters
        m_intervalA[addr] = 0;
        m_intervalT[addr] = 0;

        // Compute sums over sliding window
        uint32_t sumT = 0;
        uint32_t sumA = 0;
        for (const auto& entry : m_windowHistory[addr])
        {
            sumA += entry.first;
            sumT += entry.second;
        }

        // Transition class
        CrispClass beforeClass = GetNeighborClass(addr);
        if (sumT >= m_tMinPackets)
        {
            double phiX = static_cast<double>(sumA) / static_cast<double>(sumT);
            CrispClass afterClass;
            if (phiX > m_thetaSuspect)
            {
                m_dbgMaliciousTransitions[addr].emplace_back(sumT, sumA);
                ApplyClassTransition(addr, CrispClass::Malicious);
                afterClass = CrispClass::Malicious;
            }
            else
            {
                ApplyClassTransition(addr, CrispClass::Normal);
                afterClass = CrispClass::Normal;
            }
            NS_LOG_WARN("CRISP-TRACE | EVENT=WINDOW_EVAL | Time=" << Simulator::Now().GetSeconds()
                        << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                        << " | SumA=" << sumA << " | SumT=" << sumT << " | Phi=" << phiX
                        << " | ThetaSuspect=" << m_thetaSuspect << " | Before=" << int(beforeClass)
                        << " | After=" << int(afterClass) << " | Transition="
                        << (beforeClass != afterClass ? 1 : 0));
        }
        else
        {
            ApplyClassTransition(addr, CrispClass::Provisional);
            NS_LOG_WARN("CRISP-TRACE | EVENT=WINDOW_EVAL | Time=" << Simulator::Now().GetSeconds()
                        << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                        << " | SumA=" << sumA << " | SumT=" << sumT << " | Phi=NA | ThetaSuspect=" << m_thetaSuspect
                        << " | Before=" << int(beforeClass) << " | After=" << int(CrispClass::Provisional)
                        << " | Transition=" << (beforeClass != CrispClass::Provisional ? 1 : 0)
                        << " | Reason=BelowTmin");
        }
    }
}

void
RoutingProtocol::ApplyClassTransition(Ipv4Address addr, CrispClass newClass)
{
    NS_LOG_FUNCTION(this << addr << int(newClass));
    CrispClass oldClass = CrispClass::Provisional;
    auto it = m_crispClass.find(addr);
    if (it != m_crispClass.end())
    {
        oldClass = it->second;
    }

    if (newClass == CrispClass::Malicious)
    {
        NS_LOG_WARN("CRISP-TRACE | EVENT=CLASS_TRANSITION | Time=" << Simulator::Now().GetSeconds()
                    << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                    << " | OldClass=" << int(oldClass) << " | NewClass=" << int(newClass)
                    << " | Phi=" << GetPhiX(addr));
        NS_LOG_WARN("CRISP-TRACE | EVENT=BLACKLIST | Time=" << Simulator::Now().GetSeconds()
                    << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                    << " | OldClass=" << int(oldClass) << " | Phi=" << GetPhiX(addr));
        uint8_t cProv = m_provisionalCount[addr];
        double exponent = std::min(double(cProv), 10.0);
        Time duration = Seconds(20 * (1 << static_cast<int>(exponent)));
        m_quarantineExpiry[addr] = Simulator::Now() + duration;
        
        m_provisionalCount[addr] = cProv + 1;
        m_crispClass[addr] = CrispClass::Malicious;
        m_confirmedMalicious[addr] = true;
        m_demoEventTrace("LOCAL_BLACKLIST",
                         CrispSelfIp(),
                         addr,
                         Ipv4Address(),
                         0,
                         static_cast<uint32_t>(duration.GetSeconds()));
        NS_LOG_INFO("CRISP: Neighbor " << addr << " transitioned to Malicious. T_q=" 
                    << duration.GetSeconds() << "s, C_prov=" << int(cProv + 1));
                    
        std::map<Ipv4Address, uint32_t> unreachable;
        m_routingTable.GetListOfDestinationWithNextHop(addr, unreachable);
        m_routingTable.InvalidateRoutesWithDst(unreachable);
        // Route rediscovery is handled on-demand by AODV's native path
        // (SendRequest triggered when a data packet next targets an invalid
        // destination), exactly as standard AODV handles any link break.
        // Proactive forced SendRequest() calls here would burst the RREQ rate
        // limiter and flood the event queue when many destinations share the
        // same invalidated next hop.
        return;
    }

    if (newClass == CrispClass::Probation)
    {
        uint8_t cProv = m_provisionalCount[addr];
        if (cProv > m_pMaxReassoc)
        {
            // C_prov > P_max check: applies ONLY on Probation re-entry, escalating directly to Malicious.
            NS_LOG_INFO("CRISP: Neighbor " << addr << " re-association limit exceeded (C_prov=" 
                        << int(cProv) << " > P_max=" << int(m_pMaxReassoc) << "). Escalating to Malicious.");
            ApplyClassTransition(addr, CrispClass::Malicious);
            return;
        }
    }

    m_crispClass[addr] = newClass;
    NS_LOG_INFO("CRISP: Neighbor " << addr << " transitioned from " 
                << int(oldClass) << " to " << int(newClass));
    NS_LOG_WARN("CRISP-TRACE | EVENT=CLASS_TRANSITION | Time=" << Simulator::Now().GetSeconds()
                << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                << " | OldClass=" << int(oldClass) << " | NewClass=" << int(newClass)
                << " | Phi=" << GetPhiX(addr));
}

CrispClass
RoutingProtocol::GetNeighborClass(Ipv4Address addr) const
{
    auto it = m_crispClass.find(addr);
    if (it == m_crispClass.end())
    {
        return CrispClass::Provisional;
    }

    CrispClass cls = it->second;
    if (cls == CrispClass::Malicious)
    {
        auto expIt = m_quarantineExpiry.find(addr);
        if (expIt != m_quarantineExpiry.end() && Simulator::Now() >= expIt->second)
        {
            // Quarantine expired. Trigger re-entry evaluation to Probation.
            // Since this is a const method, use const_cast to call ApplyClassTransition.
            const_cast<RoutingProtocol*>(this)->ApplyClassTransition(addr, CrispClass::Probation);
            // Re-fetch class after transition, as it might have escalated back to Malicious.
            return m_crispClass.at(addr);
        }
    }
    return cls;
}

double
RoutingProtocol::GetPhiX(Ipv4Address addr) const
{
    auto it = m_windowHistory.find(addr);
    if (it == m_windowHistory.end() || it->second.empty())
    {
        return 0.5; // neutral default
    }

    uint32_t sumT = 0;
    uint32_t sumA = 0;
    for (const auto& entry : it->second)
    {
        sumA += entry.first;
        sumT += entry.second;
    }

    if (sumT >= m_tMinPackets)
    {
        // Clamp to 1.0: heavy hard-violation weights can push sumA > sumT
        double ratio = static_cast<double>(sumA) / static_cast<double>(sumT);
        return std::min(1.0, ratio);
    }
    return 0.5; // neutral default if sumT < T_min
}

Ipv4Address
RoutingProtocol::CrispGetSelfIp() const
{
    // Diagnostic-only: return primary interface address. No protocol state touched.
    if (m_ipv4)
    {
        for (uint32_t i = 0; i < m_ipv4->GetNInterfaces(); ++i)
        {
            Ipv4InterfaceAddress ifAddr = m_ipv4->GetAddress(i, 0);
            Ipv4Address local = ifAddr.GetLocal();
            if (local != Ipv4Address("127.0.0.1") && local != Ipv4Address::GetAny())
            {
                return local;
            }
        }
    }
    return Ipv4Address("0.0.0.0");
}

void
RoutingProtocol::CrispDumpBaselineTable() const
{
    // Diagnostic-only (CRISP-TRACE Part 7). Does NOT modify any protocol state.
    // Invoke from a debugger or an existing negligible-impact call site; no new
    // periodic event is introduced by this instrumentation.
    for (const auto& [dst, seq] : m_lastKnownSeq)
    {
        NS_LOG_WARN("CRISP-TRACE | EVENT=BASELINE_TABLE | Time=" << Simulator::Now().GetSeconds()
                    << " | Observer=" << CrispGetSelfIp() << " | Dst=" << dst << " | KnownSeq=" << seq);
    }
}

void
RoutingProtocol::CrispDumpWindow(Ipv4Address addr) const
{
    // Diagnostic-only (CRISP-TRACE Part 8). Does NOT modify any protocol state and
    // introduces no simulator events. Pure read-only window dump.
    uint32_t intervalA = m_intervalA.count(addr) ? m_intervalA.at(addr) : 0;
    uint32_t intervalT = m_intervalT.count(addr) ? m_intervalT.at(addr) : 0;
    std::string history;
    auto histIt = m_windowHistory.find(addr);
    if (histIt != m_windowHistory.end())
    {
        for (const auto& entry : histIt->second)
        {
            history += "{" + std::to_string(entry.first) + "," + std::to_string(entry.second) + "};";
        }
    }
    NS_LOG_WARN("CRISP-TRACE | EVENT=WINDOW_DUMP | Time=" << Simulator::Now().GetSeconds()
                << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                << " | IntervalA=" << intervalA << " | IntervalT=" << intervalT
                << " | Phi=" << GetPhiX(addr) << " | History=" << (history.empty() ? "EMPTY" : history));
}

void
RoutingProtocol::CrispDumpNeighborState(Ipv4Address addr) const
{
    // Diagnostic-only (CRISP-TRACE Part 8). Does NOT modify any protocol state and
    // introduces no simulator events. Pure read-only reputation-state dump.
    CrispClass cls = GetNeighborClass(addr);
    uint8_t cProv = m_provisionalCount.count(addr) ? m_provisionalCount.at(addr) : 0;
    Time expiry = m_quarantineExpiry.count(addr) ? m_quarantineExpiry.at(addr) : Time(0);
    NS_LOG_WARN("CRISP-TRACE | EVENT=NEIGHBOR_DUMP | Time=" << Simulator::Now().GetSeconds()
                << " | Observer=" << CrispGetSelfIp() << " | Accused=" << addr
                << " | Class=" << int(cls) << " | Phi=" << GetPhiX(addr)
                << " | CProv=" << int(cProv) << " | QuarantineExpiry=" << expiry.GetSeconds()
                << " | Eligible=" << (IsCorroboratorEligible(addr) ? 1 : 0)
                << " | ConfirmedMalicious=" << (m_confirmedMalicious.count(addr) ? (m_confirmedMalicious.at(addr) ? 1 : 0) : 0));
}

bool
RoutingProtocol::IsCorroboratorEligible(Ipv4Address addr) const
{
    // 1. Check trust class
    CrispClass cls = GetNeighborClass(addr);
    if (cls == CrispClass::Probation || cls == CrispClass::Malicious)
    {
        return false;
    }

    // 2. Check if the node has sufficient rated history
    auto it = m_windowHistory.find(addr);
    if (it == m_windowHistory.end() || it->second.empty())
    {
        return false; // Unrated nodes are ineligible to corroborate
    }

    uint32_t sumT = 0;
    uint32_t sumA = 0;
    for (const auto& entry : it->second)
    {
        sumA += entry.first;
        sumT += entry.second;
    }

    if (sumT < m_tMinPackets)
    {
        return false; // Unrated: insufficient packets, ineligible
    }

    // 3. Check anomaly rate
    double phi = static_cast<double>(sumA) / static_cast<double>(sumT);
    if (phi >= m_seqQuorumPhiXCutoff)
    {
        return false; // Elevated anomaly rate, ineligible
    }

    return true;
}

bool
RoutingProtocol::IsCrispMalicious(Ipv4Address addr) const
{
    return GetNeighborClass(addr) == CrispClass::Malicious;
}

bool
RoutingProtocol::IsCrispProbation(Ipv4Address addr) const
{
    return GetNeighborClass(addr) == CrispClass::Probation;
}

void
RoutingProtocol::InvalidateNeighborRoutes(Ipv4Address neighbor)
{
    std::map<Ipv4Address, uint32_t> unreachable;
    m_routingTable.GetListOfDestinationWithNextHop(neighbor, unreachable);
    m_routingTable.InvalidateRoutesWithDst(unreachable);
    // Route rediscovery is handled on-demand by AODV's native path
    // (SendRequest triggered when a data packet next targets an invalid
    // destination), exactly as standard AODV handles any link break.
    // Proactive forced SendRequest() calls here would burst the RREQ rate
    // limiter and flood the event queue when many destinations share the
    // same invalidated next hop.
}

bool
RoutingProtocol::IsBetterRoute(Ipv4Address newNextHop, Ipv4Address oldNextHop, uint8_t newHopCount, uint8_t oldHopCount) const
{
    if (m_enableCrisp)
    {
        if (GetNeighborClass(newNextHop) == CrispClass::Malicious)
        {
            return false;
        }

        bool newIsProbation = IsCrispProbation(newNextHop);
        bool oldIsProbation = IsCrispProbation(oldNextHop);
        if (newIsProbation && !oldIsProbation) return false;
        if (!newIsProbation && oldIsProbation) return true;

        double newScore = ComputeScore(newNextHop);
        double oldScore = ComputeScore(oldNextHop);

        if (newScore > oldScore + 1e-6) return true;
        if (newScore < oldScore - 1e-6) return false;
    }
    return newHopCount < oldHopCount;
}

void
RoutingProtocol::MdaRecordSeenRreq(Ipv4Address source, uint32_t floodingId, Ipv4Address neighbor)
{
    if (!m_enableMobilityFilterAodv || IsMyOwnAddress(source))
    {
        return;
    }
    m_mdaSeenTable[{source, floodingId}].insert(neighbor);
}

double
RoutingProtocol::MdaGetSelfSpeed() const
{
    Ptr<Node> self = m_ipv4 ? m_ipv4->GetObject<Node>() : nullptr;
    Ptr<MobilityModel> mob = self ? self->GetObject<MobilityModel>() : nullptr;
    if (!mob)
    {
        return 0.0;
    }
    const Vector v = mob->GetVelocity();
    return std::sqrt(v.x * v.x + v.y * v.y + v.z * v.z);
}

double
RoutingProtocol::MdaComputeAdaptiveSpeedThreshold() const
{
    double maxSpeed = MdaGetSelfSpeed();
    double sumSpeed = 0.0;
    uint32_t count = 0;
    for (const auto& [addr, kin] : m_kinematics)
    {
        Time age = Simulator::Now() - kin.timestamp;
        if (age > m_kinematicStaleThreshold)
        {
            continue;
        }
        const double speed = std::sqrt(kin.vx * kin.vx + kin.vy * kin.vy + kin.vz * kin.vz);
        maxSpeed = std::max(maxSpeed, speed);
        sumSpeed += speed;
        ++count;
    }

    if (count == 0)
    {
        return std::max(maxSpeed, MdaGetSelfSpeed());
    }

    const double avgSpeed = sumSpeed / static_cast<double>(count);
    const double densityRelax =
        std::clamp(m_mdaSparseDensityNeighborCount / static_cast<double>(count + 1), 0.0, 1.0);
    return avgSpeed + densityRelax * (maxSpeed - avgSpeed);
}

bool
RoutingProtocol::MdaValidateKinematics(Ipv4Address sender,
                                       double x,
                                       double y,
                                       double z,
                                       double vx,
                                       double vy,
                                       double vz) const
{
    const double speed = std::sqrt(vx * vx + vy * vy + vz * vz);
    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z) ||
        !std::isfinite(vx) || !std::isfinite(vy) || !std::isfinite(vz) ||
        speed > m_mdaMaxPlausibleSpeed)
    {
        ++m_mdaKinematicRejects;
        NS_LOG_WARN("MDA-KIN-REJECT addr=" << sender << " speed=" << speed
                    << " reason=NonFiniteOrSpeedBound");
        return false;
    }

    auto it = m_kinematics.find(sender);
    if (it != m_kinematics.end())
    {
        const Time dt = Simulator::Now() - it->second.timestamp;
        if (dt.IsStrictlyPositive())
        {
            const double oldSpeed = std::sqrt(it->second.vx * it->second.vx +
                                              it->second.vy * it->second.vy +
                                              it->second.vz * it->second.vz);
            const double accel = std::abs(speed - oldSpeed) / dt.GetSeconds();
            if (accel > m_mdaMaxPlausibleAcceleration)
            {
                ++m_mdaKinematicRejects;
                NS_LOG_WARN("MDA-KIN-REJECT addr=" << sender << " accel=" << accel
                            << " reason=AccelerationBound");
                return false;
            }

            const double dx = x - it->second.x;
            const double dy = y - it->second.y;
            const double dz = z - it->second.z;
            const double displacement = std::sqrt(dx * dx + dy * dy + dz * dz);
            const double maxDisplacement = (std::max(speed, oldSpeed) +
                                            m_mdaMaxPlausibleAcceleration * dt.GetSeconds()) *
                                           dt.GetSeconds();
            if (displacement > maxDisplacement + m_maxRange)
            {
                ++m_mdaKinematicRejects;
                NS_LOG_WARN("MDA-KIN-REJECT addr=" << sender << " displacement=" << displacement
                            << " max=" << maxDisplacement << " reason=PositionJump");
                return false;
            }
        }
    }

    return true;
}

bool
RoutingProtocol::MdaSelectRrepRelay(Ipv4Address source,
                                    uint32_t floodingId,
                                    Ipv4Address& selectedNeighbor)
{
    if (!m_enableMobilityFilterAodv || floodingId == 0)
    {
        return false;
    }

    auto seenIt = m_mdaSeenTable.find({source, floodingId});
    if (seenIt == m_mdaSeenTable.end())
    {
        return false;
    }

    struct Candidate
    {
        Ipv4Address addr;
        int directionRank;
        double speed;
    };
    std::vector<Candidate> candidates;
    Ptr<Node> self = m_ipv4 ? m_ipv4->GetObject<Node>() : nullptr;
    Ptr<MobilityModel> selfMob = self ? self->GetObject<MobilityModel>() : nullptr;
    if (!selfMob)
    {
        return false;
    }
    const Vector selfPos = selfMob->GetPosition();

    for (Ipv4Address neighbor : seenIt->second)
    {
        RoutingTableEntry rt;
        if (!m_routingTable.LookupRoute(neighbor, rt) || rt.GetFlag() != VALID || rt.GetHop() != 1)
        {
            continue;
        }

        auto kinIt = m_kinematics.find(neighbor);
        if (kinIt == m_kinematics.end() ||
            Simulator::Now() - kinIt->second.timestamp > m_kinematicStaleThreshold)
        {
            continue;
        }

        const CrispKinematics& kin = kinIt->second;
        const double speed = std::sqrt(kin.vx * kin.vx + kin.vy * kin.vy + kin.vz * kin.vz);
        int directionRank = 1; // constant/unknown
        if (kin.hasPrevious)
        {
            const double oldDx = kin.prevX - selfPos.x;
            const double oldDy = kin.prevY - selfPos.y;
            const double oldDz = kin.prevZ - selfPos.z;
            const double newDx = kin.x - selfPos.x;
            const double newDy = kin.y - selfPos.y;
            const double newDz = kin.z - selfPos.z;
            const double oldDist = std::sqrt(oldDx * oldDx + oldDy * oldDy + oldDz * oldDz);
            const double newDist = std::sqrt(newDx * newDx + newDy * newDy + newDz * newDz);
            if (newDist < oldDist - 1.0)
            {
                directionRank = 0; // converging
            }
            else if (newDist > oldDist + 1.0)
            {
                directionRank = 2; // diverging
            }
        }
        candidates.push_back({neighbor, directionRank, speed});
    }

    if (candidates.empty())
    {
        return false;
    }

    std::sort(candidates.begin(), candidates.end(), [](const Candidate& a, const Candidate& b) {
        if (a.directionRank != b.directionRank)
        {
            return a.directionRank < b.directionRank;
        }
        if (std::abs(a.speed - b.speed) > 1e-6)
        {
            return a.speed < b.speed;
        }
        return a.addr < b.addr;
    });

    selectedNeighbor = candidates.front().addr;
    ++m_mdaRelaySelections;
    m_mdaRelaySelectionsByNeighbor[selectedNeighbor]++;
    if (MdaIsKnownColluder(selectedNeighbor))
    {
        ++m_mdaMaliciousRelaySelections;
        NS_LOG_WARN("MDA-RELAY-COLLUDER selected=" << selectedNeighbor << " source=" << source
                    << " floodingId=" << floodingId);
    }
    return true;
}

void
RoutingProtocol::MdaNoteDataRouteGateway(Ipv4Address gateway)
{
    ++m_mdaDataRouteDecisions;
    if (IsCrispMalicious(gateway))
    {
        ++m_mdaDataRoutesViaConfirmedMalicious;
    }
}

bool
RoutingProtocol::MdaIsKnownColluder(Ipv4Address addr) const
{
    return m_colluders.count(addr) != 0;
}

void
RoutingProtocol::DoInitialize()
{
    NS_LOG_FUNCTION(this);

    NS_ABORT_MSG_IF(m_ttlStart > m_netDiameter,
                    "AODV: configuration error, TtlStart ("
                        << m_ttlStart << ") must be less than or equal to NetDiameter ("
                        << m_netDiameter << ").");

    if (m_enableHello)
    {
        m_htimer.SetFunction(&RoutingProtocol::HelloTimerExpire, this);
        uint32_t startTime = m_uniformRandomVariable->GetInteger(0, 100);
        NS_LOG_DEBUG("Starting at time " << startTime << "ms");
        m_htimer.Schedule(MilliSeconds(startTime));
    }

    if (m_enableCrisp)
    {
        m_evalTimer.SetFunction(&RoutingProtocol::EvalTimerExpire, this);
        m_evalTimer.Schedule(m_evalTimerInterval);
    }
    Ipv4RoutingProtocol::DoInitialize();
}

} // namespace aodv
} // namespace ns3
