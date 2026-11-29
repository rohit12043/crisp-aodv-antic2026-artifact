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
#ifndef AODVROUTINGPROTOCOL_H
#define AODVROUTINGPROTOCOL_H

#include "aodv-dpd.h"
#include "aodv-neighbor.h"
#include "aodv-packet.h"
#include "aodv-rqueue.h"
#include "aodv-rtable.h"

#include "ns3/ipv4-interface.h"
#include "ns3/ipv4-l3-protocol.h"
#include "ns3/ipv4-routing-protocol.h"
#include "ns3/node.h"
#include "ns3/output-stream-wrapper.h"
#include "ns3/random-variable-stream.h"
#include "ns3/traced-callback.h"

#include <deque>
#include <map>
#include <string>
#include <set>
#include <tuple>

namespace ns3
{

class WifiMpdu;
enum WifiMacDropReason : uint8_t; // opaque enum declaration

namespace aodv
{
enum class CrispClass : uint8_t {
    Normal      = 0,
    Provisional = 1,
    Probation   = 2,
    Malicious   = 3
};

/**
 * @ingroup aodv
 *
 * @brief AODV routing protocol
 */
class RoutingProtocol : public Ipv4RoutingProtocol
{
    friend struct CrispEpochRekeyTest;
    friend struct CrispSoftDisconnectTest;

  public:
    /**
     * @brief Get the type ID.
     * @return the object TypeId
     */
    static TypeId GetTypeId();
    static const uint32_t AODV_PORT;

    /** Structured, additive event trace for protocol visualization. */
    typedef void (*DemoEventCallback)(std::string event,
                                      Ipv4Address actor,
                                      Ipv4Address peer,
                                      Ipv4Address destination,
                                      uint64_t packetUid,
                                      uint32_t value);

    /// constructor
    RoutingProtocol();
    ~RoutingProtocol() override;
    void DoDispose() override;

    // Inherited from Ipv4RoutingProtocol
    Ptr<Ipv4Route> RouteOutput(Ptr<Packet> p,
                               const Ipv4Header& header,
                               Ptr<NetDevice> oif,
                               Socket::SocketErrno& sockerr) override;
    bool RouteInput(Ptr<const Packet> p,
                    const Ipv4Header& header,
                    Ptr<const NetDevice> idev,
                    const UnicastForwardCallback& ucb,
                    const MulticastForwardCallback& mcb,
                    const LocalDeliverCallback& lcb,
                    const ErrorCallback& ecb) override;
    void NotifyInterfaceUp(uint32_t interface) override;
    void NotifyInterfaceDown(uint32_t interface) override;
    void NotifyAddAddress(uint32_t interface, Ipv4InterfaceAddress address) override;
    void NotifyRemoveAddress(uint32_t interface, Ipv4InterfaceAddress address) override;
    void SetIpv4(Ptr<Ipv4> ipv4) override;
    void PrintRoutingTable(Ptr<OutputStreamWrapper> stream,
                           Time::Unit unit = Time::S) const override;

    // Handle protocol parameters
    /**
     * Get maximum queue time
     * @returns the maximum queue time
     */
    Time GetMaxQueueTime() const
    {
        return m_maxQueueTime;
    }

    /**
     * Set the maximum queue time
     * @param t the maximum queue time
     */
    void SetMaxQueueTime(Time t);

    /**
     * Get the maximum queue length
     * @returns the maximum queue length
     */
    uint32_t GetMaxQueueLen() const
    {
        return m_maxQueueLen;
    }

    /**
     * Set the maximum queue length
     * @param len the maximum queue length
     */
    void SetMaxQueueLen(uint32_t len);

    /**
     * Get destination only flag
     * @returns the destination only flag
     */
    bool GetDestinationOnlyFlag() const
    {
        return m_destinationOnly;
    }

    /**
     * Set destination only flag
     * @param f the destination only flag
     */
    void SetDestinationOnlyFlag(bool f)
    {
        m_destinationOnly = f;
    }

    /**
     * Get gratuitous reply flag
     * @returns the gratuitous reply flag
     */
    bool GetGratuitousReplyFlag() const
    {
        return m_gratuitousReply;
    }

    /**
     * Set gratuitous reply flag
     * @param f the gratuitous reply flag
     */
    void SetGratuitousReplyFlag(bool f)
    {
        m_gratuitousReply = f;
    }

    /**
     * Set hello enable
     * @param f the hello enable flag
     */
    void SetHelloEnable(bool f)
    {
        m_enableHello = f;
    }

    /**
     * Get hello enable flag
     * @returns the enable hello flag
     */
    bool GetHelloEnable() const
    {
        return m_enableHello;
    }

    /**
     * Set broadcast enable flag
     * @param f enable broadcast flag
     */
    void SetBroadcastEnable(bool f)
    {
        m_enableBroadcast = f;
    }

    /**
     * Get broadcast enable flag
     * @returns the broadcast enable flag
     */
    bool GetBroadcastEnable() const
    {
        return m_enableBroadcast;
    }

    /**
     * Assign a fixed random variable stream number to the random variables
     * used by this model.  Return the number of streams (possibly zero) that
     * have been assigned.
     *
     * @param stream first stream index to use
     * @return the number of stream indices assigned by this model
     */
    int64_t AssignStreams(int64_t stream);

    /**
     * Add colluding address for blackhole behavior.
     *
     * @param addr the colluder IP address
     */
    void AddColluder(Ipv4Address addr);

    /**
     * Get number of data packets dropped by attack behavior.
     *
     * @return dropped packet count
     */
    uint64_t GetAttackDroppedPackets() const;

    /**
     * Get number of forged RREPs generated by attack behavior.
     *
     * @return forged RREP count
     */
    uint64_t GetAttackForgedReplies() const;

    /**
     * Get number of CRISP confirmations.
     *
     * @return confirmed malicious count
     */
    uint64_t GetCrispConfirmedCount() const;
    /**
     * @brief Get the number of route flaps
     * @return Number of route flaps
     */
    uint64_t GetRouteFlaps() const;

    /**
     * @brief Get the number of RREPs dropped due to OFA auth-tag verification failure.
     * @return the auth-failure count
     */
    uint64_t GetCrispAuthFailures() const;

    uint64_t GetMdaDataRoutesViaConfirmedMalicious() const;
    uint64_t GetMdaDataRouteDecisions() const;
    uint64_t GetMdaMaliciousRelaySelections() const;
    uint64_t GetMdaRelaySelections() const;
    uint64_t GetMdaKinematicRejects() const;
    uint64_t GetMdaRreqSuppressedBySpeed() const;
    std::map<Ipv4Address, uint64_t> GetMdaRelaySelectionCounts() const;
    void AddDiagnosticColluder(Ipv4Address addr);

    /**
     * @brief Phase-2 Objective Freshness Authority: build this node's private
     * one-way hash chain and publish its anchor (read-only for observers).
     * Called once during pre-flight setup; the seed is never exposed.
     */
    void CrispInitChain();

    /**
     * @brief Phase-2 Objective Freshness Authority: rekey this node's hash
     * chain. Regenerates the 32-byte seed, rebuilds the chain from scratch,
     * increments m_crispEpoch, and publishes a new anchor keyed by (self, epoch).
     */
    void CrispRekey();

    /**
     * @brief Import anchors from the trusted pre-flight registry into this
     * node's local cache. Runtime verification uses the local cache; the static
     * registry only models mission provisioning in the simulator.
     */
    void CrispInstallKnownAnchors();

    /**
     * @brief Cache a distributed anchor advertisement for a destination epoch.
     * @param dst the destination/owner of the hash chain
     * @param epoch the advertised epoch
     * @param anchor the public hN anchor for that epoch
     */
    void CrispCacheAnchor(Ipv4Address dst, uint16_t epoch, uint64_t anchor);

    /**
     * @brief Update the verified-tag cache (m_crispKnown, m_crispLastTag) after
     * a successful OFA verification. Only upgrades m_crispKnown (never downgrades
     * to an older epoch or lower seqno within the same epoch).
     * @param dst the destination whose tag was verified
     * @param seq the sequence number that was verified
     * @param tag the authenticator that was verified
     * @param epoch the epoch that was verified
     */
    void CrispUpdateVerified(Ipv4Address dst, uint32_t seq, uint64_t tag, uint16_t epoch);

    /**
     * @brief Phase-2 Objective Freshness Authority: compute the authenticator
     * to stamp on a RREP for (dst, seq). The destination reveals its own chain
     * element; an intermediate node forwards the last verified element.
     * @param dst the RREP destination address
     * @param seq in/out: advertised sequence number; reset to 0 if rekey occurs
     * @param outEpoch output: the hash-chain epoch used for this tag
     * @return the 64-bit authenticator
     */
    uint64_t CrispComputeAuthTag(Ipv4Address dst, uint32_t& seq, uint16_t& outEpoch);

    /** DBG-INSTRUMENTATION (temporary) */
    struct DbgCounters {
        uint64_t checkStage1Calls;
        uint64_t check1HopInvA;
        uint64_t check1HopInvB;
        uint64_t check1SeqDecrement;
        uint64_t check1SeqJump;
        uint64_t check1TokenFail;
        uint64_t check1Pass;
        uint64_t recordObsCalls;
        uint64_t recordObsHardViol;
        uint64_t recordObsAnomaly;
        // SeqDecrement breakdown: was the baseline first set by a high-seq (forged) sender?
        uint64_t seqDecAgainstHighBaseline;
        uint64_t seqDecAgainstLowBaseline;
        uint64_t postPromotionDriftPoisonCount; ///< Number of times post-promotion drift caused a different node's RREP to hard-violate
        uint64_t quorumPromotions;
        uint64_t decayedQuorumPromotions;
        uint64_t postPromotionJumpImmediate;
        uint64_t postPromotionJumpSuspicious;
    };
    // Threshold separating forged seqs (+1000 above any known seq) from legitimate ones
    static constexpr uint32_t DBG_HIGH_SEQ_THRESHOLD = 500;

    DbgCounters GetDbgCounters() const {
        return {m_dbgCheckStage1Calls, m_dbgCheck1HopInvA, m_dbgCheck1HopInvB,
                m_dbgCheck1SeqDecrement, m_dbgCheck1SeqJump, m_dbgCheck1TokenFail,
                m_dbgCheck1Pass, m_dbgRecordObsCalls, m_dbgRecordObsHardViol,
                m_dbgRecordObsAnomaly,
                m_dbgSeqDecAgainstHighBaseline, m_dbgSeqDecAgainstLowBaseline,
                m_dbgPostPromotionDriftPoisonCount,
                m_dbgQuorumPromotions,
                m_dbgDecayedQuorumPromotions,
                m_dbgPostPromotionJumpImmediate,
                m_dbgPostPromotionJumpSuspicious};
    }

    // Per-destination record of who first set m_lastKnownSeq[dst] and at what value.
    // Key = dst IP, Value = {setterIp, seqValue}.
    struct DbgFirstSeqEntry { Ipv4Address setterIp; uint32_t seqValue; };
    std::map<Ipv4Address, DbgFirstSeqEntry> GetDbgFirstSeqMap() const {
        return m_dbgFirstSeqSetterMap;
    }

    // Per-destination record of post-promotion sequence jumps: dst -> vector<{updatedSeq, updaterIp}>
    struct DbgSeqUpdateEntry { uint32_t seqValue; Ipv4Address updaterIp; };
    std::map<Ipv4Address, std::vector<DbgSeqUpdateEntry>> GetDbgPostPromotionJumpsMap() const {
        return m_dbgPostPromotionJumps;
    }

    uint32_t GetPendingGroupsCount() const {
        uint32_t count = 0;
        for (const auto& pair : m_pendingSeqBaseline) {
            count += pair.second.size();
        }
        return count;
    }

    std::map<Ipv4Address, uint32_t> GetDbgHardViolationsMap() const {
        return m_dbgHardViolationsPerNeighbor;
    }

    std::map<Ipv4Address, std::vector<std::pair<uint32_t, uint32_t>>> GetDbgMaliciousTransitions() const {
        return m_dbgMaliciousTransitions;
    }

    uint64_t GetDbgDownwardCorrections() const {
        return m_dbgDownwardCorrections;
    }

    /**
     * @brief Invalidate all routes using a specific next hop (used by TBMR baseline approximation)
     * @param neighbor The next hop neighbor to invalidate
     */
    void InvalidateNeighborRoutes(Ipv4Address neighbor);

    /**
     * Return all neighbors confirmed malicious by this node.
     *
     * @return confirmed malicious neighbor set
     */
    std::set<Ipv4Address> GetCrispConfirmedNeighbors() const;

  protected:
    void DoInitialize() override;

  private:
    /**
     * Notify that an MPDU was dropped.
     *
     * @param reason the reason why the MPDU was dropped
     * @param mpdu the dropped MPDU
     */
    void NotifyTxError(WifiMacDropReason reason, Ptr<const WifiMpdu> mpdu);

    // Protocol parameters.
    uint32_t m_rreqRetries; ///< Maximum number of retransmissions of RREQ with TTL = NetDiameter to
                            ///< discover a route
    uint16_t m_ttlStart;    ///< Initial TTL value for RREQ.
    uint16_t m_ttlIncrement; ///< TTL increment for each attempt using the expanding ring search for
                             ///< RREQ dissemination.
    uint16_t m_ttlThreshold; ///< Maximum TTL value for expanding ring search, TTL = NetDiameter is
                             ///< used beyond this value.
    uint16_t m_timeoutBuffer;  ///< Provide a buffer for the timeout.
    uint16_t m_rreqRateLimit;  ///< Maximum number of RREQ per second.
    uint16_t m_rerrRateLimit;  ///< Maximum number of REER per second.
    Time m_activeRouteTimeout; ///< Period of time during which the route is considered to be valid.
    uint32_t m_netDiameter; ///< Net diameter measures the maximum possible number of hops between
                            ///< two nodes in the network
    /**
     * NodeTraversalTime is a conservative estimate of the average one hop traversal time for
     * packets and should include queuing delays, interrupt processing times and transfer times.
     */
    Time m_nodeTraversalTime;
    Time m_netTraversalTime;  ///< Estimate of the average net traversal time.
    Time m_pathDiscoveryTime; ///< Estimate of maximum time needed to find route in network.
    Time m_myRouteTimeout;    ///< Value of lifetime field in RREP generating by this node.
    /**
     * Every HelloInterval the node checks whether it has sent a broadcast  within the last
     * HelloInterval. If it has not, it MAY broadcast a  Hello message
     */
    Time m_helloInterval;
    uint32_t m_allowedHelloLoss; ///< Number of hello messages which may be loss for valid link
    /**
     * DeletePeriod is intended to provide an upper bound on the time for which an upstream node A
     * can have a neighbor B as an active next hop for destination D, while B has invalidated the
     * route to D.
     */
    Time m_deletePeriod;
    Time m_nextHopWait;      ///< Period of our waiting for the neighbour's RREP_ACK
    Time m_blackListTimeout; ///< Time for which the node is put into the blacklist
    uint32_t m_maxQueueLen;  ///< The maximum number of packets that we allow a routing protocol to
                             ///< buffer.
    Time m_maxQueueTime;     ///< The maximum period of time that a routing protocol is allowed to
                             ///< buffer a packet for.
    bool m_destinationOnly;  ///< Indicates only the destination may respond to this RREQ.
    bool m_gratuitousReply;  ///< Indicates whether a gratuitous RREP should be unicast to the node
                             ///< originated route discovery.
    bool m_enableHello;      ///< Indicates whether a hello messages enable
    bool m_enableBroadcast;  ///< Indicates whether a a broadcast data packets forwarding enable

    /// IP protocol
    Ptr<Ipv4> m_ipv4;
    /// Raw unicast socket per each IP interface, map socket -> iface address (IP + mask)
    std::map<Ptr<Socket>, Ipv4InterfaceAddress> m_socketAddresses;
    /// Raw subnet directed broadcast socket per each IP interface, map socket -> iface address (IP
    /// + mask)
    std::map<Ptr<Socket>, Ipv4InterfaceAddress> m_socketSubnetBroadcastAddresses;
    /// Loopback device used to defer RREQ until packet will be fully formed
    Ptr<NetDevice> m_lo;

    /// Routing table
    RoutingTable m_routingTable;
    /// A "drop-front" queue used by the routing layer to buffer packets to which it does not have a
    /// route.
    RequestQueue m_queue;
    /// Broadcast ID
    uint32_t m_requestId;
    /// Request sequence number
    uint32_t m_seqNo;
    /// Handle duplicated RREQ
    IdCache m_rreqIdCache;
    /// Handle duplicated broadcast/multicast packets
    DuplicatePacketDetection m_dpd;
    /// Handle neighbors
    Neighbors m_nb;
    /// Number of RREQs used for RREQ rate control
    uint16_t m_rreqCount;
    /// Number of RERRs used for RERR rate control
    uint16_t m_rerrCount;

  private:
    /// Start protocol operation
    void Start();
    /**
     * Queue packet and send route request
     *
     * @param p the packet to route
     * @param header the IP header
     * @param ucb the UnicastForwardCallback function
     * @param ecb the ErrorCallback function
     */
    void DeferredRouteOutput(Ptr<const Packet> p,
                             const Ipv4Header& header,
                             UnicastForwardCallback ucb,
                             ErrorCallback ecb);
    /**
     * If route exists and is valid, forward packet.
     *
     * @param p the packet to route
     * @param header the IP header
     * @param ucb the UnicastForwardCallback function
     * @param ecb the ErrorCallback function
     * @returns true if forwarded
     */
    bool Forwarding(Ptr<const Packet> p,
                    const Ipv4Header& header,
                    UnicastForwardCallback ucb,
                    ErrorCallback ecb);
    /**
     * Repeated attempts by a source node at route discovery for a single destination
     * use the expanding ring search technique.
     * @param dst the destination IP address
     */
    void ScheduleRreqRetry(Ipv4Address dst);
    /**
     * Set lifetime field in routing table entry to the maximum of existing lifetime and lt, if the
     * entry exists
     * @param addr destination address
     * @param lt proposed time for lifetime field in routing table entry for destination with
     * address addr.
     * @return true if route to destination address addr exist
     */
    bool UpdateRouteLifeTime(Ipv4Address addr, Time lt);
    /**
     * Update neighbor record.
     * @param receiver is supposed to be my interface
     * @param sender is supposed to be IP address of my neighbor.
     */
    void UpdateRouteToNeighbor(Ipv4Address sender, Ipv4Address receiver);
    /**
     * Test whether the provided address is assigned to an interface on this node
     * @param src the source IP address
     * @returns true if the IP address is the node's IP address
     */
    bool IsMyOwnAddress(Ipv4Address src);
    /**
     * Find unicast socket with local interface address iface
     *
     * @param iface the interface
     * @returns the socket associated with the interface
     */
    Ptr<Socket> FindSocketWithInterfaceAddress(Ipv4InterfaceAddress iface) const;
    /**
     * Find subnet directed broadcast socket with local interface address iface
     *
     * @param iface the interface
     * @returns the socket associated with the interface
     */
    Ptr<Socket> FindSubnetBroadcastSocketWithInterfaceAddress(Ipv4InterfaceAddress iface) const;
    /**
     * Process hello message
     *
     * @param rrepHeader RREP message header
     * @param receiverIfaceAddr receiver interface IP address
     */
    void ProcessHello(const RrepHeader& rrepHeader, Ipv4Address receiverIfaceAddr, Ipv4Address src);
    /**
     * Create loopback route for given header
     *
     * @param header the IP header
     * @param oif the output interface net device
     * @returns the route
     */
    Ptr<Ipv4Route> LoopbackRoute(const Ipv4Header& header, Ptr<NetDevice> oif) const;

    /**
     * @name Receive control packets
     * @{
     */
    /**
     * Receive and process control packet
     * @param socket input socket
     */
    void RecvAodv(Ptr<Socket> socket);
    /**
     * Receive RREQ
     * @param p packet
     * @param receiver receiver address
     * @param src sender address
     */
    void RecvRequest(Ptr<Packet> p, Ipv4Address receiver, Ipv4Address src);
    /**
     * Receive RREP
     * @param p packet
     * @param my destination address
     * @param src sender address
     */
    void RecvReply(Ptr<Packet> p, Ipv4Address my, Ipv4Address src);
    /**
     * Receive RREP_ACK
     * @param neighbor neighbor address
     */
    void RecvReplyAck(Ipv4Address neighbor);
    /**
     * Receive RERR
     * @param p packet
     * @param src sender address
     */
    /// Receive  from node with address src
    void RecvError(Ptr<Packet> p, Ipv4Address src);
    /** @} */

    /**
     * @name Send
     * @{
     */
    /** Forward packet from route request queue
     * @param dst destination address
     * @param route route to use
     */
    void SendPacketFromQueue(Ipv4Address dst, Ptr<Ipv4Route> route);
    /// Send hello
    void SendHello();
    /** Send RREQ
     * @param dst destination address
     */
    void SendRequest(Ipv4Address dst);
    /** Send RREP
     * @param rreqHeader route request header
     * @param toOrigin routing table entry to originator
     */
    void SendReply(const RreqHeader& rreqHeader, const RoutingTableEntry& toOrigin);
    /** Send RREP by intermediate node
     * @param toDst routing table entry to destination
     * @param toOrigin routing table entry to originator
     * @param gratRep indicates whether a gratuitous RREP should be unicast to destination
     */
    void SendReplyByIntermediateNode(RoutingTableEntry& toDst,
                                     RoutingTableEntry& toOrigin,
                                     uint32_t floodingId,
                                     bool gratRep);
    /** Send RREP_ACK
     * @param neighbor neighbor address
     */
    void SendReplyAck(Ipv4Address neighbor);
    /** Initiate RERR
     * @param nextHop next hop address
     */
    void SendRerrWhenBreaksLinkToNextHop(Ipv4Address nextHop);
    /** Forward RERR
     * @param packet packet
     * @param precursors list of addresses of the visited nodes
     */
    void SendRerrMessage(Ptr<Packet> packet, std::vector<Ipv4Address> precursors);
    /**
     * Send RERR message when no route to forward input packet. Unicast if there is reverse route to
     * originating node, broadcast otherwise.
     * @param dst destination node IP address
     * @param dstSeqNo destination node sequence number
     * @param origin originating node IP address
     */
    void SendRerrWhenNoRouteToForward(Ipv4Address dst, uint32_t dstSeqNo, Ipv4Address origin);
    /** @} */

    /**
     * Send packet to destination socket
     * @param socket destination node socket
     * @param packet packet to send
     * @param destination destination node IP address
     */
    void SendTo(Ptr<Socket> socket, Ptr<Packet> packet, Ipv4Address destination);

    /// Hello timer
    Timer m_htimer;
    /// Schedule next send of hello message
    void HelloTimerExpire();
    /// RREQ rate limit timer
    Timer m_rreqRateLimitTimer;
    /// Reset RREQ count and schedule RREQ rate limit timer with delay 1 sec.
    void RreqRateLimitTimerExpire();
    /// RERR rate limit timer
    Timer m_rerrRateLimitTimer;
    /// Reset RERR count and schedule RERR rate limit timer with delay 1 sec.
    void RerrRateLimitTimerExpire();
    /// Map IP address + RREQ timer.
    std::map<Ipv4Address, Timer> m_addressReqTimer;
    /**
     * Handle route discovery process
     * @param dst the destination IP address
     */
    void RouteRequestTimerExpire(Ipv4Address dst);
    /**
     * Mark link to neighbor node as unidirectional for blacklistTimeout
     *
     * @param neighbor the IP address of the neighbor node
     * @param blacklistTimeout the black list timeout time
     */
    void AckTimerExpire(Ipv4Address neighbor, Time blacklistTimeout);

    /**
     * Evaluate RREP optimism and refresh suspect set.
     */
    void EvaluateSuspects();

    /**
     * Confirm malicious neighbor and isolate routes.
     *
     * @param neighbor malicious neighbor
     */
    void ConfirmMalicious(Ipv4Address neighbor);

    /**
     * Compute predicted link lifetime (seconds) to a neighbor.
     *
     * @param neighbor neighbor IP
     * @return predicted lifetime in seconds
     */
    double ComputeLinkLifetime(Ipv4Address neighbor) const;
    /**
     * @brief Compute composite CRISP score for a candidate next hop.
     *
     * S(n) = alpha * w_trust(n) + (1 - alpha) * w_link(n), per spec Stage 3.
     *
     * @param addr Candidate next-hop address.
     * @return Composite score in [0, 1].
     */
    double ComputeScore(Ipv4Address addr) const;
    /**
     * @brief Periodic Stage 3 route maintenance: scan active routes and
     *        invalidate those whose next-hop composite score has been
     *        below S_floor for k consecutive T_eval intervals.
     */
    void EvalTimerExpire();

    /**
     * Decide whether RREP appears anomalously optimistic.
     *
     * @param sender sender address
     * @param rrepHeader RREP header
     * @return true if anomalous
     */
    bool IsRrepAnomalous(Ipv4Address sender, const RrepHeader& rrepHeader);

    /**
     * Record one suspect-scoring observation for a neighbor.
     *
     * @param neighbor observed previous-hop neighbor
     * @param reason short anomaly reason for debug output
     * @param anomalous whether this observation is anomalous
     */
    void IncrementSuspectScore(Ipv4Address neighbor, const char* reason, bool anomalous = true);

    /**
     * Resolve a node from an IPv4 address.
     *
     * @param address node address
     * @return node pointer or null
     */
    Ptr<Node> FindNodeByAddress(Ipv4Address address) const;

    /**
     * Return whether address is confirmed malicious.
     *
     * @param addr neighbor IP
     * @return true if confirmed malicious
     */
    bool IsCrispMalicious(Ipv4Address addr) const;

    /**
     * Return whether address is currently on probation.
     *
     * @param addr neighbor IP
     * @return true if on probation
     */
    bool IsCrispProbation(Ipv4Address addr) const;

    /**
     * Compare two routes to decide if the new one is better based on trust and predicted link lifetime.
     *
     * @param newNextHop next hop of new route
     * @param oldNextHop next hop of existing route
     * @param newHopCount hop count of new route
     * @param oldHopCount hop count of existing route
     * @return true if new route is better
     */
    bool IsBetterRoute(Ipv4Address newNextHop, Ipv4Address oldNextHop, uint8_t newHopCount, uint8_t oldHopCount) const;

    void MdaRecordSeenRreq(Ipv4Address source, uint32_t floodingId, Ipv4Address neighbor);
    double MdaComputeAdaptiveSpeedThreshold() const;
    double MdaGetSelfSpeed() const;
    bool MdaValidateKinematics(Ipv4Address sender,
                               double x,
                               double y,
                               double z,
                               double vx,
                               double vy,
                               double vz) const;
    bool MdaSelectRrepRelay(Ipv4Address source,
                            uint32_t floodingId,
                            Ipv4Address& selectedNeighbor);
    void MdaNoteDataRouteGateway(Ipv4Address gateway);
    bool MdaIsKnownColluder(Ipv4Address addr) const;

    struct ReputationObservation {
        Ipv4Address previousHop;   // link-layer transmitter
        Ipv4Address destination;   // advertised route destination
        uint32_t advertisedSeq;
        uint8_t hopCount;
        bool hardViolation;        // true = immediate Malicious transition
        bool anomalyFlag;          // true = Hop Invariant B triggered
        bool isSeqDecrement{false}; // true = hardViolation was a sequence decrement (Section 14)
        bool isAuthFailure{false};  // true = hardViolation was an OFA auth-tag failure (Phase 2)
        Time timestamp;
    };

    /**
     * @brief Stage 1 invariant filter
     * @return true if packet passes, false if it should be dropped
     */
    bool CheckStage1(Ipv4Address prev, Ipv4Address dst, uint32_t seq, uint8_t hop, ReputationObservation& obs);

    /**
     * @brief Phase-2 Objective Freshness Authority: verify a claimed chain
     * element for (dst, seq).
     *
     * A packet is authentic iff it satisfies chain continuity from this
     * observer's trusted pair (sKnown, hKnown): hash^(seq - sKnown)(hClaim) ==
     * hKnown. As a robust fallback for legitimate AODV route refreshes / multi-
     * path forwarding where the cached trusted pair may lag, the element is also
     * accepted if it is a genuinely valid chain value for seq: hash^seq(hClaim)
     * == published anchor. An attacker that does NOT hold the destination's
     * private seed can satisfy neither condition (the chain is one-way), so
     * forgeries are always rejected; only genuine elements pass.
     * @param dst the RREP destination address
     * @param sClaim the advertised destination sequence number
     * @param r the claimed authenticator from the packet
     * @return true if the element is authentic
     */
    bool CrispVerifyTag(Ipv4Address dst, uint32_t sClaim, uint16_t epoch, uint64_t r) const;

    /**
     * @brief Phase-2 Objective Freshness Authority: get this node's own address.
     * @return the node's non-loopback IPv4 address
     */
    Ipv4Address CrispSelfIp() const;

    /**
     * @brief Refill token bucket for neighbor
     */
    void UpdateTokenBucket(Ipv4Address prev);

    /**
     * @brief Stage 2 record observation
     */
    void RecordObservation(const ReputationObservation& obs);

    /**
     * @brief Stage 2 window evaluation boundary
     */
    void EvalWindowBoundary();

    /**
     * @brief Apply a class transition to a neighbor (Stage 2)
     */
    void ApplyClassTransition(Ipv4Address addr, CrispClass newClass);

    /**
     * @brief Get trust class for a neighbor
     */
    CrispClass GetNeighborClass(Ipv4Address addr) const;

    /**
     * @brief Get Phi_X for a neighbor
     */
    double GetPhiX(Ipv4Address addr) const;

    /**
     * @brief Observability-only helper: return this node's own primary IPv4 address.
     *
     * @internal This is diagnostic-only (CRISP-TRACE instrumentation, Part 7). It does not
     * affect any protocol state or behavior. Returns 0.0.0.0 if unavailable.
     */
    Ipv4Address CrispGetSelfIp() const;

    /**
     * @brief Observability-only helper: emit the current baseline table (m_lastKnownSeq) for
     * this observer via CRISP-TRACE | EVENT=BASELINE_TABLE.
     *
     * @internal Diagnostic-only. Does not modify any protocol state. Invoke from a
     * debugger or from an existing negligible-impact call site; no periodic scheduler is
     * introduced by this instrumentation.
     */
    void CrispDumpBaselineTable() const;

    /**
     * @brief Observability-only helper: emit the current sliding-window state
     * (m_intervalA, m_intervalT, m_windowHistory) for a neighbor via
     * CRISP-TRACE | EVENT=WINDOW_DUMP.
     *
     * @internal Diagnostic-only. Does not modify any protocol state and does not
     * schedule simulator events. Invoke from a debugger or an existing
     * negligible-impact call site.
     *
     * @param addr neighbor IP whose window to dump.
     */
    void CrispDumpWindow(Ipv4Address addr) const;

    /**
     * @brief Observability-only helper: emit the per-neighbor reputation state
     * (class, Phi_X, provisional count, quarantine expiry) for a neighbor via
     * CRISP-TRACE | EVENT=NEIGHBOR_DUMP.
     *
     * @internal Diagnostic-only. Does not modify any protocol state and does not
     * schedule simulator events.
     *
     * @param addr neighbor IP whose state to dump.
     */
    void CrispDumpNeighborState(Ipv4Address addr) const;

    /**
     * @brief Check if a neighbor is eligible to corroborate baselines/jumps (Section 12)
     */
    bool IsCorroboratorEligible(Ipv4Address addr) const;

    /// Provides uniform random variables.
    Ptr<UniformRandomVariable> m_uniformRandomVariable;
    /// Keep track of the last bcast time
    Time m_lastBcastTime;

    struct RrepRateEntry
    {
        uint32_t count;   ///< Number of RREPs observed in current window
        Time windowStart; ///< Beginning of the current observation window
    };

    bool m_enableCrisp;              ///< Enable CRISP defense
    bool m_enableMobilityFilterAodv{false}; ///< Enable MDA-AODV-style mobility filtering.
    bool m_crispAuthEnabled{true};   ///< Phase-2 Objective Freshness Authority (hash chain) active
    uint32_t m_crispChainLen{10000}; ///< hash-chain length N (pre-flight, per node)
    std::vector<uint8_t> m_crispSeed; ///< PRIVATE per-node 32-byte seed; NEVER shared or derived from IP
    std::vector<uint64_t> m_crispChain; ///< this node's one-way chain h0..hN (SEAD-style)
    uint16_t m_crispEpoch{0}; ///< current hash-chain epoch (0 = no local chain yet; first boot/rekey publishes epoch 1)
    std::map<std::pair<Ipv4Address, uint16_t>, uint64_t> m_crispAnchorCache; ///< local cache of distributed/pre-flight (dst, epoch) anchors
    std::map<Ipv4Address, std::pair<uint64_t, uint16_t>> m_crispLastTag; ///< dst -> (last verified auth tag, epoch) for intermediate RREP reuse
    std::map<Ipv4Address, std::tuple<uint32_t, uint64_t, uint16_t>> m_crispKnown; ///< dst -> (trusted seq, trusted tag, epoch)
    uint64_t m_crispAuthFailures{0}; ///< RREPs failing OFA auth verification
    bool m_enableRrepPlausibility;  ///< Enable plausibility filter on incoming RREPs
    double m_suspectThreshold;      ///< Suspicion threshold for RREP anomaly ratio
    uint32_t m_minRrepsForSuspect;  ///< Minimum RREPs before suspect decision
    Time m_minTestDuration;         ///< Minimum predicted link lifetime for preferred route use
    Time m_suspectEvalInterval;     ///< Period between suspect ratio checks
    double m_maxRange;              ///< Radio range estimate used for link lifetime
    uint32_t m_rrepRateThreshold;   ///< Max RREPs allowed per sender within a window
    Time m_rrepRateWindow;          ///< Sliding window for RREP rate filter
    uint32_t m_seqNoHardThreshold;    ///< Stage 1: Theta_hard (max plausible seqno jump)
    uint32_t m_seqCorroborationWindow; ///< Stage 2: Max seqno difference for bootstrap corroboration
    uint32_t m_seqJumpSoftThreshold;  ///< Stage 2b: Max post-promotion jump accepted without corroboration
    double m_seqQuorumWeight;         ///< Stage 2 Revised: Sum of corroborator weights required (initial)
    double m_seqQuorumPhiXCutoff;     ///< Stage 2 Revised: Phi_X threshold above which weight is 0
    double m_seqQuorumDecayRate;      ///< Stage 2 Revised: Weight threshold decay per second (0.025/s)
    double m_seqQuorumMinWeight;      ///< Stage 2 Revised: Floor weight (never fully ungated, >= 0.8)
    double m_hardViolationWeight;     ///< Stage 2 Revised: Anomaly score weight for hard violation (default 8.0)
    uint32_t m_confirmStrikeThreshold; ///< Consecutive windows required for blacklist
    // Stage 1
    double m_tokenBucketRate;
    double m_tokenBucketBurst;
    // Stage 2
    double m_thetaSuspect;
    uint32_t m_thetaSoft;
    uint32_t m_windowIntervalCount;
    Time m_windowIntervalDuration;
    uint32_t m_tMinPackets;
    uint32_t m_pMaxReassoc;
    // Stage 3
    double m_compositeAlpha;
    double m_linkLifetimeTmax;
    Time m_kinematicStaleThreshold;
    Time m_evalTimerInterval;
    double m_sFloor;
    uint32_t m_sFloorK;
    double m_mdaSparseDensityNeighborCount{3.0}; ///< Density scale for adaptive speed threshold.
    double m_mdaMaxPlausibleSpeed{80.0}; ///< Maximum plausible reported UAV speed (m/s).
    double m_mdaMaxPlausibleAcceleration{60.0}; ///< Maximum plausible acceleration from HELLO deltas (m/s^2).

    bool m_isBlackhole;               ///< Enable blackhole behavior for attack simulation
    double m_blackholeDropRate;       ///< Data packet drop probability
    std::set<Ipv4Address> m_colluders; ///< Colluding attacker addresses
    /// When true, attacker sniffs observed valid (seq,tag,epoch) tuples from legitimate
    /// RREPs and replays them in forged replies, bypassing OFA. Behavioral stages must
    /// detect the dropping without an OFA rejection signal.
    bool m_useValidTagReplay{false};
    /// Per-destination: last sniffed (seq, tag, epoch) from a legitimate RREP.
    std::map<Ipv4Address, std::tuple<uint32_t, uint64_t, uint16_t>> m_sniffedValidTags;

    std::map<Ipv4Address, uint32_t> m_rrepCount;        ///< RREPs seen per neighbor
    std::map<Ipv4Address, uint32_t> m_rrepAnomalyCount; ///< Anomalous RREPs per neighbor
    std::map<Ipv4Address, uint8_t> m_rrepAnomalyReasonMask; ///< Per-neighbor anomaly reason mask
    std::map<Ipv4Address, uint32_t> m_suspectStrikeCount; ///< Consecutive suspect windows per neighbor
    std::map<Ipv4Address, bool> m_suspectMap;           ///< Suspect neighbors
    std::map<Ipv4Address, bool> m_confirmedMalicious;   ///< Confirmed malicious neighbors

    std::map<Ipv4Address, CrispClass>  m_crispClass;       ///< Stage 2 trust class per neighbor
    std::map<Ipv4Address, uint8_t>     m_provisionalCount; ///< Stage 2 re-association escalation counter
    std::map<Ipv4Address, Time>        m_quarantineExpiry; ///< Stage 2 quarantine end time
    std::map<Ipv4Address, uint32_t>    m_intervalA;        ///< Stage 2 current-interval anomaly count
    std::map<Ipv4Address, uint32_t>    m_intervalT;        ///< Stage 2 current-interval total count

    std::map<Ipv4Address, double>  m_tokenBucket;    ///< Stage 1 token count per neighbor
    std::map<Ipv4Address, Time>    m_tokenLastRefill; ///< Stage 1 last refill timestamp

    struct CrispKinematics {
        double x, y, z;         ///< Last known position (m)
        double vx, vy, vz;      ///< Last known velocity (m/s)
        double prevX{0.0}, prevY{0.0}, prevZ{0.0}; ///< Previous accepted position (m)
        bool hasPrevious{false}; ///< Previous accepted position availability.
        Time   timestamp;        ///< Time of last kinematic update
        uint8_t subfloorCount;   ///< Stage 3 consecutive sub-floor evaluation count
    };
    std::map<Ipv4Address, CrispKinematics> m_kinematics; ///< Stage 3 per-neighbor kinematics
    std::map<std::pair<Ipv4Address, uint32_t>, std::set<Ipv4Address>> m_mdaSeenTable; ///< MDA Seen Table.
    mutable uint64_t m_mdaKinematicRejects{0};
    mutable uint64_t m_mdaRreqSuppressedBySpeed{0};
    mutable uint64_t m_mdaRelaySelections{0};
    mutable uint64_t m_mdaMaliciousRelaySelections{0};
    mutable std::map<Ipv4Address, uint64_t> m_mdaRelaySelectionsByNeighbor; ///< Selected relay IP counts.
    mutable uint64_t m_mdaDataRouteDecisions{0};
    mutable uint64_t m_mdaDataRoutesViaConfirmedMalicious{0};

    Timer m_evalTimer; ///< Stage 3 periodic route re-evaluation timer
    std::map<Ipv4Address, uint32_t> m_lastKnownDstSeq;  ///< Last destination seqno by dst
    std::map<Ipv4Address, uint32_t> m_lastKnownSeq;     ///< Seqno plausibility tracker by dst

    struct PendingQuorumEntry {
        uint32_t baseSeq;                         ///< Creator's advertised sequence number
        Ipv4Address creator;                      ///< Neighbor IP who created this entry
        std::map<Ipv4Address, uint32_t> reports;  ///< Neighbor IP -> sequence number
        Time firstSeenTime;                       ///< Timestamp of group creation
    };
    std::map<Ipv4Address, std::vector<PendingQuorumEntry>> m_pendingSeqBaseline; ///< Pending sequence number baselines by dst

    /** Section 14: Downward baseline re-correction entry. */
    struct DownwardChallengeEntry {
        uint32_t challengeSeq;            ///< Lower seq value being challenged
        double   cumulativeWeight;        ///< Sum of w_i from distinct eligible reporters
        std::set<Ipv4Address> reporters;  ///< Distinct reporters already counted
    };
    std::map<Ipv4Address, std::vector<DownwardChallengeEntry>> m_pendingDownwardChallenge; ///< Pending downward corrections by dst

    struct HardViolationGroup {
        uint32_t baseSeq;
        std::set<Ipv4Address> reporters;
        std::map<Ipv4Address, bool> scoredSoft; // true if rated but scored 1u due to lack of quorum
        std::map<Ipv4Address, Time> reportTime; // timestamp of reporter's observation
        Time firstSeenTime;
    };
    std::map<Ipv4Address, std::vector<HardViolationGroup>> m_pendingHardViolationSeq; ///< Seq-decrement hard violations by dst

    std::map<Ipv4Address, std::vector<Time>> m_pendingHardViolationHop; ///< Hop Invariant A hard violations by neighbor IP

    /// Sliding-window history: deque of (anomalyCount, totalCount) per eval interval.
    std::map<Ipv4Address, std::deque<std::pair<uint32_t,uint32_t>>> m_windowHistory;

    /// Last eval-cycle index in which each neighbor produced at least one anomaly.
    std::map<Ipv4Address, uint32_t> m_lastAnomalyEvalCycle;

    /// Monotonically incrementing counter, bumped once per EvaluateSuspects() call.
    uint32_t m_evalCycle{0};

    EventId m_suspectCheckTimer;  ///< Suspect evaluation timer
    Time m_lastEvalTime;          ///< Stage 2: last window boundary evaluation timestamp


    uint64_t m_attackDroppedPackets; ///< Attack drop counter
    uint64_t m_attackForgedReplies;  ///< Attack forged-RREP counter
    uint64_t m_routeFlaps; ///< Route flaps counter
    TracedCallback<std::string, Ipv4Address, Ipv4Address, Ipv4Address, uint64_t, uint32_t>
        m_demoEventTrace; ///< Read-only protocol event stream for visualization.

    // Stage 1-3 diagnostic counters
    uint64_t m_dbgCheckStage1Calls{0};
    uint64_t m_dbgCheck1HopInvA{0};
    uint64_t m_dbgCheck1HopInvB{0};
    uint64_t m_dbgCheck1SeqDecrement{0};
    uint64_t m_dbgCheck1SeqJump{0};
    uint64_t m_dbgCheck1TokenFail{0};
    uint64_t m_dbgCheck1Pass{0};
    uint64_t m_dbgRecordObsCalls{0};
    uint64_t m_dbgRecordObsHardViol{0};
    uint64_t m_dbgRecordObsAnomaly{0};
    // SeqDecrement breakdown counters
    uint64_t m_dbgSeqDecAgainstHighBaseline{0}; ///< SeqDecrement where baseline >= DBG_HIGH_SEQ_THRESHOLD
    uint64_t m_dbgSeqDecAgainstLowBaseline{0};  ///< SeqDecrement where baseline < DBG_HIGH_SEQ_THRESHOLD
    // Per-dst first-seq-setter map
    std::map<Ipv4Address, DbgFirstSeqEntry> m_dbgFirstSeqSetterMap;

    uint64_t m_dbgPostPromotionDriftPoisonCount{0}; ///< Counter for post-promotion drift poisoning
    uint64_t m_dbgQuorumPromotions{0};
    uint64_t m_dbgDecayedQuorumPromotions{0}; ///< Promotions via timer-side decayed quorum (floor >= 0.8)
    uint64_t m_dbgPostPromotionJumpImmediate{0};
    uint64_t m_dbgPostPromotionJumpSuspicious{0};
    std::map<Ipv4Address, std::vector<DbgSeqUpdateEntry>> m_dbgPostPromotionJumps; ///< List of post-promotion updates per dst
    std::map<Ipv4Address, uint32_t> m_dbgHardViolationsPerNeighbor; ///< Map to track hard violations per neighbor
    std::map<Ipv4Address, std::vector<std::pair<uint32_t, uint32_t>>> m_dbgMaliciousTransitions; ///< (sumT, sumA) at each Malicious transition per neighbor
    uint64_t m_dbgDownwardCorrections{0}; ///< Section 14: count of downward baseline corrections applied
};

} // namespace aodv
} // namespace ns3

#endif /* AODVROUTINGPROTOCOL_H */
