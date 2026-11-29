#include "ns3/aodv-module.h"
#include "ns3/applications-module.h"
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/propagation-module.h"
#include "ns3/wifi-module.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <set>
#include <vector>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("EescraAodvSim");

namespace
{

class EescraAodvSim
{
  public:
    bool Configure(int argc, char** argv);
    void Run();

  private:
    void ConfigureMobility();
    void ConfigureWifi();
    void ConfigureStack();
    void ConfigureAttackers();
    bool IsInHonestWindow(Time now) const;
    // Per-packet drop probability during active stealth attack windows.
    double GetStealthActiveDropRate() const;
    void UpdateStealthAttackMode();
    void ConfigureTraffic();
    void TrackDetectionLatency();
    void EescraEvaluateTrust();
    EventId m_eescraEvalTimer;
    std::map<uint32_t, Ipv4Address> m_lastSender; // packetUid -> observerIp
    std::map<Ipv4Address, std::map<Ipv4Address, uint32_t>> m_eescraForwards; // observerIp -> nodeIp -> count
    std::map<Ipv4Address, std::map<Ipv4Address, uint32_t>> m_eescraDrops; // observerIp -> nodeIp -> count
    void EescraTxTrace(std::string context, Ptr<const Packet> packet, Ptr<Ipv4> ipv4, uint32_t interface);
    void EescraDropTrace(std::string context, const Ipv4Header &header, Ptr<const Packet> packet, Ipv4L3Protocol::DropReason reason, Ptr<Ipv4> ipv4, uint32_t interface);
    void Report();
    void HandleAppTx(Ptr<const Packet> packet);
    void HandleAppRx(Ptr<const Packet> packet, const Address& from);

    uint32_t m_numNodes{40};
    uint32_t m_numFlows{10};
    uint32_t m_numGroups{3};
    uint32_t m_colludersPerGroup{3};
    double m_areaMax{300.0};
    double m_simTime{150.0};
    bool m_enableCrisp{false};
    bool m_enableAttack{true};
    double m_blackholeDropRate{0.60};
    bool m_stealthAttack{false};
    double m_stealthDropRate{0.30};      ///< Per-packet drop rate during active stealth windows
    double m_stealthForgeRate{0.50};
    double m_honestWindowSec{10.0};
    double m_honestCycleSec{30.0};
    std::string m_appRate{"20kbps"};

    uint32_t m_rngRun{1};           ///< RNG run index
    double m_thetaSuspect{0.6};
    uint32_t m_thetaSoft{10};
    uint32_t m_tMinPackets{10};
    uint32_t m_pMaxReassoc{3};
    double m_compositeAlpha{0.5};
    double m_linkLifetimeTmax{10.0};
    double m_kinematicStaleThresholdS{3.0};
    double m_evalTimerIntervalS{5.0};
    double m_sFloor{0.3};
    uint32_t m_sFloorK{2};
    uint32_t m_seqNoHardThreshold{5000};
    double m_tokenBucketRate{10.0};
    double m_tokenBucketBurst{20.0};
    uint32_t m_windowIntervalCount{4};
    double m_windowIntervalDurationS{5.0};
    double m_maxRange{250.0};

    NodeContainer m_nodes;
    NetDeviceContainer m_devices;
    Ipv4InterfaceContainer m_interfaces;
    std::set<uint32_t> m_colluderNodeIds;
    std::vector<Ptr<aodv::RoutingProtocol>> m_colluderProtocols;
    Ptr<UniformRandomVariable> m_stealthRv;
    EventId m_stealthTimer;

    FlowMonitorHelper m_flowMonitorHelper;
    Ptr<FlowMonitor> m_flowMonitor;
    uint64_t m_appTxPackets{0};
    uint64_t m_appRxPackets{0};
    uint64_t m_appRxBytes{0};
    bool m_detectionObserved{false};
    double m_detectionLatencySeconds{-1.0};

    // suspicionLatencyS not tracked (GetCrispSuspectedCount unavailable in this build)

    // EESCRA-owned blacklist: nodes voted malicious by cluster majority.
    // Populated in EescraEvaluateTrust(); read by Report() for precision/recall metrics.
    // Does NOT touch CRISP's internal m_crispClass.
    std::set<Ipv4Address> m_eescraBlacklist;
};

bool
EescraAodvSim::Configure(int argc, char** argv)
{
    CommandLine cmd(__FILE__);
    cmd.AddValue("numNodes", "Total nodes", m_numNodes);
    cmd.AddValue("numFlows", "Number of UDP flows", m_numFlows);
    cmd.AddValue("simTime", "Simulation time in seconds", m_simTime);
    cmd.AddValue("enableCrisp", "Enable CRISP active defense", m_enableCrisp);
    cmd.AddValue("attack", "Enable colluding blackhole attack", m_enableAttack);
    cmd.AddValue("numGroups", "Number of colluding groups", m_numGroups);
    cmd.AddValue("colludersPerGroup", "Nodes per colluding group", m_colludersPerGroup);
    cmd.AddValue("dropRate", "Partial malicious drop probability", m_blackholeDropRate);
    cmd.AddValue("stealthAttack", "Enable adaptive stealth grayhole behavior", m_stealthAttack);
    cmd.AddValue("stealthDropRate",
                 "Drop probability during stealth active phase (used directly)",
                 m_stealthDropRate);
    cmd.AddValue("stealthForgeRate",
                 "Probability the attacker enters attack mode each 1 s tick (outside honest window)",
                 m_stealthForgeRate);
    cmd.AddValue("honestWindowSec", "Stealth-mode honest window duration in seconds", m_honestWindowSec);
    cmd.AddValue("honestCycleSec", "Stealth-mode full cycle duration in seconds", m_honestCycleSec);
    cmd.AddValue("areaMax", "Square area max for X and Y", m_areaMax);
    cmd.AddValue("appRate", "OnOff app data rate", m_appRate);
    cmd.AddValue("ThetaSuspect", "Stage 2: Theta_suspect", m_thetaSuspect);
    cmd.AddValue("ThetaSoft", "Stage 2: Theta_soft", m_thetaSoft);
    cmd.AddValue("TMinPackets", "Stage 2: T_min", m_tMinPackets);
    cmd.AddValue("PMaxReassoc", "Stage 2: P_max", m_pMaxReassoc);
    cmd.AddValue("CompositeAlpha", "Stage 3: alpha", m_compositeAlpha);
    cmd.AddValue("LinkLifetimeTmax", "Stage 3: T_max", m_linkLifetimeTmax);
    cmd.AddValue("KinematicStaleThreshold", "Stage 3: T_stale", m_kinematicStaleThresholdS);
    cmd.AddValue("EvalTimerInterval", "Stage 3: T_eval", m_evalTimerIntervalS);
    cmd.AddValue("SFloor", "Stage 3: S_floor", m_sFloor);
    cmd.AddValue("SFloorK", "Stage 3: k", m_sFloorK);
    cmd.AddValue("SeqNoHardThreshold", "Stage 1: Theta_hard", m_seqNoHardThreshold);
    cmd.AddValue("TokenBucketRate", "Stage 1: R", m_tokenBucketRate);
    cmd.AddValue("TokenBucketBurst", "Stage 1: B", m_tokenBucketBurst);
    cmd.AddValue("WindowIntervalCount", "Stage 2: W", m_windowIntervalCount);
    cmd.AddValue("WindowIntervalDuration", "Stage 2: interval", m_windowIntervalDurationS);
    cmd.AddValue("MaxRange", "Radio Range", m_maxRange);
    cmd.AddValue("rngRun", "RNG run index for per-seed variation", m_rngRun);
    cmd.Parse(argc, argv);
    return true;
}

void
EescraAodvSim::ConfigureMobility()
{
    m_nodes.Create(m_numNodes);

    MobilityHelper mobility;
    mobility.SetPositionAllocator("ns3::RandomBoxPositionAllocator",
                                  "X",
                                  StringValue("ns3::UniformRandomVariable[Min=0.0|Max=300.0]"),
                                  "Y",
                                  StringValue("ns3::UniformRandomVariable[Min=0.0|Max=300.0]"),
                                  "Z",
                                  StringValue("ns3::UniformRandomVariable[Min=0.0|Max=80.0]"));
    mobility.SetMobilityModel(
        "ns3::GaussMarkovMobilityModel",
        "Bounds",
        BoxValue(Box(0.0, m_areaMax, 0.0, m_areaMax, 0.0, 100.0)),
        "TimeStep",
        TimeValue(Seconds(0.5)),
        "Alpha",
        DoubleValue(0.85),
        "MeanVelocity",
        StringValue("ns3::UniformRandomVariable[Min=2.0|Max=10.0]"),
        "MeanDirection",
        StringValue("ns3::UniformRandomVariable[Min=0.0|Max=6.283185307]"),
        "MeanPitch",
        StringValue("ns3::ConstantRandomVariable[Constant=0.0]"),
        "NormalVelocity",
        StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=1.0|Bound=2.0]"));
    mobility.Install(m_nodes);
}

void
EescraAodvSim::ConfigureWifi()
{
    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211b);
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                 "DataMode",
                                 StringValue("DsssRate1Mbps"),
                                 "ControlMode",
                                 StringValue("DsssRate1Mbps"));

    YansWifiPhyHelper phy;
    YansWifiChannelHelper channel;
    channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
    channel.AddPropagationLoss("ns3::RangePropagationLossModel",
                               "MaxRange",
                               DoubleValue(m_maxRange));
    phy.SetChannel(channel.Create());
    phy.Set("TxPowerStart", DoubleValue(16.0));
    phy.Set("TxPowerEnd", DoubleValue(16.0));

    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");
    m_devices = wifi.Install(phy, mac, m_nodes);
}

void
EescraAodvSim::ConfigureStack()
{
    AodvHelper aodv;
    aodv.Set("EnableCrisp", BooleanValue(m_enableCrisp));
    aodv.Set("ThetaSuspect", DoubleValue(m_thetaSuspect));
    aodv.Set("ThetaSoft", UintegerValue(m_thetaSoft));
    aodv.Set("TMinPackets", UintegerValue(m_tMinPackets));
    aodv.Set("PMaxReassoc", UintegerValue(m_pMaxReassoc));
    aodv.Set("CompositeAlpha", DoubleValue(m_compositeAlpha));
    aodv.Set("LinkLifetimeTmax", DoubleValue(m_linkLifetimeTmax));
    aodv.Set("KinematicStaleThreshold", TimeValue(Seconds(m_kinematicStaleThresholdS)));
    aodv.Set("EvalTimerInterval", TimeValue(Seconds(m_evalTimerIntervalS)));
    aodv.Set("SFloor", DoubleValue(m_sFloor));
    aodv.Set("SFloorK", UintegerValue(m_sFloorK));
    aodv.Set("SeqNoHardThreshold", UintegerValue(m_seqNoHardThreshold));
    aodv.Set("TokenBucketRate", DoubleValue(m_tokenBucketRate));
    aodv.Set("TokenBucketBurst", DoubleValue(m_tokenBucketBurst));
    aodv.Set("WindowIntervalCount", UintegerValue(m_windowIntervalCount));
    aodv.Set("WindowIntervalDuration", TimeValue(Seconds(m_windowIntervalDurationS)));
    aodv.Set("MaxRange", DoubleValue(m_maxRange));
    aodv.Set("EnableHello", BooleanValue(true));
    aodv.Set("HelloInterval", TimeValue(Seconds(1)));
    aodv.Set("AllowedHelloLoss", UintegerValue(2));
    // BlackholeDropRate is applied selectively to colluder nodes inside ConfigureAttackers().

    InternetStackHelper stack;
    stack.SetRoutingHelper(aodv);
    stack.Install(m_nodes);

    Ipv4AddressHelper address;
    address.SetBase("10.1.0.0", "255.255.0.0");
    m_interfaces = address.Assign(m_devices);
}

void
EescraAodvSim::ConfigureAttackers()
{
    if (!m_enableAttack || m_numGroups == 0 || m_colludersPerGroup == 0)
    {
        return;
    }

    // Skip duplicate or out-of-range node IDs to enforce exact colluder counts.
    const uint32_t startNode = std::min<uint32_t>(m_numNodes / 4, m_numNodes - 1);
    const uint32_t stride    = std::max<uint32_t>(m_colludersPerGroup,   // guarantee no overlap
                                                  m_numNodes / 8);
    for (uint32_t g = 0; g < m_numGroups; ++g)
    {
        for (uint32_t i = 0; i < m_colludersPerGroup; ++i)
        {
            uint32_t nodeId = startNode + g * stride + i;
            if (nodeId < m_numNodes)
            {
                if (m_colluderNodeIds.count(nodeId) != 0)
                {
                    NS_LOG_WARN("CRISP: colluder node " << nodeId
                                << " already registered — skipping duplicate.");
                }
                else
                {
                    m_colluderNodeIds.insert(nodeId);
                }
            }
            else
            {
                NS_LOG_WARN("CRISP: requested colluder node " << nodeId
                            << " is out of range (numNodes=" << m_numNodes << ") — skipping.");
            }
        }
    }

    std::vector<Ipv4Address> colluderIps;
    for (uint32_t id : m_colluderNodeIds)
    {
        colluderIps.push_back(m_interfaces.GetAddress(id));
    }

    for (uint32_t id : m_colluderNodeIds)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(id)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto)
        {
            continue;
        }
        m_colluderProtocols.push_back(proto);
        if (m_stealthAttack)
        {
            // Start in non-blackhole mode; UpdateStealthAttackMode() will
            // toggle the state every second based on honest-window phase.
            proto->SetAttribute("IsBlackhole", BooleanValue(false));
            proto->SetAttribute("BlackholeDropRate", DoubleValue(m_stealthDropRate));
        }
        else
        {
            proto->SetAttribute("IsBlackhole", BooleanValue(true));
            proto->SetAttribute("BlackholeDropRate", DoubleValue(m_blackholeDropRate));
        }
        for (const auto& ip : colluderIps)
        {
            if (ip != m_interfaces.GetAddress(id))
            {
                proto->AddColluder(ip);
            }
        }
        NS_LOG_UNCOND("CRISP: Colluder node=" << id
                      << " IP=" << ipv4->GetAddress(1, 0).GetLocal());
    }

    if (m_stealthAttack)
    {
        if (!m_stealthRv)
        {
            m_stealthRv = CreateObject<UniformRandomVariable>();
        }
        UpdateStealthAttackMode();
    }
}

bool
EescraAodvSim::IsInHonestWindow(Time now) const
{
    const double cycle  = std::max(1e-6, m_honestCycleSec);
    const double window = std::clamp(m_honestWindowSec, 0.0, cycle);
    const double phase  = std::fmod(now.GetSeconds(), cycle);
    return phase < window;
}

// Return the active stealth per-packet drop probability directly.
double
EescraAodvSim::GetStealthActiveDropRate() const
{
    return std::clamp(m_stealthDropRate, 0.0, 1.0);
}

void
EescraAodvSim::UpdateStealthAttackMode()
{
    if (!m_enableAttack || !m_stealthAttack)
    {
        return;
    }

    const bool honestWindow     = IsInHonestWindow(Simulator::Now());
    const double activeDropRate = GetStealthActiveDropRate();

    for (const auto& proto : m_colluderProtocols)
    {
        if (!proto)
        {
            continue;
        }

        if (honestWindow)
        {
            proto->SetAttribute("IsBlackhole", BooleanValue(false));
            proto->SetAttribute("BlackholeDropRate", DoubleValue(0.0));
            continue;
        }

        // Outside the honest window: each colluder independently decides
        // whether to be in attack mode this tick (probability = stealthForgeRate).
        const bool attackActive = m_stealthRv->GetValue(0.0, 1.0) < m_stealthForgeRate;
        proto->SetAttribute("IsBlackhole", BooleanValue(attackActive));
        proto->SetAttribute("BlackholeDropRate",
                            DoubleValue(attackActive ? activeDropRate : 0.0));
    }

    m_stealthTimer =
        Simulator::Schedule(Seconds(1.0), &EescraAodvSim::UpdateStealthAttackMode, this);
}

void
EescraAodvSim::ConfigureTraffic()
{
    const uint16_t basePort = 9000;
    const double startAt    = 10.0;
    const double stopAt     = std::max(startAt + 5.0, m_simTime - 5.0);

    for (uint32_t i = 0; i < m_numFlows; ++i)
    {
        uint32_t source = (i * 3) % m_numNodes;
        uint32_t sink   = (m_numNodes - 1 - i * 2) % m_numNodes;

        // Advance sink index until an honest node distinct from source is selected.
        uint32_t attempts = 0;
        while (sink == source || m_colluderNodeIds.count(sink) != 0)
        {
            sink = (sink + 1) % m_numNodes;
            ++attempts;
            if (attempts > m_numNodes)
            {
                NS_LOG_WARN("ConfigureTraffic: could not find an honest sink for flow "
                            << i << " — using node 0.");
                sink = 0;
                break;
            }
        }
        // Also ensure source is not a colluder (shift forward if needed).
        attempts = 0;
        while (m_colluderNodeIds.count(source) != 0 || source == sink)
        {
            source = (source + 1) % m_numNodes;
            ++attempts;
            if (attempts > m_numNodes)
            {
                NS_LOG_WARN("ConfigureTraffic: could not find an honest source for flow "
                            << i << " — using node 1.");
                source = 1;
                break;
            }
        }

        const uint16_t port = static_cast<uint16_t>(basePort + i);
        OnOffHelper onoff("ns3::UdpSocketFactory",
                          InetSocketAddress(m_interfaces.GetAddress(sink), port));
        onoff.SetConstantRate(DataRate(m_appRate), 512);
        onoff.SetAttribute("OnTime",
                           StringValue("ns3::ConstantRandomVariable[Constant=1000000]"));
        onoff.SetAttribute("OffTime",
                           StringValue("ns3::ConstantRandomVariable[Constant=0]"));

        ApplicationContainer srcApp = onoff.Install(m_nodes.Get(source));
        srcApp.Start(Seconds(startAt + 0.8 * i));
        srcApp.Stop(Seconds(stopAt));
        srcApp.Get(0)->TraceConnectWithoutContext(
            "Tx", MakeCallback(&EescraAodvSim::HandleAppTx, this));

        PacketSinkHelper sinkHelper("ns3::UdpSocketFactory",
                                    InetSocketAddress(Ipv4Address::GetAny(), port));
        ApplicationContainer sinkApp = sinkHelper.Install(m_nodes.Get(sink));
        sinkApp.Start(Seconds(0.0));
        sinkApp.Stop(Seconds(m_simTime));
        sinkApp.Get(0)->TraceConnectWithoutContext(
            "Rx", MakeCallback(&EescraAodvSim::HandleAppRx, this));
    }
}

void
EescraAodvSim::HandleAppTx(Ptr<const Packet> packet)
{
    (void)packet;
    ++m_appTxPackets;
}

void
EescraAodvSim::HandleAppRx(Ptr<const Packet> packet, const Address& from)
{
    (void)from;
    ++m_appRxPackets;
    m_appRxBytes += packet->GetSize();
}



void
EescraAodvSim::EescraTxTrace(std::string context, Ptr<const Packet> packet, Ptr<Ipv4> ipv4, uint32_t interface)
{
    Ipv4Header header;
    if (packet->PeekHeader(header) && header.GetProtocol() == 17) // UDP data
    {
        Ipv4Address myIp = ipv4->GetAddress(1, 0).GetLocal();
        uint32_t uid = packet->GetUid();
        
        if (header.GetSource() != myIp) {
            // We are forwarding it. 
            // Credit our behavior to the node that sent it to us (the observer)
            auto it = m_lastSender.find(uid);
            if (it != m_lastSender.end()) {
                Ipv4Address observerIp = it->second;
                m_eescraForwards[observerIp][myIp]++;
            }
        }
        
        // Update the last sender to be us, so the NEXT hop can credit us
        m_lastSender[uid] = myIp;
    }
}

void
EescraAodvSim::EescraDropTrace(std::string context, const Ipv4Header &header, Ptr<const Packet> packet,
                           Ipv4L3Protocol::DropReason reason, Ptr<Ipv4> ipv4, uint32_t interface)
{
    if (header.GetProtocol() == 17) // UDP data
    {
        Ipv4Address myIp = ipv4->GetAddress(1, 0).GetLocal();
        uint32_t uid = packet->GetUid();
        
        if (header.GetSource() != myIp) {
            // We dropped a packet we were supposed to forward.
            // Penalize our behavior to the node that sent it to us (the observer)
            auto it = m_lastSender.find(uid);
            if (it != m_lastSender.end()) {
                Ipv4Address observerIp = it->second;
                m_eescraDrops[observerIp][myIp]++;
                            m_lastSender.erase(it);
            }
        }
    }
}

void
EescraAodvSim::EescraEvaluateTrust()
{
    // EESCRA: Cluster-based binary voting approximation
    // We statically define clusters of size 5 based on node ID for this approximation.
    const uint32_t clusterSize = 5;
    
    for (uint32_t c = 0; c < m_numNodes; c += clusterSize)
    {
        // For each cluster, evaluate all nodes in the network that have been observed
        for (uint32_t targetIdx = 0; targetIdx < m_numNodes; ++targetIdx)
        {
            if (targetIdx >= m_interfaces.GetN()) continue;
            Ipv4Address targetIp = m_interfaces.GetAddress(targetIdx);
            
            uint32_t maliciousVotes = 0;
            uint32_t activeVoters = 0;
            
            // Collect votes from all members of this cluster
            for (uint32_t memberOffset = 0; memberOffset < clusterSize; ++memberOffset)
            {
                uint32_t memberIdx = c + memberOffset;
                if (memberIdx >= m_numNodes || memberIdx == targetIdx || memberIdx >= m_interfaces.GetN()) continue;
                
                Ipv4Address memberIp = m_interfaces.GetAddress(memberIdx);
                
                uint32_t f = m_eescraForwards[memberIp][targetIp];
                uint32_t d = m_eescraDrops[memberIp][targetIp];
                
                // Require at least 5 local observations to cast a vote
                if (f + d >= 5)
                {
                    activeVoters++;
                    double trust = static_cast<double>(f) / static_cast<double>(f + d);
                    if (trust < 0.5)
                    {
                        maliciousVotes++;
                    }
                }
            }
            
            // Trust model: binary vote (majority of active cluster members vote malicious)
            if (activeVoters > 0 && maliciousVotes > (activeVoters / 2))
            {
                NS_LOG_UNCOND("EESCRA: Cluster " << (c / clusterSize) << " voted " << targetIp 
                              << " as malicious (" << maliciousVotes << "/" << activeVoters 
                              << " votes). Forcing path switch for cluster.");
                
                // Record in EESCRA's own blacklist (used by Report() for precision/recall).
                // Does NOT touch CRISP's m_crispClass.
                m_eescraBlacklist.insert(targetIp);

                // Force all nodes in the cluster to invalidate routes using this untrusted neighbor
                for (uint32_t memberOffset = 0; memberOffset < clusterSize; ++memberOffset)
                {
                    uint32_t memberIdx = c + memberOffset;
                    if (memberIdx >= m_numNodes || memberIdx == targetIdx) continue;
                    
                    Ptr<Ipv4> ipv4 = m_nodes.Get(memberIdx)->GetObject<Ipv4>();
                    Ptr<aodv::RoutingProtocol> proto = DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
                    if (proto)
                    {
                        proto->InvalidateNeighborRoutes(targetIp);
                    }
                    
                    // Reset stats so we don't continuously spam invalidations
                    Ipv4Address memberIp = m_interfaces.GetAddress(memberIdx);
                    m_eescraForwards[memberIp][targetIp] = 0;
                    m_eescraDrops[memberIp][targetIp] = 0;
                }
            }
        }
    }
    
    m_eescraEvalTimer = Simulator::Schedule(Seconds(1.0), &EescraAodvSim::EescraEvaluateTrust, this);
}
void
EescraAodvSim::TrackDetectionLatency()
{
    if (!m_enableCrisp)
    {
        return;
    }

    // NOTE: GetCrispSuspectedCount() does not exist in this AODV build.
    // We track only the first blacklisting event (isolation latency).
    // suspicionLatencyS will remain -1 in output.
    uint64_t confirmedCount = 0;

    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto)
        {
            continue;
        }
        confirmedCount += proto->GetCrispConfirmedCount();
    }

    // First blacklisting event → isolation latency
    if (!m_detectionObserved && confirmedCount > 0)
    {
        m_detectionObserved       = true;
        m_detectionLatencySeconds = Simulator::Now().GetSeconds();
        return;
    }

    Simulator::Schedule(Seconds(1), &EescraAodvSim::TrackDetectionLatency, this);
}

void
EescraAodvSim::Report()
{
    m_flowMonitor->CheckForLostPackets();
    const auto stats = m_flowMonitor->GetFlowStats();

    double   delaySumSeconds = 0.0;
    uint64_t flowRxPackets   = 0;
    for (const auto& [flowId, st] : stats)
    {
        (void)flowId;
        flowRxPackets   += st.rxPackets;
        delaySumSeconds += st.delaySum.GetSeconds();
    }

    uint64_t totalDroppedByAttack = 0;
    uint64_t totalForgedReplies   = 0;
    for (const auto& proto : m_colluderProtocols)
    {
        totalDroppedByAttack += proto->GetAttackDroppedPackets();
        totalForgedReplies   += proto->GetAttackForgedReplies();
    }

    uint64_t totalConfirmations = 0;
    uint64_t totalRouteFlaps = 0;

    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto)
        {
            continue;
        }
        totalConfirmations += proto->GetCrispConfirmedCount();
        totalRouteFlaps += proto->GetRouteFlaps();
    }
    // Use EESCRA's own blacklist — does NOT read m_crispClass or GetCrispConfirmedNeighbors()
    const std::set<Ipv4Address>& globallyBlacklisted = m_eescraBlacklist;

    const double pdr =
        m_appTxPackets > 0
            ? (100.0 * static_cast<double>(m_appRxPackets) / m_appTxPackets)
            : 0.0;
    const double avgDelayMs =
        flowRxPackets > 0 ? (1000.0 * delaySumSeconds / static_cast<double>(flowRxPackets)) : 0.0;
    const double throughputKbps =
        (m_simTime > 0.0) ? (m_appRxBytes * 8.0 / m_simTime / 1000.0) : 0.0;

    // Count true-positives vs false-positives in the blacklist.
    std::set<Ipv4Address> colluderIps;
    for (uint32_t nodeId : m_colluderNodeIds)
    {
        if (nodeId < m_interfaces.GetN())
        {
            colluderIps.insert(m_interfaces.GetAddress(nodeId));
        }
    }
    uint64_t blacklistedColluderCount = 0; // true positives
    uint64_t blacklistedHonestCount   = 0; // false positives
    for (const auto& addr : globallyBlacklisted)
    {
        if (colluderIps.count(addr) != 0)
        {
            ++blacklistedColluderCount;
        }
        else
        {
            ++blacklistedHonestCount;
        }
    }

    // Precision and Recall for CRISP detection quality
    // Precision = TP / (TP + FP)  — of all blacklisted, how many are real attackers?
    // Recall    = TP / total colluders — of all attackers, how many were caught?
    const uint64_t totalColluders = static_cast<uint64_t>(m_colluderNodeIds.size());
    const double precision =
        (blacklistedColluderCount + blacklistedHonestCount) > 0
            ? (100.0 * static_cast<double>(blacklistedColluderCount) /
               static_cast<double>(blacklistedColluderCount + blacklistedHonestCount))
            : 0.0;
    const double recall =
        totalColluders > 0
            ? (100.0 * static_cast<double>(blacklistedColluderCount) /
               static_cast<double>(totalColluders))
            : 0.0;

    std::cout << "\n[CRISP] Results\n";
    std::cout << "  crispEnabled:              " << (m_enableCrisp   ? "true" : "false") << "\n";
    std::cout << "  attackEnabled:            " << (m_enableAttack ? "true" : "false") << "\n";
    std::cout << "  stealthAttack:            " << (m_stealthAttack ? "true" : "false") << "\n";
    std::cout << "  colluderCount:            " << m_colluderNodeIds.size()  << "\n";
    std::cout << "  txPackets:                " << m_appTxPackets            << "\n";
    std::cout << "  rxPackets:                " << m_appRxPackets            << "\n";
    std::cout << "  pdrPercent:               " << std::fixed << std::setprecision(2) << pdr         << "\n";
    std::cout << "  avgDelayMs:               " << std::fixed << std::setprecision(2) << avgDelayMs  << "\n";
    std::cout << "  throughputKbps:           " << std::fixed << std::setprecision(2) << throughputKbps << "\n";
    std::cout << "  attackDroppedPackets:     " << totalDroppedByAttack      << "\n";
    std::cout << "  attackForgedReplies:      " << totalForgedReplies        << "\n";
    std::cout << "  crispConfirmations:        " << totalConfirmations        << "\n";
    std::cout << "  blacklistedColluderCount: " << blacklistedColluderCount  << "\n";
    std::cout << "  blacklistedHonestCount:   " << blacklistedHonestCount    << "\n";
    std::cout << "  detectionPrecision%:      " << std::fixed << std::setprecision(2) << precision   << "\n";
    std::cout << "  detectionRecall%:         " << std::fixed << std::setprecision(2) << recall      << "\n";
    std::cout << "  suspicionLatencyS:        " << "-1 (unavailable)\n";
    std::cout << "  isolationLatencyS:        " << std::fixed << std::setprecision(2) << m_detectionLatencySeconds  << "\n";
    std::cout << "  routeFlaps:               " << totalRouteFlaps           << "\n";
}

void
EescraAodvSim::Run()
{
    // Override default RNG run index for per-seed execution.
    RngSeedManager::SetRun(m_rngRun);
    ConfigureMobility();
    ConfigureWifi();
    ConfigureStack();
    ConfigureAttackers();
    ConfigureTraffic();

    
    // Connect EESCRA observation traces
    Config::Connect("/NodeList/*/$ns3::Ipv4L3Protocol/Tx", MakeCallback(&EescraAodvSim::EescraTxTrace, this));
    Config::Connect("/NodeList/*/$ns3::Ipv4L3Protocol/Drop", MakeCallback(&EescraAodvSim::EescraDropTrace, this));
    
    m_flowMonitor = m_flowMonitorHelper.InstallAll();

    m_eescraEvalTimer = Simulator::Schedule(Seconds(1.0), &EescraAodvSim::EescraEvaluateTrust, this);
    if (m_enableCrisp)
    {
        Simulator::Schedule(Seconds(1), &EescraAodvSim::TrackDetectionLatency, this);
    }
    Simulator::Stop(Seconds(m_simTime));
    NS_LOG_UNCOND("[CRISP] start  crisp="       << m_enableCrisp
                  << "  attack="              << m_enableAttack
                  << "  colluders="           << m_colluderNodeIds.size()
                  << "  stealthAttack="       << m_stealthAttack);
    Simulator::Run();
    if (m_stealthTimer.IsPending())
    {
        m_stealthTimer.Cancel();
    }
    Report();
    Simulator::Destroy();
}

} // namespace

int
main(int argc, char** argv)
{
    RngSeedManager::SetSeed(12345);
    RngSeedManager::SetRun(1);

    EescraAodvSim sim;
    if (!sim.Configure(argc, argv))
    {
        return 1;
    }
    sim.Run();
    return 0;
}