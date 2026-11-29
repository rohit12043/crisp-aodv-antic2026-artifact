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
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("CrispAodvSim");

namespace
{

class CrispAodvSim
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
    void DumpMobilityTrace();
    void Report();
    uint32_t NodeIdFor(Ipv4Address address) const;
    void WriteDemoEvent(const std::string& event,
                        int32_t actor,
                        int32_t peer,
                        int32_t destination,
                        uint64_t packetUid,
                        uint32_t value);
    static void HandleAppTx(CrispAodvSim* self,
                            uint32_t source,
                            uint32_t sink,
                            Ptr<const Packet> packet);
    static void HandleAppRx(CrispAodvSim* self,
                            uint32_t source,
                            uint32_t sink,
                            Ptr<const Packet> packet,
                            const Address& from);
    static void HandleProtocolDemoEvent(CrispAodvSim* self,
                                        std::string event,
                                        Ipv4Address actor,
                                        Ipv4Address peer,
                                        Ipv4Address destination,
                                        uint64_t packetUid,
                                        uint32_t value);

    uint32_t m_numNodes{40};
    uint32_t m_numFlows{10};
    uint32_t m_numGroups{3};
    uint32_t m_colludersPerGroup{3};
    double m_areaMax{300.0};
    double m_simTime{150.0};
    bool m_enableCrisp{false};
    bool m_crispAuthEnabled{true}; ///< single-toggle ablation: enable OFA hash-chain verification
    bool m_enableMobilityFilterAodv{false};
    bool m_enableAttack{true};
    double m_blackholeDropRate{0.60};
    bool m_stealthAttack{false};
    bool m_useValidTagReplay{false}; ///< Replay sniffed valid OFA tags instead of tag=0
    bool m_forgeRrep{true};          ///< False = pure data-plane selective grayhole (no RREP forgery)
    bool m_colludeTagShare{false};   ///< Colluder clique shares sniffed OFA tags across group
    bool m_colludeQuorumAlign{false};///< Colluders align forged seqnos to poison Stage-3 quorum
    bool m_intermediateFallback{false}; ///< Suppress intermediate RREP when destination lacks verified state
    bool m_stage1Enabled{true};
    bool m_stage2Enabled{true};
    bool m_stage3Enabled{true};
    std::string m_baselineMode{"none"};
    double m_seqQuorumPhiXCutoff{0.2};
    double m_seqQuorumWeight{1.6};
    double m_seqQuorumMinWeight{0.8};
    std::string m_outCsv{""};        ///< Optional single-row CSV output path
    std::string m_tag{"run"};        ///< Optional label for CSV output
    double m_stealthDropRate{0.30};      ///< Per-packet drop rate during active stealth windows
    double m_stealthForgeRate{0.50};
    double m_honestWindowSec{10.0};
    double m_honestCycleSec{30.0};
    std::string m_appRate{"20kbps"};
    std::string m_mobilityMode{"gauss"};
    double m_staticPathSpeed{20.0};
    bool m_mobilityTrace{false};
    double m_mobilityTraceInterval{15.0};
    std::string m_mobilityTracePath{""};
    bool m_eventTrace{false};
    std::string m_eventTracePath{""};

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
    uint64_t m_ctrlTxCount{0};
    uint64_t m_ctrlTxBytes{0};
    uint64_t m_deliveredDataHopsSum{0};
    uint64_t m_deliveredDataCount{0};
    static void HandleIpv4Tx(CrispAodvSim* self, Ptr<const Packet> packet, Ptr<Ipv4> ipv4, uint32_t interface);
    static void HandleLocalDeliver(CrispAodvSim* self, const Ipv4Header& header, Ptr<const Packet> packet, uint32_t interface);
    bool m_detectionObserved{false};
    double m_detectionLatencySeconds{-1.0};
    std::ofstream m_mobilityTraceStream;
    std::ofstream m_eventTraceStream;
    std::map<std::string, uint32_t> m_eventTraceCounts;

    // suspicionLatencyS not tracked (GetCrispSuspectedCount unavailable in this build)
};

bool
CrispAodvSim::Configure(int argc, char** argv)
{
    CommandLine cmd(__FILE__);
    cmd.AddValue("numNodes", "Total nodes", m_numNodes);
    cmd.AddValue("numFlows", "Number of UDP flows", m_numFlows);
    cmd.AddValue("simTime", "Simulation time in seconds", m_simTime);
    cmd.AddValue("enableCrisp", "Enable CRISP active defense", m_enableCrisp);
    cmd.AddValue("CrispAuthEnabled", "Enable OFA hash-chain RREP verification (ablation toggle)", m_crispAuthEnabled);
    cmd.AddValue("enableMobilityFilterAodv",
                 "Enable MDA-AODV-style speed/direction route discovery filtering",
                 m_enableMobilityFilterAodv);
    cmd.AddValue("attack", "Enable colluding blackhole attack", m_enableAttack);
    cmd.AddValue("numGroups", "Number of colluding groups", m_numGroups);
    cmd.AddValue("colludersPerGroup", "Nodes per colluding group", m_colludersPerGroup);
    cmd.AddValue("dropRate", "Partial malicious drop probability", m_blackholeDropRate);
    cmd.AddValue("stealthAttack", "Enable adaptive stealth grayhole behavior", m_stealthAttack);
    cmd.AddValue("useValidTagReplay",
                 "Blackhole attackers sniff+replay valid OFA tags, bypassing OFA (tests behavioral detection)",
                 m_useValidTagReplay);
    cmd.AddValue("forgeRrep", "Attackers forge RREPs (false = pure data-plane selective grayhole)", m_forgeRrep);
    cmd.AddValue("colludeTagShare", "Colluding attackers share sniffed OFA tags across group", m_colludeTagShare);
    cmd.AddValue("colludeQuorumAlign", "Colluding attackers align forged seqnos for Stage-3 quorum poisoning", m_colludeQuorumAlign);
    cmd.AddValue("intermediateFallback", "Skip intermediate RREP and forward RREQ if dst has no verified m_crispKnown entry", m_intermediateFallback);
    cmd.AddValue("stage1Enabled", "Exp 4 ablation: Stage 1 enabled", m_stage1Enabled);
    cmd.AddValue("stage2Enabled", "Exp 4 ablation: Stage 2 enabled", m_stage2Enabled);
    cmd.AddValue("stage3Enabled", "Exp 4 ablation: Stage 3 enabled", m_stage3Enabled);
    cmd.AddValue("baselineMode", "Exp 5 baseline: none | shoja | saodv", m_baselineMode);
    cmd.AddValue("SeqQuorumPhiXCutoff", "Stage 3 sensitivity: Phi_X cutoff", m_seqQuorumPhiXCutoff);
    cmd.AddValue("SeqQuorumWeight", "Stage 3 sensitivity: initial quorum weight", m_seqQuorumWeight);
    cmd.AddValue("SeqQuorumMinWeight", "Stage 3 sensitivity: decayed quorum floor weight", m_seqQuorumMinWeight);
    cmd.AddValue("outCsv", "Optional path to write single-row CSV summary", m_outCsv);
    cmd.AddValue("tag", "Optional label tag for CSV output", m_tag);
    cmd.AddValue("stealthDropRate",
                 "Drop probability during stealth active phase (used directly)",
                 m_stealthDropRate);
    cmd.AddValue("stealthForgeRate",
                 "Probability the attacker enters attack mode each 1 s tick (outside honest window)",
                 m_stealthForgeRate);
    cmd.AddValue("honestWindowSec", "Stealth-mode honest window duration in seconds", m_honestWindowSec);
    cmd.AddValue("honestCycleSec", "Stealth-mode full cycle duration in seconds", m_honestCycleSec);
    cmd.AddValue("areaMax", "Square area max for X and Y", m_areaMax);
    cmd.AddValue("mobilityMode", "Mobility model: gauss or staticPath", m_mobilityMode);
    cmd.AddValue("staticPathSpeed", "Speed in m/s for deterministic staticPath mobility", m_staticPathSpeed);
    cmd.AddValue("mobilityTrace", "Write node position/velocity trace CSV", m_mobilityTrace);
    cmd.AddValue("mobilityTraceInterval", "Seconds between mobility trace snapshots", m_mobilityTraceInterval);
    cmd.AddValue("mobilityTracePath", "Output CSV path for mobility trace", m_mobilityTracePath);
    cmd.AddValue("eventTrace", "Write bounded packet and routing event trace CSV", m_eventTrace);
    cmd.AddValue("eventTracePath", "Output CSV path for event trace", m_eventTracePath);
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
CrispAodvSim::ConfigureMobility()
{
    m_nodes.Create(m_numNodes);

    MobilityHelper mobility;
    if (m_mobilityMode == "staticPath")
    {
        Ptr<ListPositionAllocator> positions = CreateObject<ListPositionAllocator>();
        const uint32_t cols = static_cast<uint32_t>(std::ceil(std::sqrt(static_cast<double>(m_numNodes))));
        const double spacing = std::max(25.0, std::min(75.0, m_areaMax / std::max(1.0, static_cast<double>(cols))));
        const double zBase = 30.0;
        for (uint32_t i = 0; i < m_numNodes; ++i)
        {
            const uint32_t row = i / cols;
            const uint32_t col = i % cols;
            const double x = std::min(m_areaMax - 1.0, 20.0 + col * spacing);
            const double y = std::min(m_areaMax - 1.0, 20.0 + row * spacing);
            const double z = zBase + static_cast<double>((i % 4) * 10);
            positions->Add(Vector(x, y, z));
        }

        mobility.SetPositionAllocator(positions);
        mobility.SetMobilityModel("ns3::WaypointMobilityModel");
        mobility.Install(m_nodes);

        const double speed = std::max(0.0, m_staticPathSpeed);
        const double legMin = 20.0;
        const double legMax = std::max(legMin + 1.0, m_areaMax - 20.0);
        const double legDistance = legMax - legMin;
        const double legTime = speed > 0.0 ? legDistance / speed : m_simTime;
        for (uint32_t i = 0; i < m_numNodes; ++i)
        {
            Ptr<WaypointMobilityModel> model = m_nodes.Get(i)->GetObject<WaypointMobilityModel>();
            if (!model)
            {
                continue;
            }

            const uint32_t row = i / cols;
            const uint32_t col = i % cols;
            const double baseX = std::min(m_areaMax - 1.0, 20.0 + col * spacing);
            const double baseY = std::min(m_areaMax - 1.0, 20.0 + row * spacing);
            const double z = zBase + static_cast<double>((i % 4) * 10);
            const uint32_t lane = i % 4;
            Vector a;
            Vector b;
            if (lane == 0)
            {
                a = Vector(legMin, baseY, z);
                b = Vector(legMax, baseY, z);
            }
            else if (lane == 1)
            {
                a = Vector(legMax, baseY, z);
                b = Vector(legMin, baseY, z);
            }
            else if (lane == 2)
            {
                a = Vector(baseX, legMin, z);
                b = Vector(baseX, legMax, z);
            }
            else
            {
                a = Vector(baseX, legMax, z);
                b = Vector(baseX, legMin, z);
            }

            model->AddWaypoint(Waypoint(Seconds(0.0), a));
            if (speed <= 0.0)
            {
                model->AddWaypoint(Waypoint(Seconds(m_simTime), a));
                continue;
            }
            bool towardB = true;
            for (double t = legTime; t <= m_simTime + legTime; t += legTime)
            {
                model->AddWaypoint(Waypoint(Seconds(std::min(t, m_simTime)), towardB ? b : a));
                towardB = !towardB;
                if (t >= m_simTime)
                {
                    break;
                }
            }
        }
        return;
    }

    if (m_mobilityMode != "gauss")
    {
        NS_FATAL_ERROR("Unsupported --mobilityMode=" << m_mobilityMode
                                                     << " (expected gauss or staticPath)");
    }

    std::ostringstream xVar, yVar;
    xVar << "ns3::UniformRandomVariable[Min=0.0|Max=" << m_areaMax << "]";
    yVar << "ns3::UniformRandomVariable[Min=0.0|Max=" << m_areaMax << "]";
    mobility.SetPositionAllocator("ns3::RandomBoxPositionAllocator",
                                  "X",
                                  StringValue(xVar.str()),
                                  "Y",
                                  StringValue(yVar.str()),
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
        // Literature-grounded moderate UAV speed range. Recent ns-3 UAV routing
        // work (Garg et al., Hyd-AODV, arXiv:2407.02929v2, 2025) evaluates
        // comparable-to-higher mobility at 20 and 50 m/s and reports stronger
        // PDR pressure at higher speeds; 10-30 m/s is a reasoned midpoint,
        // not a consensus FANET constant.
        StringValue("ns3::UniformRandomVariable[Min=10.0|Max=30.0]"),
        "MeanDirection",
        StringValue("ns3::UniformRandomVariable[Min=0.0|Max=6.283185307]"),
        "MeanPitch",
        StringValue("ns3::ConstantRandomVariable[Constant=0.0]"),
        "NormalVelocity",
        StringValue("ns3::NormalRandomVariable[Mean=0.0|Variance=1.0|Bound=2.0]"));
    mobility.Install(m_nodes);
}

void
CrispAodvSim::ConfigureWifi()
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
CrispAodvSim::ConfigureStack()
{
    AodvHelper aodv;
    aodv.Set("EnableCrisp", BooleanValue(m_enableCrisp));
    aodv.Set("CrispAuthEnabled", BooleanValue(m_crispAuthEnabled));
    aodv.Set("IntermediateFallback", BooleanValue(m_intermediateFallback));
    aodv.Set("Stage1Enabled", BooleanValue(m_stage1Enabled));
    aodv.Set("Stage2Enabled", BooleanValue(m_stage2Enabled));
    aodv.Set("Stage3Enabled", BooleanValue(m_stage3Enabled));
    aodv.Set("BaselineMode", StringValue(m_baselineMode));
    aodv.Set("SeqQuorumPhiXCutoff", DoubleValue(m_seqQuorumPhiXCutoff));
    aodv.Set("SeqQuorumWeight", DoubleValue(m_seqQuorumWeight));
    aodv.Set("SeqQuorumMinWeight", DoubleValue(m_seqQuorumMinWeight));
    aodv.Set("EnableMobilityFilterAODV", BooleanValue(m_enableMobilityFilterAodv));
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

    // Pre-flight Objective Freshness Authority setup: every node builds its
    // PRIVATE one-way hash chain and publishes only its anchor into the shared
    // (read-only-for-observers) bootstrap registry. The seed never leaves the
    // owning node, so no other node -- colluder or not -- can derive a valid
    // chain element for a destination it does not own.
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (proto)
        {
            proto->CrispInitChain();
            if (m_eventTrace)
            {
                proto->TraceConnectWithoutContext(
                    "DemoEvent",
                    MakeBoundCallback(&CrispAodvSim::HandleProtocolDemoEvent, this));
            }
        }
    }
}

void
CrispAodvSim::ConfigureAttackers()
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

    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto)
        {
            continue;
        }
        for (const auto& ip : colluderIps)
        {
            proto->AddDiagnosticColluder(ip);
        }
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
            proto->SetAttribute("ForgeRrep", BooleanValue(m_forgeRrep));
            proto->SetAttribute("UseValidTagReplay", BooleanValue(m_useValidTagReplay));
            proto->SetAttribute("ColludeTagShare", BooleanValue(m_colludeTagShare));
            proto->SetAttribute("ColludeQuorumAlign", BooleanValue(m_colludeQuorumAlign));
            proto->SetAttribute("ColludeGroupId", UintegerValue(0));
        }
        else
        {
            proto->SetAttribute("IsBlackhole", BooleanValue(true));
            proto->SetAttribute("BlackholeDropRate", DoubleValue(m_blackholeDropRate));
            proto->SetAttribute("UseValidTagReplay", BooleanValue(m_useValidTagReplay));
            proto->SetAttribute("ForgeRrep", BooleanValue(m_forgeRrep));
            proto->SetAttribute("ColludeTagShare", BooleanValue(m_colludeTagShare));
            proto->SetAttribute("ColludeQuorumAlign", BooleanValue(m_colludeQuorumAlign));
            proto->SetAttribute("ColludeGroupId", UintegerValue(0));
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
CrispAodvSim::IsInHonestWindow(Time now) const
{
    const double cycle  = std::max(1e-6, m_honestCycleSec);
    const double window = std::clamp(m_honestWindowSec, 0.0, cycle);
    const double phase  = std::fmod(now.GetSeconds(), cycle);
    return phase < window;
}

// Return the active stealth per-packet drop probability directly.
double
CrispAodvSim::GetStealthActiveDropRate() const
{
    return std::clamp(m_stealthDropRate, 0.0, 1.0);
}

void
CrispAodvSim::UpdateStealthAttackMode()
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
        Simulator::Schedule(Seconds(1.0), &CrispAodvSim::UpdateStealthAttackMode, this);
}

void
CrispAodvSim::ConfigureTraffic()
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
            "Tx", MakeBoundCallback(&CrispAodvSim::HandleAppTx, this, source, sink));

        PacketSinkHelper sinkHelper("ns3::UdpSocketFactory",
                                    InetSocketAddress(Ipv4Address::GetAny(), port));
        ApplicationContainer sinkApp = sinkHelper.Install(m_nodes.Get(sink));
        sinkApp.Start(Seconds(0.0));
        sinkApp.Stop(Seconds(m_simTime));
        sinkApp.Get(0)->TraceConnectWithoutContext(
            "Rx", MakeBoundCallback(&CrispAodvSim::HandleAppRx, this, source, sink));
    }
}

void
CrispAodvSim::HandleAppTx(CrispAodvSim* self,
                          uint32_t source,
                          uint32_t sink,
                          Ptr<const Packet> packet)
{
    ++self->m_appTxPackets;
    self->WriteDemoEvent("APP_TX", source, -1, sink, packet->GetUid(), packet->GetSize());
}

void
CrispAodvSim::HandleAppRx(CrispAodvSim* self,
                          uint32_t source,
                          uint32_t sink,
                          Ptr<const Packet> packet,
                          const Address& from)
{
    (void)from;
    ++self->m_appRxPackets;
    self->m_appRxBytes += packet->GetSize();
    self->WriteDemoEvent("APP_RX", sink, source, sink, packet->GetUid(), packet->GetSize());
}

uint32_t
CrispAodvSim::NodeIdFor(Ipv4Address address) const
{
    for (uint32_t i = 0; i < m_interfaces.GetN(); ++i)
    {
        if (m_interfaces.GetAddress(i) == address)
        {
            return i;
        }
    }
    return std::numeric_limits<uint32_t>::max();
}

void
CrispAodvSim::WriteDemoEvent(const std::string& event,
                             int32_t actor,
                             int32_t peer,
                             int32_t destination,
                             uint64_t packetUid,
                             uint32_t value)
{
    if (!m_eventTrace || !m_eventTraceStream.is_open())
    {
        return;
    }
    const uint32_t eventLimit = (event == "APP_TX" || event == "APP_RX") ? 2000 : 400;
    uint32_t& count = m_eventTraceCounts[event];
    if (event != "LOCAL_BLACKLIST" && count >= eventLimit)
    {
        return;
    }
    ++count;
    m_eventTraceStream << std::fixed << std::setprecision(6) << Simulator::Now().GetSeconds()
                       << ',' << event << ',' << actor << ',' << peer << ',' << destination
                       << ',' << packetUid << ',' << value << '\n';
}

void
CrispAodvSim::HandleProtocolDemoEvent(CrispAodvSim* self,
                                      std::string event,
                                      Ipv4Address actor,
                                      Ipv4Address peer,
                                      Ipv4Address destination,
                                      uint64_t packetUid,
                                      uint32_t value)
{
    const auto idOrUnknown = [self](Ipv4Address address) -> int32_t {
        const uint32_t id = self->NodeIdFor(address);
        return id == std::numeric_limits<uint32_t>::max() ? -1 : static_cast<int32_t>(id);
    };
    self->WriteDemoEvent(event,
                         idOrUnknown(actor),
                         idOrUnknown(peer),
                         idOrUnknown(destination),
                         packetUid,
                         value);
}

void
CrispAodvSim::TrackDetectionLatency()
{
    if (!m_enableCrisp && m_baselineMode == "none")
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

    Simulator::Schedule(Seconds(1), &CrispAodvSim::TrackDetectionLatency, this);
}

void
CrispAodvSim::DumpMobilityTrace()
{
    if (!m_mobilityTrace || !m_mobilityTraceStream.is_open())
    {
        return;
    }

    const double now = Simulator::Now().GetSeconds();
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<MobilityModel> model = m_nodes.Get(i)->GetObject<MobilityModel>();
        if (!model)
        {
            continue;
        }
        const Vector pos = model->GetPosition();
        const Vector vel = model->GetVelocity();
        m_mobilityTraceStream << std::fixed << std::setprecision(3)
                              << now << "," << i << "," << pos.x << "," << pos.y << "," << pos.z
                              << "," << vel.x << "," << vel.y << "," << vel.z
                              << "," << (m_colluderNodeIds.count(i) ? 1 : 0) << "\n";
    }
    m_mobilityTraceStream.flush();

    const double interval = std::max(0.1, m_mobilityTraceInterval);
    if (now + interval <= m_simTime + 1e-9)
    {
        Simulator::Schedule(Seconds(interval), &CrispAodvSim::DumpMobilityTrace, this);
    }
}

void
CrispAodvSim::HandleIpv4Tx(CrispAodvSim* self,
                           Ptr<const Packet> packet,
                           Ptr<Ipv4> ipv4,
                           uint32_t interface)
{
    (void)ipv4;
    (void)interface;
    Ptr<Packet> copy = packet->Copy();
    Ipv4Header ip;
    if (!copy->RemoveHeader(ip))
    {
        return;
    }
    if (ip.GetProtocol() != UdpL4Protocol::PROT_NUMBER)
    {
        return;
    }
    UdpHeader udp;
    if (copy->PeekHeader(udp))
    {
        if (udp.GetDestinationPort() == aodv::RoutingProtocol::AODV_PORT ||
            udp.GetSourcePort() == aodv::RoutingProtocol::AODV_PORT)
        {
            ++self->m_ctrlTxCount;
            const uint32_t payload =
                (copy->GetSize() >= udp.GetSerializedSize())
                    ? (copy->GetSize() - udp.GetSerializedSize())
                    : 0u;
            self->m_ctrlTxBytes += payload;
        }
    }
}

void
CrispAodvSim::HandleLocalDeliver(CrispAodvSim* self,
                                 const Ipv4Header& header,
                                 Ptr<const Packet> packet,
                                 uint32_t interface)
{
    (void)interface;
    if (header.GetProtocol() != UdpL4Protocol::PROT_NUMBER)
    {
        return;
    }
    UdpHeader udp;
    if (packet->PeekHeader(udp))
    {
        const uint16_t dstPort = udp.GetDestinationPort();
        if (dstPort >= 9000 && dstPort < 9200)
        {
            const uint8_t ttl = header.GetTtl();
            const uint32_t hops = (ttl <= 64) ? (64u - static_cast<uint32_t>(ttl) + 1u) : 1u;
            self->m_deliveredDataHopsSum += hops;
            ++self->m_deliveredDataCount;
        }
    }
}

void
CrispAodvSim::Report()
{
    m_flowMonitor->CheckForLostPackets();
    const auto stats = m_flowMonitor->GetFlowStats();

    double   delaySumSeconds = 0.0;
    uint64_t flowRxPackets   = 0;
    uint64_t flowTimesForwarded = 0;
    for (const auto& [flowId, st] : stats)
    {
        (void)flowId;
        flowRxPackets      += st.rxPackets;
        delaySumSeconds    += st.delaySum.GetSeconds();
        flowTimesForwarded += st.timesForwarded;
    }

    uint64_t totalDroppedByAttack = 0;
    uint64_t totalForgedReplies   = 0;
    uint64_t totalAuthFailures    = 0;
    uint64_t totalIntermZeroTag   = 0;
    uint64_t totalCryptoSign      = 0;
    uint64_t totalCryptoVerify    = 0;
    uint64_t totalCryptoHashes    = 0;
    double   totalCryptoMs        = 0.0;
    for (const auto& proto : m_colluderProtocols)
    {
        totalDroppedByAttack += proto->GetAttackDroppedPackets();
        totalForgedReplies   += proto->GetAttackForgedReplies();
    }
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (proto)
        {
            totalAuthFailures  += proto->GetCrispAuthFailures();
            totalIntermZeroTag += proto->GetCrispIntermediateZeroTagCount();
            totalCryptoSign    += proto->GetCryptoSignCount();
            totalCryptoVerify  += proto->GetCryptoVerifyCount();
            totalCryptoHashes  += proto->GetCryptoHashOps();
            totalCryptoMs      += proto->GetCryptoCpuMs();
        }
    }

    uint64_t totalConfirmations = 0;
    uint64_t totalRouteFlaps = 0;
    uint64_t totalMdaDataRoutes = 0;
    uint64_t totalMdaDataViaConfirmedMalicious = 0;
    uint64_t totalMdaRelaySelections = 0;
    uint64_t totalMdaMaliciousRelaySelections = 0;
    uint64_t totalMdaKinematicRejects = 0;
    uint64_t totalMdaRreqSuppressedBySpeed = 0;
    std::set<Ipv4Address> globallyBlacklisted;
    std::map<Ipv4Address, uint64_t> hardViolationsByAccused;
    std::map<Ipv4Address, uint64_t> mdaRelaySelectionsByNeighbor;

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
        totalMdaDataRoutes += proto->GetMdaDataRouteDecisions();
        totalMdaDataViaConfirmedMalicious += proto->GetMdaDataRoutesViaConfirmedMalicious();
        totalMdaRelaySelections += proto->GetMdaRelaySelections();
        totalMdaMaliciousRelaySelections += proto->GetMdaMaliciousRelaySelections();
        totalMdaKinematicRejects += proto->GetMdaKinematicRejects();
        totalMdaRreqSuppressedBySpeed += proto->GetMdaRreqSuppressedBySpeed();
        for (const auto& kv : proto->GetDbgHardViolationsMap())
        {
            hardViolationsByAccused[kv.first] += kv.second;
        }
        for (const auto& kv : proto->GetMdaRelaySelectionCounts())
        {
            mdaRelaySelectionsByNeighbor[kv.first] += kv.second;
        }
        const std::set<Ipv4Address> localConfirmed = proto->GetCrispConfirmedNeighbors();
        globallyBlacklisted.insert(localConfirmed.begin(), localConfirmed.end());
    }

    std::map<Ipv4Address, uint64_t> forgedByColluder;
    std::map<Ipv4Address, uint64_t> speedSuppressionsByColluder;
    for (uint32_t id : m_colluderNodeIds)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(id)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto)
        {
            continue;
        }
        Ipv4Address ip = m_interfaces.GetAddress(id);
        forgedByColluder[ip] = proto->GetAttackForgedReplies();
        speedSuppressionsByColluder[ip] = proto->GetMdaRreqSuppressedBySpeed();
    }

// Aggregate Stage 1-3 diagnostic counters across all nodes.
    ns3::aodv::RoutingProtocol::DbgCounters totalDbg{};
    uint64_t totalPendingGroups = 0;
    // Aggregate per-dst first-seq-setter maps from all nodes, then cross-ref with colluder IPs
    std::map<Ipv4Address, std::pair<Ipv4Address, uint32_t>> allFirstSeqSetters; // dst -> {setter, seq}
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto) continue;
        auto c = proto->GetDbgCounters();
        totalDbg.checkStage1Calls   += c.checkStage1Calls;
        totalDbg.check1HopInvA      += c.check1HopInvA;
        totalDbg.check1HopInvB      += c.check1HopInvB;
        totalDbg.check1SeqDecrement += c.check1SeqDecrement;
        totalDbg.check1SeqJump      += c.check1SeqJump;
        totalDbg.check1TokenFail    += c.check1TokenFail;
        totalDbg.check1Pass         += c.check1Pass;
        totalDbg.recordObsCalls     += c.recordObsCalls;
        totalDbg.recordObsHardViol  += c.recordObsHardViol;
        totalDbg.recordObsAnomaly   += c.recordObsAnomaly;
        totalDbg.seqDecAgainstHighBaseline += c.seqDecAgainstHighBaseline;
        totalDbg.seqDecAgainstLowBaseline  += c.seqDecAgainstLowBaseline;
        totalDbg.postPromotionDriftPoisonCount += c.postPromotionDriftPoisonCount;
        totalDbg.quorumPromotions += c.quorumPromotions;
        totalDbg.decayedQuorumPromotions += c.decayedQuorumPromotions;
        totalDbg.postPromotionJumpImmediate += c.postPromotionJumpImmediate;
        totalDbg.postPromotionJumpSuspicious += c.postPromotionJumpSuspicious;
        totalPendingGroups += proto->GetPendingGroupsCount();
        // Collect per-dst first-seq-setter entries (first writer wins across nodes)
        for (const auto& entry : proto->GetDbgFirstSeqMap())
        {
            if (allFirstSeqSetters.find(entry.first) == allFirstSeqSetters.end())
            {
                allFirstSeqSetters[entry.first] = {entry.second.setterIp, entry.second.seqValue};
            }
        }
    }

    // Build colluder IP set for cross-reference
    std::set<Ipv4Address> dbgColluderIps;
    for (uint32_t nodeId : m_colluderNodeIds)
    {
        if (nodeId < m_interfaces.GetN())
            dbgColluderIps.insert(m_interfaces.GetAddress(nodeId));
    }

    uint64_t firstSeqByColluder = 0;
    uint64_t firstSeqByHonest   = 0;
    uint64_t firstSeqHighByColluder = 0; // setter was colluder AND seq >= threshold
    uint64_t firstSeqHighByHonest   = 0; // setter was honest AND seq >= threshold
    for (const auto& [dst, entry] : allFirstSeqSetters)
    {
        bool setterIsColluder = dbgColluderIps.count(entry.first) > 0;
        bool seqIsHigh        = entry.second >= ns3::aodv::RoutingProtocol::DBG_HIGH_SEQ_THRESHOLD;
        if (setterIsColluder) ++firstSeqByColluder; else ++firstSeqByHonest;
        if (seqIsHigh && setterIsColluder) ++firstSeqHighByColluder;
        if (seqIsHigh && !setterIsColluder) ++firstSeqHighByHonest;
    }

    std::cout << "\n[DBG] Detection Pipeline Counters (all nodes, aggregated)\n";
    std::cout << "  CheckStage1 calls:        " << totalDbg.checkStage1Calls   << "\n";
    std::cout << "  Check1 HopInvA (hard):    " << totalDbg.check1HopInvA      << "\n";
    std::cout << "  Check1 HopInvB (anomaly): " << totalDbg.check1HopInvB      << "\n";
    std::cout << "  Check1 SeqDecrement:      " << totalDbg.check1SeqDecrement  << "\n";
    std::cout << "  Check1 SeqJump (drop):    " << totalDbg.check1SeqJump       << "\n";
    std::cout << "  Check1 TokenFail (drop):  " << totalDbg.check1TokenFail     << "\n";
    std::cout << "  Check1 Pass:              " << totalDbg.check1Pass           << "\n";
    std::cout << "  RecordObservation calls:  " << totalDbg.recordObsCalls      << "\n";
    std::cout << "  RecordObs HardViol:       " << totalDbg.recordObsHardViol   << "\n";
    std::cout << "  RecordObs Anomaly:        " << totalDbg.recordObsAnomaly    << "\n";
    std::cout << "\n[DBG] SeqDecrement Baseline Analysis (threshold=" << ns3::aodv::RoutingProtocol::DBG_HIGH_SEQ_THRESHOLD << ")\n";
    std::cout << "  SeqDec against HIGH baseline (>=threshold, likely forged): " << totalDbg.seqDecAgainstHighBaseline << "\n";
    std::cout << "  SeqDec against LOW  baseline (<threshold, likely legit):   " << totalDbg.seqDecAgainstLowBaseline  << "\n";
    std::cout << "  SeqDec caused by other nodes' post-promotion baseline drift: " << totalDbg.postPromotionDriftPoisonCount << "\n";
    std::cout << "\n[DBG] Section 12 (Revised) Quorum Baseline Authority Diagnostics\n";
    std::cout << "  Quorum promotions (inline, W>=1.6):             " << totalDbg.quorumPromotions << "\n";
    std::cout << "  Decayed quorum promotions (timer, W>=floor):    " << totalDbg.decayedQuorumPromotions << "\n";
    std::cout << "  Suspicious jumps/bootstrap held pending:        " << totalDbg.postPromotionJumpSuspicious << "\n";
    std::cout << "  Jumps within soft threshold (immediate update):  " << totalDbg.postPromotionJumpImmediate << "\n";
    std::cout << "  Pending groups still unresolved:               " << totalPendingGroups << "\n";

    uint64_t totalDownwardCorrections = 0;
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (proto) totalDownwardCorrections += proto->GetDbgDownwardCorrections();
    }
    std::cout << "\n[DBG] Section 14 Downward Baseline Re-Correction Diagnostics\n";
    std::cout << "  Downward baseline corrections applied (W>=1.6): " << totalDownwardCorrections << "\n";

    std::cout << "\n[DBG] First-Seq-Setter Cross-Reference (total unique dsts with first RREP accepted: " << allFirstSeqSetters.size() << ")\n";
    std::cout << "  First setter was a colluder:      " << firstSeqByColluder << "\n";
    std::cout << "  First setter was honest:          " << firstSeqByHonest   << "\n";
    std::cout << "  Colluder first + high seq:        " << firstSeqHighByColluder << " (poisoned baseline)\n";
    std::cout << "  Honest first + high seq:          " << firstSeqHighByHonest   << "\n";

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

    std::map<Ipv4Address, uint32_t> globallyBlacklistedHardViolations;
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (proto)
        {
            for (const auto& pair : proto->GetDbgHardViolationsMap())
            {
                globallyBlacklistedHardViolations[pair.first] += pair.second;
            }
        }
    }

    std::map<uint32_t, uint32_t> honestHardViolationsDist;
    for (const auto& addr : globallyBlacklisted)
    {
        if (colluderIps.count(addr) == 0)
        {
            uint32_t count = globallyBlacklistedHardViolations[addr];
            honestHardViolationsDist[count]++;
        }
    }

    std::cout << "\n[DBG] Distribution of hard violation hits among " << blacklistedHonestCount << " blacklisted honest nodes:\n";
    for (const auto& pair : honestHardViolationsDist)
    {
        std::cout << "  Nodes with exactly " << pair.first << " hard violation hit(s): " << pair.second << "\n";
    }

    // Per-observer Malicious transition detail for falsely-blacklisted honest nodes
    // Key: honest node IP -> map of (observerNodeId -> vector of (sumT, sumA, phiX) at each transition)
    std::map<Ipv4Address, std::map<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>>> honestTransitionDetails;
    for (uint32_t i = 0; i < m_numNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = m_nodes.Get(i)->GetObject<Ipv4>();
        Ptr<aodv::RoutingProtocol> proto =
            DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
        if (!proto) continue;
        for (const auto& kv : proto->GetDbgMaliciousTransitions())
        {
            Ipv4Address neighbor = kv.first;
            // Only track honest nodes (non-colluders) that ended up blacklisted
            if (colluderIps.count(neighbor) == 0 && globallyBlacklisted.count(neighbor) != 0)
            {
                honestTransitionDetails[neighbor][i] = kv.second;
            }
        }
    }

    std::cout << "\n[DBG] Per-observer Malicious trigger detail for " << blacklistedHonestCount << " falsely-blacklisted honest nodes:\n";
    for (const auto& nodeKv : honestTransitionDetails)
    {
        Ipv4Address honestIp = nodeKv.first;
        const auto& observerMap = nodeKv.second;
        uint32_t totalObserversFired = static_cast<uint32_t>(observerMap.size());
        std::cout << "  Honest node " << honestIp << ": triggered Malicious at " << totalObserversFired << " observer(s)\n";
        for (const auto& obsKv : observerMap)
        {
            uint32_t obsNodeId = obsKv.first;
            for (const auto& record : obsKv.second)
            {
                uint32_t st = record.first;
                uint32_t sa = record.second;
                double phiX = (st > 0) ? std::min(1.0, static_cast<double>(sa) / static_cast<double>(st)) : 0.0;
                std::cout << "    observer=" << obsNodeId
                          << " sumT=" << st << " sumA=" << sa
                          << " phiX=" << std::fixed << std::setprecision(3) << phiX << "\n";
            }
        }
    }

    // Network-level confusion matrix. A node is predicted malicious when at
    // least one observer has it actively blacklisted at the end of the run.
    const uint64_t totalColluders = static_cast<uint64_t>(m_colluderNodeIds.size());
    const uint64_t truePositive = blacklistedColluderCount;
    const uint64_t falsePositive = blacklistedHonestCount;
    const uint64_t falseNegative = totalColluders - truePositive;
    const uint64_t totalHonest = static_cast<uint64_t>(m_numNodes) - totalColluders;
    const uint64_t trueNegative = totalHonest - falsePositive;
    const double precision =
        (truePositive + falsePositive) > 0
            ? (100.0 * static_cast<double>(truePositive) /
               static_cast<double>(truePositive + falsePositive))
            : 0.0;
    const double recall =
        totalColluders > 0
            ? (100.0 * static_cast<double>(truePositive) / static_cast<double>(totalColluders))
            : 0.0;
    const double accuracy =
        m_numNodes > 0
            ? (100.0 * static_cast<double>(truePositive + trueNegative) /
               static_cast<double>(m_numNodes))
            : 0.0;
    const double falsePositiveRate =
        totalHonest > 0
            ? (100.0 * static_cast<double>(falsePositive) / static_cast<double>(totalHonest))
            : 0.0;
    const double specificity =
        totalHonest > 0
            ? (100.0 * static_cast<double>(trueNegative) / static_cast<double>(totalHonest))
            : 0.0;

    std::cout << "\n[CRISP] Results\n";
    std::cout << "  crispEnabled:              " << (m_enableCrisp   ? "true" : "false") << "\n";
    std::cout << "  mobilityFilterAodvEnabled:" << (m_enableMobilityFilterAodv ? "true" : "false") << "\n";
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
    std::cout << "  crispAuthFailures:        " << totalAuthFailures          << "\n";
    std::cout << "  crispConfirmations:        " << totalConfirmations        << "\n";
    std::cout << "  blacklistedColluderCount: " << blacklistedColluderCount  << "\n";
    std::cout << "  blacklistedHonestCount:   " << blacklistedHonestCount    << "\n";
    if (m_enableCrisp)
    {
        std::cout << "  truePositive:              " << truePositive << "\n";
        std::cout << "  falsePositive:             " << falsePositive << "\n";
        std::cout << "  trueNegative:              " << trueNegative << "\n";
        std::cout << "  falseNegative:             " << falseNegative << "\n";
        std::cout << "  detectionPrecision%:      "
                  << ((truePositive + falsePositive) > 0
                          ? std::to_string(precision)
                          : std::string("N/A"))
                  << "\n";
        std::cout << "  detectionRecall%:         "
                  << (totalColluders > 0 ? std::to_string(recall) : std::string("N/A"))
                  << "\n";
        std::cout << "  detectionAccuracy%:       " << std::fixed << std::setprecision(2) << accuracy
                  << "\n";
        std::cout << "  falsePositiveRate%:       " << std::fixed << std::setprecision(2)
                  << falsePositiveRate << "\n";
        std::cout << "  specificity%:             " << std::fixed << std::setprecision(2)
                  << specificity << "\n";
    }
    else
    {
        std::cout << "  truePositive:              N/A\n";
        std::cout << "  falsePositive:             N/A\n";
        std::cout << "  trueNegative:              N/A\n";
        std::cout << "  falseNegative:             N/A\n";
        std::cout << "  detectionPrecision%:      N/A\n";
        std::cout << "  detectionRecall%:         N/A\n";
        std::cout << "  detectionAccuracy%:       N/A\n";
        std::cout << "  falsePositiveRate%:       N/A\n";
        std::cout << "  specificity%:             N/A\n";
    }
    std::cout << "  suspicionLatencyS:        " << "-1 (unavailable)\n";
    std::cout << "  isolationLatencyS:        " << std::fixed << std::setprecision(2) << m_detectionLatencySeconds  << "\n";
    std::cout << "  routeFlaps:               " << totalRouteFlaps           << "\n";
    std::cout << "  mdaDataRouteDecisions:    " << totalMdaDataRoutes << "\n";
    std::cout << "  mdaDataViaConfirmedMalicious: " << totalMdaDataViaConfirmedMalicious << "\n";
    std::cout << "  mdaDataViaConfirmedMalicious%: "
              << std::fixed << std::setprecision(2)
              << (totalMdaDataRoutes > 0
                      ? (100.0 * static_cast<double>(totalMdaDataViaConfirmedMalicious) /
                         static_cast<double>(totalMdaDataRoutes))
                      : 0.0)
              << "\n";
    std::cout << "  mdaRelaySelections:       " << totalMdaRelaySelections << "\n";
    std::cout << "  mdaMaliciousRelaySelections: " << totalMdaMaliciousRelaySelections << "\n";
    std::cout << "  mdaMaliciousRelaySelection%: "
              << std::fixed << std::setprecision(2)
              << (totalMdaRelaySelections > 0
                      ? (100.0 * static_cast<double>(totalMdaMaliciousRelaySelections) /
                         static_cast<double>(totalMdaRelaySelections))
                      : 0.0)
              << "\n";
    std::cout << "  mdaKinematicRejects:      " << totalMdaKinematicRejects << "\n";
    std::cout << "  mdaRreqSuppressedBySpeed: " << totalMdaRreqSuppressedBySpeed << "\n";

    const double meanHopDelivered =
        m_deliveredDataCount > 0
            ? (static_cast<double>(m_deliveredDataHopsSum) /
               static_cast<double>(m_deliveredDataCount))
            : 0.0;
    const double meanHopFlowMon =
        flowRxPackets > 0
            ? (1.0 + static_cast<double>(flowTimesForwarded) /
                         static_cast<double>(flowRxPackets))
            : 0.0;
    std::cout << "  meanHopDelivered:         " << std::fixed << std::setprecision(4) << meanHopDelivered << "\n";
    std::cout << "  meanHopFlowMon:           " << std::fixed << std::setprecision(4) << meanHopFlowMon << "\n";
    std::cout << "  deliveredDataCount:       " << m_deliveredDataCount << "\n";
    std::cout << "  intermZeroTagCount:       " << totalIntermZeroTag << "\n";
    std::cout << "  cryptoSignCount:          " << totalCryptoSign << "\n";
    std::cout << "  cryptoVerifyCount:        " << totalCryptoVerify << "\n";
    std::cout << "  cryptoHashOps:            " << totalCryptoHashes << "\n";
    std::cout << "  cryptoCpuMs:              " << std::fixed << std::setprecision(3) << totalCryptoMs << "\n";
    std::cout << "  ctrlTxCount:              " << m_ctrlTxCount << "\n";
    std::cout << "  ctrlTxBytes:              " << m_ctrlTxBytes << "\n";

    if (!m_outCsv.empty())
    {
        std::ofstream f(m_outCsv, std::ios::out | std::ios::trunc);
        f << "tag,baselineMode,crisp,crispAuth,intermediateFallback,mda,attack,areaMax,numNodes,numGroups,colludersPerGroup,"
          << "dropRate,stealthAttack,forgeRrep,colludeTagShare,colludeQuorumAlign,rngRun,"
          << "txPackets,rxPackets,pdrPercent,avgDelayMs,throughputKbps,"
          << "meanHopDelivered,meanHopFlowMon,deliveredDataCount,"
          << "attackDroppedPackets,attackForgedReplies,crispAuthFailures,intermZeroTagCount,"
          << "tp,fp,tn,fn,precision,recall,accuracy,fpr,isolationLatencyS,routeFlaps,"
          << "ctrlTxCount,ctrlTxBytes,cryptoSignCount,cryptoVerifyCount,cryptoHashOps,cryptoCpuMs\n";
        f << m_tag << "," << m_baselineMode << "," << (m_enableCrisp ? 1 : 0) << "," << (m_crispAuthEnabled ? 1 : 0)
          << "," << (m_intermediateFallback ? 1 : 0)
          << "," << (m_enableMobilityFilterAodv ? 1 : 0) << "," << (m_enableAttack ? 1 : 0)
          << "," << m_areaMax << "," << m_numNodes << "," << m_numGroups << "," << m_colludersPerGroup
          << "," << (m_stealthAttack ? m_stealthDropRate : m_blackholeDropRate)
          << "," << (m_stealthAttack ? 1 : 0) << "," << (m_forgeRrep ? 1 : 0)
          << "," << (m_colludeTagShare ? 1 : 0) << "," << (m_colludeQuorumAlign ? 1 : 0)
          << "," << m_rngRun
          << "," << m_appTxPackets << "," << m_appRxPackets
          << "," << std::fixed << std::setprecision(4) << pdr
          << "," << avgDelayMs << "," << throughputKbps
          << "," << meanHopDelivered << "," << meanHopFlowMon << "," << m_deliveredDataCount
          << "," << totalDroppedByAttack << "," << totalForgedReplies << "," << totalAuthFailures
          << "," << totalIntermZeroTag
          << "," << truePositive << "," << falsePositive << "," << trueNegative << "," << falseNegative
          << "," << precision << "," << recall << "," << accuracy << "," << falsePositiveRate
          << "," << m_detectionLatencySeconds << "," << totalRouteFlaps
          << "," << m_ctrlTxCount << "," << m_ctrlTxBytes
          << "," << totalCryptoSign << "," << totalCryptoVerify << "," << totalCryptoHashes
          << "," << std::setprecision(3) << totalCryptoMs << "\n";
    }

    std::cout << "\n[MDA-DIAG] Per-colluder opportunity audit\n";
    std::cout << "  ip,forgedRreps,blacklisted,hardViolations,mdaRelaySelections,rreqSpeedSuppressions\n";
    for (uint32_t id : m_colluderNodeIds)
    {
        Ipv4Address ip = m_interfaces.GetAddress(id);
        std::cout << "  " << ip
                  << "," << forgedByColluder[ip]
                  << "," << (globallyBlacklisted.count(ip) ? 1 : 0)
                  << "," << hardViolationsByAccused[ip]
                  << "," << mdaRelaySelectionsByNeighbor[ip]
                  << "," << speedSuppressionsByColluder[ip]
                  << "\n";
    }
}

void
CrispAodvSim::Run()
{
    // Override default RNG run index for per-seed execution.
    RngSeedManager::SetRun(m_rngRun);
    ConfigureMobility();
    ConfigureWifi();
    ConfigureStack();
    ConfigureAttackers();
    ConfigureTraffic();

    m_flowMonitor = m_flowMonitorHelper.InstallAll();
    Config::ConnectWithoutContext("/NodeList/*/$ns3::Ipv4L3Protocol/Tx",
                                  MakeBoundCallback(&CrispAodvSim::HandleIpv4Tx, this));
    Config::ConnectWithoutContext("/NodeList/*/$ns3::Ipv4L3Protocol/LocalDeliver",
                                  MakeBoundCallback(&CrispAodvSim::HandleLocalDeliver, this));
    if (m_mobilityTrace)
    {
        std::string path = m_mobilityTracePath;
        if (path.empty())
        {
            std::ostringstream oss;
            oss << "experiment_results/mobility_trace_" << m_mobilityMode
                << "_seed" << m_rngRun
                << "_attack" << (m_enableAttack ? 1 : 0)
                << "_crisp" << (m_enableCrisp ? 1 : 0)
                << "_mda" << (m_enableMobilityFilterAodv ? 1 : 0)
                << ".csv";
            path = oss.str();
        }
        m_mobilityTraceStream.open(path, std::ios::out | std::ios::trunc);
        if (!m_mobilityTraceStream.is_open())
        {
            NS_FATAL_ERROR("Could not open mobility trace path: " << path);
        }
        m_mobilityTraceStream << "time,node,x,y,z,vx,vy,vz,colluder\n";
        Simulator::ScheduleNow(&CrispAodvSim::DumpMobilityTrace, this);
        NS_LOG_UNCOND("[CRISP] mobilityTracePath=" << path);
    }
    if (m_eventTrace)
    {
        std::string path = m_eventTracePath;
        if (path.empty())
        {
            std::ostringstream oss;
            oss << "experiment_results/event_trace_seed" << m_rngRun
                << "_attack" << (m_enableAttack ? 1 : 0)
                << "_crisp" << (m_enableCrisp ? 1 : 0)
                << "_mda" << (m_enableMobilityFilterAodv ? 1 : 0)
                << ".csv";
            path = oss.str();
        }
        m_eventTraceStream.open(path, std::ios::out | std::ios::trunc);
        if (!m_eventTraceStream.is_open())
        {
            NS_FATAL_ERROR("Could not open event trace path: " << path);
        }
        m_eventTraceStream << "time,event,actor,peer,destination,packetUid,value\n";
        NS_LOG_UNCOND("[CRISP] eventTracePath=" << path);
    }
    if (m_enableCrisp || m_baselineMode != "none")
    {
        Simulator::Schedule(Seconds(1), &CrispAodvSim::TrackDetectionLatency, this);
    }
    Simulator::Stop(Seconds(m_simTime));
    NS_LOG_UNCOND("[CRISP] start  crisp="       << m_enableCrisp
                  << "  mda="                 << m_enableMobilityFilterAodv
                  << "  attack="              << m_enableAttack
                  << "  colluders="           << m_colluderNodeIds.size()
                  << "  stealthAttack="       << m_stealthAttack);
    Simulator::Run();
    if (m_stealthTimer.IsPending())
    {
        m_stealthTimer.Cancel();
    }
    if (m_mobilityTraceStream.is_open())
    {
        m_mobilityTraceStream.close();
    }
    if (m_eventTraceStream.is_open())
    {
        m_eventTraceStream.close();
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

    CrispAodvSim sim;
    if (!sim.Configure(argc, argv))
    {
        return 1;
    }
    sim.Run();
    return 0;
}
