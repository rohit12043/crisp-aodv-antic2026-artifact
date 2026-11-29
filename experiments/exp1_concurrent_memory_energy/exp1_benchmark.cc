#include "ns3/aodv-module.h"
#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/wifi-module.h"

#include <chrono>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <malloc.h>
#include <sstream>
#include <vector>

using namespace ns3;
using namespace ns3::aodv;

namespace ns3
{
namespace aodv
{

struct CrispAnticExp1Bench
{
    static void PrintSizeofAndMemory(std::ostream& out, uint32_t kPeers)
    {
        out << "\n[MEMORY_SIZEOF]\n";
        out << "sizeof(RoutingProtocol)=" << sizeof(RoutingProtocol) << "\n";
        out << "sizeof(RoutingTable)=" << sizeof(RoutingTable) << "\n";
        out << "sizeof(RoutingTableEntry)=" << sizeof(RoutingTableEntry) << "\n";
        out << "sizeof(Neighbors)=" << sizeof(Neighbors) << "\n";
        out << "sizeof(Neighbors::Neighbor)=" << sizeof(Neighbors::Neighbor) << "\n";
        out << "sizeof(RrepHeader)=" << sizeof(RrepHeader) << "\n";
        out << "sizeof(RreqHeader)=" << sizeof(RreqHeader) << "\n";
        out << "sizeof(RoutingProtocol::ReputationObservation)=" << sizeof(RoutingProtocol::ReputationObservation) << "\n";
        out << "sizeof(RoutingProtocol::PendingQuorumEntry)=" << sizeof(RoutingProtocol::PendingQuorumEntry) << "\n";
        out << "sizeof(RoutingProtocol::DownwardChallengeEntry)=" << sizeof(RoutingProtocol::DownwardChallengeEntry) << "\n";
        out << "sizeof(RoutingProtocol::HardViolationGroup)=" << sizeof(RoutingProtocol::HardViolationGroup) << "\n";
        out << "sizeof(RoutingProtocol::CrispKinematics)=" << sizeof(RoutingProtocol::CrispKinematics) << "\n";
        out << "sizeof(RoutingProtocol::RrepRateEntry)=" << sizeof(RoutingProtocol::RrepRateEntry) << "\n";

        // Approximate std::map node overhead on 64-bit libstdc++ (32B _Rb_tree_node_base + key/val)
        const size_t rbNode = 32;
        const size_t ownerChainBytes = 10001ULL * sizeof(uint64_t) + 32ULL; // 80,008 + 32B seed
        const size_t perPeerAnchorBytes = rbNode + sizeof(std::pair<Ipv4Address, uint16_t>) + sizeof(uint64_t);
        const size_t perPeerKnownBytes = rbNode + sizeof(Ipv4Address) + sizeof(std::tuple<uint32_t, uint64_t, uint16_t>);
        const size_t perPeerLastTagBytes = rbNode + sizeof(Ipv4Address) + sizeof(std::pair<uint64_t, uint16_t>);
        const size_t perPeerWindowBytes = rbNode + sizeof(Ipv4Address) + 4 * sizeof(std::pair<uint32_t, uint32_t>) + 80;
        const size_t perPeerTokenBytes = rbNode + sizeof(Ipv4Address) + sizeof(double) + rbNode + sizeof(Ipv4Address) + sizeof(Time);
        const size_t perPeerRouteBytes = rbNode + sizeof(Ipv4Address) + sizeof(RoutingTableEntry);
        const size_t perPeerPendingBytes = rbNode + sizeof(Ipv4Address) + sizeof(RoutingProtocol::PendingQuorumEntry) + rbNode + 12;

        const size_t estPerPeerTotal = perPeerAnchorBytes + perPeerKnownBytes + perPeerLastTagBytes +
                                       perPeerWindowBytes + perPeerTokenBytes + perPeerRouteBytes +
                                       perPeerPendingBytes;
        const size_t estTotal = ownerChainBytes + static_cast<size_t>(kPeers) * estPerPeerTotal;
        out << "estimate_owner_chain_plus_seed_bytes=" << ownerChainBytes << "\n";
        out << "estimate_per_peer_state_bytes=" << estPerPeerTotal << "\n";
        out << "estimate_aggregate_k" << kPeers << "_bytes=" << estTotal << "\n";
    }

    struct BurstStats
    {
        uint32_t k{0};
        uint32_t rrepRx{0};
        uint32_t ofaAccept{0};
        uint32_t ofaReject{0};
        uint32_t routeUpdate{0};
        double firstRxMs{-1.0};
        double lastRxMs{-1.0};
        double burstSpanMs{0.0};
        double wallRecvUs{0.0};
        size_t heapDeltaBytes{0};
    };

    static void RunWifiBurst(uint32_t kSenders, bool singleAttackerFlood, BurstStats& st)
    {
        st = BurstStats{};
        st.k = kSenders;

        const uint32_t numNodes = singleAttackerFlood ? 2 : (kSenders + 1);
        NodeContainer nodes;
        nodes.Create(numNodes);

        MobilityHelper mobility;
        mobility.SetPositionAllocator("ns3::RandomDiscPositionAllocator",
                                      "X", StringValue("150.0"),
                                      "Y", StringValue("150.0"),
                                      "Rho", StringValue("ns3::UniformRandomVariable[Min=5.0|Max=60.0]"));
        mobility.SetMobilityModel("ns3::ConstantPositionMobilityModel");
        mobility.Install(nodes);

        WifiHelper wifi;
        wifi.SetStandard(WIFI_STANDARD_80211b);
        wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                     "DataMode", StringValue("DsssRate1Mbps"),
                                     "ControlMode", StringValue("DsssRate1Mbps"));
        YansWifiPhyHelper phy;
        YansWifiChannelHelper channel;
        channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
        channel.AddPropagationLoss("ns3::RangePropagationLossModel", "MaxRange", DoubleValue(250.0));
        phy.SetChannel(channel.Create());
        WifiMacHelper mac;
        mac.SetType("ns3::AdhocWifiMac");
        NetDeviceContainer devices = wifi.Install(phy, mac, nodes);

        AodvHelper aodv;
        aodv.Set("EnableCrisp", BooleanValue(true));
        aodv.Set("CrispAuthEnabled", BooleanValue(true));
        aodv.Set("EnableHello", BooleanValue(false));
        InternetStackHelper stack;
        stack.SetRoutingHelper(aodv);
        stack.Install(nodes);

        Ipv4AddressHelper addr;
        addr.SetBase("10.2.0.0", "255.255.0.0");
        Ipv4InterfaceContainer ifaces = addr.Assign(devices);

        std::vector<Ptr<RoutingProtocol>> protos(numNodes);
        for (uint32_t i = 0; i < numNodes; ++i)
        {
            protos[i] = DynamicCast<RoutingProtocol>(nodes.Get(i)->GetObject<Ipv4>()->GetRoutingProtocol());
            protos[i]->CrispInitChain();
        }
        protos[0]->CrispInstallKnownAnchors();

        struct TraceCtx
        {
            BurstStats* stats;
            Ipv4Address rxIp;
        } ctx{&st, ifaces.GetAddress(0)};

        auto cb = +[](TraceCtx* c, std::string ev, Ipv4Address actor, Ipv4Address peer,
                      Ipv4Address dst, uint64_t uid, uint32_t val) {
            (void)peer; (void)dst; (void)uid; (void)val;
            if (actor != c->rxIp) return;
            double nowMs = Simulator::Now().GetSeconds() * 1000.0;
            if (ev == "RREP_RX")
            {
                c->stats->rrepRx++;
                if (c->stats->firstRxMs < 0.0 || nowMs < c->stats->firstRxMs) c->stats->firstRxMs = nowMs;
                if (nowMs > c->stats->lastRxMs) c->stats->lastRxMs = nowMs;
            }
            else if (ev == "RREP_VALID")
            {
                c->stats->ofaAccept++;
            }
            else if (ev == "OFA_REJECT")
            {
                c->stats->ofaReject++;
            }
            else if (ev == "ROUTE_UPDATE")
            {
                c->stats->routeUpdate++;
            }
        };
        protos[0]->TraceConnectWithoutContext("DemoEvent", MakeBoundCallback(cb, &ctx));

        struct mallinfo2 miBefore = mallinfo2();

        // Resolve ARP sequentially before concurrent burst scheduling.
        for (uint32_t i = 1; i < numNodes; ++i)
        {
            Simulator::Schedule(Seconds(0.2 + 0.03 * i), [&, i]() {
                Ptr<Socket> sock = protos[i]->m_socketAddresses.begin()->first;
                Ptr<Packet> p = Create<Packet>(1);
                sock->SendTo(p, 0, InetSocketAddress(ifaces.GetAddress(0), 9999));
            });
        }

        // Stagger valid-burst senders by 0.5 ms so 802.11b contention is exercised across K.
        const uint32_t burstCount = kSenders;
        for (uint32_t m = 0; m < burstCount; ++m)
        {
            uint32_t senderIdx = singleAttackerFlood ? 1 : (m + 1);
            Time txTime = singleAttackerFlood ? Seconds(5.0) : Seconds(5.0 + 0.0005 * m);
            Simulator::Schedule(txTime, [&, senderIdx, m, singleAttackerFlood]() {
                Ptr<RoutingProtocol> sProto = protos[senderIdx];
                Ipv4Address dstIp = ifaces.GetAddress(senderIdx);
                uint32_t seq = singleAttackerFlood ? 9999 : 1;
                uint16_t epoch = singleAttackerFlood ? 0 : 1;
                uint64_t tag = 0;
                if (!singleAttackerFlood)
                {
                    tag = sProto->CrispComputeAuthTag(dstIp, seq, epoch);
                }
                RrepHeader rrep(0, 1, dstIp, seq, ifaces.GetAddress(0), Seconds(10));
                rrep.SetAuthTag(tag);
                rrep.SetEpoch(epoch);
                Ptr<Packet> pkt = Create<Packet>();
                SocketIpTtlTag ttl;
                ttl.SetTtl(64);
                pkt->AddPacketTag(ttl);
                pkt->AddHeader(rrep);
                pkt->AddHeader(TypeHeader(AODVTYPE_RREP));
                Ptr<Socket> sock = sProto->m_socketAddresses.begin()->first;
                sock->SendTo(pkt, 0, InetSocketAddress(ifaces.GetAddress(0), RoutingProtocol::AODV_PORT));
            });
        }

        auto t0 = std::chrono::steady_clock::now();
        Simulator::Stop(Seconds(12.0));
        Simulator::Run();
        auto t1 = std::chrono::steady_clock::now();

        struct mallinfo2 miAfter = mallinfo2();
        st.heapDeltaBytes = (miAfter.uordblks >= miBefore.uordblks) ? (miAfter.uordblks - miBefore.uordblks) : 0;
        st.wallRecvUs = std::chrono::duration<double, std::micro>(t1 - t0).count();
        st.burstSpanMs = (st.firstRxMs >= 0.0) ? (st.lastRxMs - st.firstRxMs) : 0.0;
        Simulator::Destroy();
    }

    static void RunIngressMicrobench(uint32_t k, const std::string& workload,
                                     double& outWallUs, double& outUsPerRrep,
                                     uint64_t& outAccept, uint64_t& outReject,
                                     size_t& outHeapDelta)
    {
        NodeContainer nodes;
        nodes.Create(k + 1);
        MobilityHelper mob;
        mob.SetMobilityModel("ns3::ConstantPositionMobilityModel");
        mob.Install(nodes);

        WifiHelper wifi;
        wifi.SetStandard(WIFI_STANDARD_80211b);
        YansWifiPhyHelper phy;
        YansWifiChannelHelper ch = YansWifiChannelHelper::Default();
        phy.SetChannel(ch.Create());
        WifiMacHelper mac;
        mac.SetType("ns3::AdhocWifiMac");
        NetDeviceContainer devs = wifi.Install(phy, mac, nodes);

        AodvHelper aodv;
        aodv.Set("EnableCrisp", BooleanValue(true));
        aodv.Set("CrispAuthEnabled", BooleanValue(true));
        aodv.Set("EnableHello", BooleanValue(false));
        InternetStackHelper stack;
        stack.SetRoutingHelper(aodv);
        stack.Install(nodes);

        Ipv4AddressHelper addr;
        addr.SetBase("10.3.0.0", "255.255.0.0");
        Ipv4InterfaceContainer ifaces = addr.Assign(devs);

        std::vector<Ptr<RoutingProtocol>> protos(k + 1);
        for (uint32_t i = 0; i <= k; ++i)
        {
            protos[i] = DynamicCast<RoutingProtocol>(nodes.Get(i)->GetObject<Ipv4>()->GetRoutingProtocol());
            protos[i]->CrispInitChain();
        }
        protos[0]->CrispInstallKnownAnchors();

        // Prime continuity state at sKnown=1 so valid_gap1 measures a 1-hash step.
        for (uint32_t i = 1; i <= k; ++i)
        {
            uint32_t seq1 = 1;
            uint16_t ep1 = 1;
            uint64_t tag1 = protos[i]->CrispComputeAuthTag(ifaces.GetAddress(i), seq1, ep1);
            RrepHeader r1(0, 1, ifaces.GetAddress(i), 1, ifaces.GetAddress(0), Seconds(10));
            r1.SetAuthTag(tag1);
            r1.SetEpoch(ep1);
            Ptr<Packet> p1 = Create<Packet>();
            SocketIpTtlTag t; t.SetTtl(64); p1->AddPacketTag(t);
            p1->AddHeader(r1);
            protos[0]->RecvReply(p1, ifaces.GetAddress(0), ifaces.GetAddress(i));
        }

        std::vector<Ptr<Packet>> packets;
        std::vector<Ipv4Address> senders;
        packets.reserve(k);
        senders.reserve(k);
        for (uint32_t i = 1; i <= k; ++i)
        {
            Ipv4Address dst = ifaces.GetAddress(i);
            uint32_t seq = 2;
            uint16_t ep = 1;
            uint64_t tag = 0;
            bool isForged = (workload == "zero_tag_forged") ||
                            (workload == "worst_case_forged") ||
                            (workload == "mixed_50_50" && (i % 2 == 0));
            if (!isForged)
            {
                tag = protos[i]->CrispComputeAuthTag(dst, seq, ep);
            }
            else if (workload == "worst_case_forged")
            {
                seq = 9999; // Exercises the worst-case 2(N-1)-hash rejection path.
                ep = 1;
                tag = 0xdeadbeefcafebabeULL;
            }
            else
            {
                seq = 1002;
                ep = 0;
                tag = 0;
            }
            RrepHeader rrep(0, 1, dst, seq, ifaces.GetAddress(0), Seconds(10));
            rrep.SetAuthTag(tag);
            rrep.SetEpoch(ep);
            Ptr<Packet> pkt = Create<Packet>();
            SocketIpTtlTag ttl; ttl.SetTtl(64); pkt->AddPacketTag(ttl);
            pkt->AddHeader(rrep);
            packets.push_back(pkt);
            senders.push_back(ifaces.GetAddress(i));
        }

        uint64_t failsBefore = protos[0]->GetCrispAuthFailures();
        struct mallinfo2 miBefore = mallinfo2();
        auto t0 = std::chrono::steady_clock::now();
        for (uint32_t i = 0; i < k; ++i)
        {
            protos[0]->RecvReply(packets[i], ifaces.GetAddress(0), senders[i]);
        }
        auto t1 = std::chrono::steady_clock::now();
        struct mallinfo2 miAfter = mallinfo2();

        uint64_t failsAfter = protos[0]->GetCrispAuthFailures();
        outReject = failsAfter - failsBefore;
        outAccept = k - outReject;
        outWallUs = std::chrono::duration<double, std::micro>(t1 - t0).count();
        outUsPerRrep = outWallUs / static_cast<double>(k);
        outHeapDelta = (miAfter.uordblks >= miBefore.uordblks) ? (miAfter.uordblks - miBefore.uordblks) : 0;

        Simulator::Destroy();
    }
};

} // namespace aodv
} // namespace ns3

int
main(int argc, char** argv)
{
    std::string outCsv = "";
    CommandLine cmd(__FILE__);
    cmd.AddValue("outCsv", "Output CSV path", outCsv);
    cmd.Parse(argc, argv);

    RngSeedManager::SetSeed(12345);
    RngSeedManager::SetRun(1);

    std::ostringstream report;
    for (uint32_t k : {20u, 50u, 100u})
    {
        CrispAnticExp1Bench::PrintSizeofAndMemory(report, k);
    }

    std::ostringstream csv;
    csv << "benchmark,workload,k,rreps_rx,ofa_accept,ofa_reject,route_updates,burst_span_ms,wall_us,us_per_rrep,throughput_rreps_per_s,heap_delta_bytes\n";

    // Multi-sender concurrent 802.11b RREP bursts.
    for (uint32_t k : {20u, 50u, 100u})
    {
        CrispAnticExp1Bench::BurstStats st;
        CrispAnticExp1Bench::RunWifiBurst(k, false, st);
        double tput = (st.wallRecvUs > 0.0) ? (st.rrepRx * 1e6 / st.wallRecvUs) : 0.0;
        csv << "wifi_multi_sender,valid_burst," << k << "," << st.rrepRx << "," << st.ofaAccept << ","
            << st.ofaReject << "," << st.routeUpdate << "," << std::fixed << std::setprecision(3)
            << st.burstSpanMs << "," << st.wallRecvUs << ","
            << (st.rrepRx ? st.wallRecvUs / st.rrepRx : 0.0) << "," << tput << "," << st.heapDeltaBytes << "\n";
    }

    // Single-attacker zero-tag RREP flood.
    for (uint32_t k : {20u, 50u, 100u})
    {
        CrispAnticExp1Bench::BurstStats st;
        CrispAnticExp1Bench::RunWifiBurst(k, true, st);
        double tput = (st.wallRecvUs > 0.0) ? (st.rrepRx * 1e6 / st.wallRecvUs) : 0.0;
        csv << "wifi_single_attacker,zero_tag_flood," << k << "," << st.rrepRx << "," << st.ofaAccept << ","
            << st.ofaReject << "," << st.routeUpdate << "," << std::fixed << std::setprecision(3)
            << st.burstSpanMs << "," << st.wallRecvUs << ","
            << (st.rrepRx ? st.wallRecvUs / st.rrepRx : 0.0) << "," << tput << "," << st.heapDeltaBytes << "\n";
    }

    // Direct RecvReply ingress throughput (median of 5 trials per workload and scale).
    for (const std::string& wl : {"valid_gap1", "mixed_50_50", "zero_tag_forged", "worst_case_forged"})
    {
        for (uint32_t k : {20u, 50u, 100u})
        {
            std::vector<double> walls;
            uint64_t acc = 0, rej = 0;
            size_t heapD = 0;
            for (int trial = 0; trial < 5; ++trial)
            {
                double w = 0, u = 0;
                CrispAnticExp1Bench::RunIngressMicrobench(k, wl, w, u, acc, rej, heapD);
                walls.push_back(w);
            }
            std::sort(walls.begin(), walls.end());
            double medWall = walls[2];
            double usPer = medWall / static_cast<double>(k);
            double tput = (medWall > 0.0) ? (k * 1e6 / medWall) : 0.0;
            csv << "ingress_recvreply," << wl << "," << k << "," << k << "," << acc << "," << rej
                << ",0,0.000," << std::fixed << std::setprecision(3) << medWall << ","
                << usPer << "," << tput << "," << heapD << "\n";
        }
    }

    std::cout << report.str() << "\n[CSV]\n" << csv.str();
    if (!outCsv.empty())
    {
        std::ofstream f(outCsv);
        f << csv.str();
    }
    return 0;
}
