#pragma once

#include "ns3/aodv-module.h"
#include "ns3/internet-module.h"
#include "ns3/wifi-module.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <set>
#include <tuple>
#include <vector>

namespace ns3
{
class ResearchDefense
{
  public:
    static double TrustScore(double forwarding, double helloRatio, double history,
                             double recommendation, uint32_t recommenders, bool reciprocal)
    {
        const double contribution = reciprocal ? (recommenders ? 1.0 / recommenders : 0)
                                                : 0.1 * recommendation;
        return std::clamp(0.5 * forwarding + 0.3 * helloRatio + 0.1 * history + contribution,
                          0.0, 1.0);
    }

    struct Peer
    {
        uint64_t forwarded{0};
        uint64_t missed{0};
        uint64_t hellos{0};
        double firstHello{-1};
        double lastHello{-1};
        double history{1};
        double trust{1};
        std::map<uint32_t, double> recommendations;
    };

    void Start(NodeContainer nodes, NetDeviceContainer devices, Ipv4InterfaceContainer interfaces,
               const std::set<uint32_t>& attackers, bool tbmr, bool ofaOnly,
               const std::string& prefix, bool reciprocal, uint32_t budget, double timeout,
               bool literalProbability = false)
    {
        m_nodes = nodes;
        m_devices = devices;
        m_interfaces = interfaces;
        m_attackers = attackers;
        m_tbmr = tbmr;
        m_ofaOnly = ofaOnly;
        m_reciprocal = reciprocal;
        m_budget = budget;
        m_timeout = timeout;
        m_literalProbability = literalProbability;
        m_events.open(prefix + "_events.csv");
        m_events << "time,event,actor,peer,destination,uid,value\n";
        m_coverage.open(prefix + "_coverage.csv");
        m_coverage << "time,attacker,honestObservers,honestTotal\n";
        m_metrics.open(prefix + "_measurements.json");
        m_peers.resize(nodes.GetN());
        m_pending.resize(nodes.GetN());
        m_observations.resize(nodes.GetN());
        m_reportSequence.resize(nodes.GetN());
        for (uint32_t index = 0; index < nodes.GetN(); ++index)
        {
            auto ipv4 = nodes.Get(index)->GetObject<Ipv4>();
            auto protocol = DynamicCast<aodv::RoutingProtocol>(ipv4->GetRoutingProtocol());
            m_protocols.push_back(protocol);
            m_indices[interfaces.GetAddress(index)] = index;
            m_macIps[Mac48Address::ConvertFrom(devices.Get(index)->GetAddress())] = interfaces.GetAddress(index);
            protocol->TraceConnectWithoutContext("DemoEvent", MakeCallback(&ResearchDefense::Event, this));
            ipv4->TraceConnectWithoutContext("Tx", MakeBoundCallback(&ResearchDefense::Tx, this, index));
            if (tbmr || m_attackers.count(index))
            {
                devices.Get(index)->SetPromiscReceiveCallback(MakeCallback(&ResearchDefense::Promisc, this));
            }
            if (tbmr)
            {
                auto socket = Socket::CreateSocket(nodes.Get(index), UdpSocketFactory::GetTypeId());
                socket->SetAllowBroadcast(true);
                NS_ABORT_MSG_IF(socket->Bind(InetSocketAddress(Ipv4Address::GetAny(), 49001)) != 0,
                                "Cannot bind trust-report socket");
                socket->SetRecvCallback(MakeCallback(&ResearchDefense::ReportRx, this));
                m_sockets.push_back(socket);
                m_socketIndices[socket] = index;
            }
        }
        Sample();
    }

    void Finish()
    {
        Sample(false);
        uint64_t stageCalls = 0;
        uint64_t observations = 0;
        for (const auto& protocol : m_protocols)
        {
            stageCalls += protocol->ResearchStageCalls();
            observations += protocol->ResearchObservations();
        }
        NS_ABORT_MSG_IF(m_ofaOnly && (stageCalls || observations), "OFA-only executed behavioral checks");
        std::set<uint32_t> confirmed;
        for (uint32_t observer = 0; observer < m_nodes.GetN(); ++observer)
        {
            if (m_attackers.count(observer)) continue;
            const auto addresses = m_tbmr ? m_protocols[observer]->ResearchBanned()
                : m_protocols[observer]->GetCrispConfirmedNeighbors();
            for (const auto& address : addresses)
            {
                auto found = m_indices.find(address);
                if (found != m_indices.end()) confirmed.insert(found->second);
            }
        }
        uint32_t truePositives = 0;
        for (auto subject : confirmed) truePositives += m_attackers.count(subject);
        const auto falsePositives = confirmed.size() - truePositives;
        m_metrics << "{\"control_tx\":" << m_controlTx << ",\"aodv_payload_bytes\":" << m_controlBytes
                  << ",\"honest_observer_union_tp\":" << truePositives
                  << ",\"honest_observer_union_fp\":" << falsePositives
                  << ",\"honest_observer_union_recall\":";
        if (m_attackers.empty()) m_metrics << "null";
        else m_metrics << static_cast<double>(truePositives) / m_attackers.size();
        m_metrics << ",\"honest_observer_union_precision\":";
        if (confirmed.empty()) m_metrics << "null";
        else m_metrics << static_cast<double>(truePositives) / confirmed.size();
        m_metrics
                  << ",\"trust_report_tx\":" << m_reportTx << ",\"trust_report_payload_bytes\":" << m_reportBytes
                  << ",\"watchdog_forwarded\":" << m_forwarded << ",\"watchdog_timeouts\":" << m_missed
                  << ",\"stage1_calls\":" << stageCalls << ",\"observations\":" << observations
                  << ",\"replay_tx\":" << m_replayTx << ",\"replay_accepts\":" << m_replayAccepts
                  << ",\"replay_rejects\":" << m_replayRejects
                  << ",\"replay_first_hop_accepts\":" << m_firstHopAccepted.size()
                  << ",\"replay_first_hop_rejects\":" << m_firstHopRejected.size()
                  << ",\"replay_cache_waits\":" << m_cacheWaits
                  << ",\"tbmr_excluded_control_rx\":" << m_excludedControl
                  << ",\"tbmr_trusted_rreq_tx\":" << m_trustedRreq
                  << ",\"attackers\":[";
        bool separator = false;
        for (auto attacker : m_attackers)
        {
            if (separator) m_metrics << ',';
            separator = true;
            m_metrics << "{\"node\":" << attacker << ",\"first_confirmation_s\":"
                      << (m_first.count(attacker) ? m_first[attacker] : -1)
                      << ",\"first_attack_s\":" << (m_firstAttack.count(attacker) ? m_firstAttack[attacker] : -1)
                      << ",\"pre_confirmation_attack_drops\":" << m_beforeDrops[attacker]
                      << ",\"total_attack_drops\":" << m_allDrops[attacker]
                      << ",\"final_honest_observers\":" << m_finalCoverage[attacker] << '}';
        }
        m_metrics << "]}\n";
        m_metrics.close();
        m_events.flush();
        m_coverage.flush();
    }

  private:
    struct Pending
    {
        Ipv4Address neighbor;
        EventId timer;
    };

    static void Tx(ResearchDefense* self, uint32_t index, Ptr<const Packet> packet,
                   Ptr<Ipv4> ipv4, uint32_t interface)
    {
        if (interface == 0) return;
        auto copy = packet->Copy();
        Ipv4Header header;
        UdpHeader udp;
        if (!copy->RemoveHeader(header) || header.GetProtocol() != 17 || !copy->RemoveHeader(udp)) return;
        if (udp.GetSourcePort() == 654 || udp.GetDestinationPort() == 654)
        {
            ++self->m_controlTx;
            self->m_controlBytes += copy->GetSize();
        }
        if (udp.GetDestinationPort() == 49001)
        {
            ++self->m_reportTx;
            self->m_reportBytes += copy->GetSize();
        }
        if (!self->m_tbmr || header.GetTtl() <= 1 || udp.GetDestinationPort() < 9000 || udp.GetDestinationPort() >= 9100) return;
        const auto next = self->m_protocols[index]->ResearchNextHop(header.GetDestination());
        if (next == Ipv4Address() || next == header.GetDestination()) return;
        const auto uid = packet->GetUid();
        if (self->m_pending[index].count(uid)) return;
        auto timer = Simulator::Schedule(Seconds(self->m_timeout), &ResearchDefense::Timeout, self, index, uid);
        self->m_pending[index][uid] = {next, timer};
    }

    bool Promisc(Ptr<NetDevice> device, Ptr<const Packet> packet, uint16_t protocol,
                 const Address& source, const Address& destination, NetDevice::PacketType kind)
    {
        if (protocol != 0x0800 || !Mac48Address::IsMatchingType(source)) return true;
        uint32_t index = device->GetNode()->GetId();
        auto sender = m_macIps.find(Mac48Address::ConvertFrom(source));
        if (sender == m_macIps.end() || index >= m_peers.size()) return true;
        auto copy = packet->Copy();
        Ipv4Header header;
        UdpHeader udp;
        if (!copy->RemoveHeader(header) || header.GetProtocol() != 17 || !copy->RemoveHeader(udp)) return true;
        if (udp.GetSourcePort() == 654 || udp.GetDestinationPort() == 654)
        {
            aodv::TypeHeader type;
            if (copy->RemoveHeader(type) && type.Get() == aodv::AODVTYPE_RREP)
            {
                aodv::RrepHeader reply;
                copy->RemoveHeader(reply);
                if (m_attackers.count(index))
                {
                    if (reply.GetAuthTag() != 0 && reply.GetDst() != Ipv4Address())
                    {
                        for (auto attacker : m_attackers)
                        {
                            m_protocols[attacker]->ResearchSniffTag(reply.GetDst(),
                                                                    reply.GetDstSeqno(),
                                                                    reply.GetEpoch(),
                                                                    reply.GetAuthTag());
                        }
                    }
                }
                else if (m_tbmr && reply.GetDst() == reply.GetOrigin() && reply.GetDst() == sender->second)
                {
                    auto& peer = m_peers[index][sender->second];
                    const auto now = Simulator::Now().GetSeconds();
                    if (peer.firstHello < 0) peer.firstHello = now;
                    peer.lastHello = now;
                    ++peer.hellos;
                    m_protocols[index]->ResearchSetTrust(sender->second, peer.trust, false);
                }
            }
        }
        if (!m_tbmr || m_attackers.count(index)) return true;
        auto pending = m_pending[index].find(packet->GetUid());
        if (pending != m_pending[index].end() && pending->second.neighbor == sender->second)
        {
            pending->second.timer.Cancel();
            ++m_peers[index][sender->second].forwarded;
            ++m_forwarded;
            m_pending[index].erase(pending);
            Observation(index);
        }
        return true;
    }

    void Timeout(uint32_t index, uint64_t uid)
    {
        auto pending = m_pending[index].find(uid);
        if (pending == m_pending[index].end()) return;
        ++m_peers[index][pending->second.neighbor].missed;
        ++m_missed;
        m_pending[index].erase(pending);
        Observation(index);
    }

    void Observation(uint32_t index)
    {
        ++m_observations[index];
        const auto step = std::max(1u, m_budget / 5);
        if (m_observations[index] % step) return;
        for (auto& [address, peer] : m_peers[index])
        {
            const auto total = peer.forwarded + peer.missed;
            if (!total) continue;
            double recommendation = 0;
            uint32_t recommenders = 0;
            for (const auto& [reporter, value] : peer.recommendations)
            {
                auto reporterPeer = m_peers[index].find(Ipv4Address(reporter));
                if (reporterPeer == m_peers[index].end() || reporterPeer->second.trust < 0.7 ||
                    Simulator::Now().GetSeconds() - reporterPeer->second.lastHello > 3 ||
                    m_protocols[index]->ResearchIsBanned(Ipv4Address(reporter))) continue;
                recommendation += value;
                ++recommenders;
            }
            recommendation = recommenders ? recommendation / recommenders : 1;
            const double pfr = double(peer.forwarded) / total;
            const double expected = peer.firstHello < 0 ? 1 : 1 + Simulator::Now().GetSeconds() - peer.firstHello;
            const double ltp = std::min(1.0, peer.hellos / expected);
            peer.trust = TrustScore(pfr, ltp, peer.history, recommendation, recommenders, m_reciprocal);
            const double denominator = m_literalProbability ? 2 * peer.forwarded + 2 : total + 2;
            const double noncooperation = double(peer.missed) / denominator;
            const bool bad = peer.trust < 0.7 || noncooperation > 0.7;
            m_protocols[index]->ResearchSetTrust(address, peer.trust, bad);
            peer.history = 0.5 * peer.history + 0.5 * peer.trust;
            Broadcast(index, address, peer.trust, bad);
        }
    }

    void Broadcast(uint32_t index, Ipv4Address address, double trust, bool bad)
    {
        uint8_t bytes[13];
        bytes[0] = bad ? 1 : 0;
        const uint32_t fields[] = {address.Get(), uint32_t(std::clamp(trust, 0.0, 1.0) * 1000000), ++m_reportSequence[index]};
        for (uint32_t field = 0; field < 3; ++field)
            for (uint32_t octet = 0; octet < 4; ++octet)
                bytes[1 + field * 4 + octet] = uint8_t(fields[field] >> (24 - octet * 8));
        m_sockets[index]->SendTo(Create<Packet>(bytes, 13), 0,
                                 InetSocketAddress(Ipv4Address("255.255.255.255"), 49001));
    }

    void ReportRx(Ptr<Socket> socket)
    {
        Address source;
        while (auto packet = socket->RecvFrom(source))
        {
            if (packet->GetSize() != 13 || !InetSocketAddress::IsMatchingType(source)) continue;
            const auto index = m_socketIndices.at(socket);
            const auto sender = InetSocketAddress::ConvertFrom(source).GetIpv4();
            auto found = m_peers[index].find(sender);
            if (found == m_peers[index].end() || found->second.trust < 0.7 ||
                Simulator::Now().GetSeconds() - found->second.lastHello > 3 ||
                m_protocols[index]->ResearchIsBanned(sender)) continue;
            uint8_t bytes[13];
            packet->CopyData(bytes, 13);
            uint32_t fields[3]{};
            for (uint32_t field = 0; field < 3; ++field)
                for (uint32_t octet = 0; octet < 4; ++octet)
                    fields[field] = (fields[field] << 8) | bytes[1 + field * 4 + octet];
            const Ipv4Address subject(fields[0]);
            if (subject == m_interfaces.GetAddress(index) || fields[1] > 1000000 || bytes[0] > 1) continue;
            const auto key = std::make_tuple(index, sender.Get(), fields[0]);
            if (fields[2] <= m_reportSeen[key]) continue;
            m_reportSeen[key] = fields[2];
            m_peers[index][subject].recommendations[sender.Get()] = fields[1] / 1000000.0;
            if (bytes[0]) m_protocols[index]->ResearchSetTrust(subject, fields[1] / 1000000.0, true);
        }
    }

    void Event(std::string event, Ipv4Address actor, Ipv4Address peer, Ipv4Address destination,
               uint64_t uid, uint32_t value)
    {
        const double now = Simulator::Now().GetSeconds();
        m_events << now << ',' << event << ',' << actor << ',' << peer << ',' << destination << ',' << uid << ',' << value << '\n';
        if (event == "REPLAY_RREP_TX")
        {
            ++m_replayTx;
            m_replayPackets.insert(uid);
        }
        if (m_replayPackets.count(uid))
        {
            if (event == "OFA_ACCEPT") ++m_replayAccepts;
            if (event == "OFA_REJECT") ++m_replayRejects;
            const auto actorIndex = m_indices.find(actor);
            const auto peerIndex = m_indices.find(peer);
            if (actorIndex != m_indices.end() && peerIndex != m_indices.end() &&
                !m_attackers.count(actorIndex->second) && m_attackers.count(peerIndex->second))
            {
                if (event == "OFA_ACCEPT") m_firstHopAccepted.insert({uid, actorIndex->second});
                if (event == "OFA_REJECT") m_firstHopRejected.insert({uid, actorIndex->second});
            }
        }
        if (event == "REPLAY_CACHE_WAIT") ++m_cacheWaits;
        if (event == "TBMR_EXCLUDED_RX") ++m_excludedControl;
        if (event == "TBMR_TRUSTED_RREQ_TX") ++m_trustedRreq;
        auto found = m_indices.find(actor);
        if (found == m_indices.end() || !m_attackers.count(found->second)) return;
        const auto attacker = found->second;
        if (event == "MALICIOUS_RREP_TX" || event == "BLACKHOLE_DROP")
            if (!m_firstAttack.count(attacker)) m_firstAttack[attacker] = now;
        if (event == "BLACKHOLE_DROP")
        {
            Sample(false);
            ++m_allDrops[attacker];
            if (!m_first.count(attacker)) ++m_beforeDrops[attacker];
        }
    }

    void Sample(bool schedule = true)
    {
        for (auto attacker : m_attackers)
        {
            uint32_t count = 0;
            const auto address = m_interfaces.GetAddress(attacker);
            for (uint32_t observer = 0; observer < m_nodes.GetN(); ++observer)
            {
                if (m_attackers.count(observer)) continue;
                const bool detected = m_tbmr ? m_protocols[observer]->ResearchIsBanned(address)
                    : m_protocols[observer]->GetCrispConfirmedNeighbors().count(address) != 0;
                if (detected) ++count;
            }
            if (count && !m_first.count(attacker)) m_first[attacker] = Simulator::Now().GetSeconds();
            m_finalCoverage[attacker] = count;
            m_coverage << Simulator::Now().GetSeconds() << ',' << attacker << ',' << count << ','
                       << m_nodes.GetN() - m_attackers.size() << '\n';
        }
        if (schedule) Simulator::Schedule(Seconds(0.25), &ResearchDefense::Sample, this, true);
    }

    NodeContainer m_nodes;
    NetDeviceContainer m_devices;
    Ipv4InterfaceContainer m_interfaces;
    std::set<uint32_t> m_attackers;
    std::vector<Ptr<aodv::RoutingProtocol>> m_protocols;
    std::vector<std::map<Ipv4Address, Peer>> m_peers;
    std::vector<std::map<uint64_t, Pending>> m_pending;
    std::vector<uint64_t> m_observations;
    std::map<Ipv4Address, uint32_t> m_indices;
    std::map<Mac48Address, Ipv4Address> m_macIps;
    std::vector<Ptr<Socket>> m_sockets;
    std::map<Ptr<Socket>, uint32_t> m_socketIndices;
    std::map<std::tuple<uint32_t, uint32_t, uint32_t>, uint32_t> m_reportSeen;
    std::map<uint32_t, double> m_first;
    std::map<uint32_t, double> m_firstAttack;
    std::map<uint32_t, uint64_t> m_beforeDrops;
    std::map<uint32_t, uint64_t> m_allDrops;
    std::map<uint32_t, uint32_t> m_finalCoverage;
    std::set<uint64_t> m_replayPackets;
    std::set<std::pair<uint64_t, uint32_t>> m_firstHopAccepted;
    std::set<std::pair<uint64_t, uint32_t>> m_firstHopRejected;
    std::ofstream m_events;
    std::ofstream m_coverage;
    std::ofstream m_metrics;
    bool m_tbmr{false};
    bool m_ofaOnly{false};
    bool m_reciprocal{false};
    bool m_literalProbability{false};
    uint32_t m_budget{100};
    double m_timeout{1};
    std::vector<uint32_t> m_reportSequence;
    uint64_t m_controlTx{0}, m_controlBytes{0}, m_reportTx{0}, m_reportBytes{0};
    uint64_t m_forwarded{0}, m_missed{0}, m_replayTx{0}, m_replayAccepts{0}, m_replayRejects{0};
    uint64_t m_cacheWaits{0}, m_excludedControl{0}, m_trustedRreq{0};
};
}
