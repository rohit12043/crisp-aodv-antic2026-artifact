#!/usr/bin/env python3
"""Build isolated protocol variants against frozen ns-3 dependencies."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CHECKS = ('epoch_receive_checks', 'wireless_epoch_recovery', 'replay_blackhole_checks',
          'reputation_checks', 'sequence_path_checks', 'corroboration_wifi_checks', 'verifier_benchmark')


def sha(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def replace(text, old, new, count=1):
    if text.count(old) != count:
        raise RuntimeError(f"Source anchor changed: expected {count} occurrences of {old[:100]!r}")
    return text.replace(old, new)


def protocol(header, source):
    methods = '''
    void ResearchSetTrust(Ipv4Address address, double trust, bool bad)
    {
        if (bad) {
            m_researchBanned.insert(address);
            InvalidateNeighborRoutes(address);
        }
        if (!m_researchBanned.count(address)) {
            m_researchTrust[address] = trust;
            m_researchHeard[address] = Simulator::Now();
        }
    }
    bool ResearchIsBanned(Ipv4Address address) const { return m_researchBanned.count(address); }
    std::set<Ipv4Address> ResearchBanned() const { return m_researchBanned; }
    Ipv4Address ResearchNextHop(Ipv4Address destination)
    {
        RoutingTableEntry route;
        if (m_routingTable.LookupValidRoute(destination, route)) return route.GetNextHop();
        return Ipv4Address();
    }
    uint64_t ResearchStageCalls() const { return m_dbgCheckStage1Calls; }
    uint64_t ResearchObservations() const { return m_dbgRecordObsCalls; }
    void ResearchSniffTag(Ipv4Address dst, uint32_t seq, uint16_t epoch, uint64_t tag)
    {
        if (m_isBlackhole && m_useValidTagReplay && tag != 0 && CrispVerifyTag(dst, seq, epoch, tag)) {
            auto it = m_sniffedValidTags.find(dst);
            if (it == m_sniffedValidTags.end() || seq >= std::get<0>(it->second)) {
                m_sniffedValidTags[dst] = {seq, tag, epoch};
            }
        }
    }
'''
    header = replace(header, '    void InvalidateNeighborRoutes(Ipv4Address neighbor);',
                     methods + '\n    void InvalidateNeighborRoutes(Ipv4Address neighbor);')
    header = replace(header, '    bool m_enableCrisp;', '''    bool m_researchBehavior{true};
    bool m_researchTbmr{false};
    std::map<Ipv4Address, double> m_researchTrust;
    std::map<Ipv4Address, Time> m_researchHeard;
    std::set<Ipv4Address> m_researchBanned;
    bool m_enableCrisp;''')
    source = replace(source, '            .AddAttribute("EnableCrisp",', '''            .AddAttribute("ResearchBehaviorEnabled", "Run CRISP behavioral stages", BooleanValue(true),
                          MakeBooleanAccessor(&RoutingProtocol::m_researchBehavior), MakeBooleanChecker())
            .AddAttribute("ResearchTbmrEnabled", "Run TBMR route admission", BooleanValue(false),
                          MakeBooleanAccessor(&RoutingProtocol::m_researchTbmr), MakeBooleanChecker())
            .AddAttribute("EnableCrisp",''')
    source = replace(source, 'if (m_enableCrisp)\n', 'if (m_enableCrisp && m_researchBehavior)\n', 3)
    source = replace(source, 'if (m_enableCrisp && GetNeighborClass(previousHop)',
                     'if (m_enableCrisp && m_researchBehavior && GetNeighborClass(previousHop)')
    source = replace(source, '    m_dbgRecordObsCalls++;',
                     '    if (!m_researchBehavior) return;\n    m_dbgRecordObsCalls++;')
    source = replace(source, '    if (!m_enableCrisp)\n',
                     '    if (!m_enableCrisp || !m_researchBehavior)\n')
    source = replace(source, '    Ipv4Address sender = inetSourceAddr.GetIpv4();', '''    Ipv4Address sender = inetSourceAddr.GetIpv4();
    if (m_researchTbmr && m_researchBanned.count(sender)) {
        m_demoEventTrace("TBMR_EXCLUDED_RX", CrispSelfIp(), sender, Ipv4Address(), packet->GetUid(), 0);
        return;
    }''')
    source = replace(source, '    socket->SendTo(packet, 0, InetSocketAddress(destination, AODV_PORT));\n}', '''    if (m_researchTbmr) {
        TypeHeader type;
        packet->PeekHeader(type);
        if (type.Get() == AODVTYPE_RREQ) {
            for (const auto& [neighbor, trust] : m_researchTrust) {
                if (trust >= 0.7 && !m_researchBanned.count(neighbor) &&
                    Simulator::Now() - m_researchHeard[neighbor] <= Seconds(3)) {
                    m_demoEventTrace("TBMR_TRUSTED_RREQ_TX", CrispSelfIp(), neighbor, Ipv4Address(), packet->GetUid(), 0);
                    socket->SendTo(packet->Copy(), 0, InetSocketAddress(neighbor, AODV_PORT));
                }
            }
            return;
        }
    }
    socket->SendTo(packet, 0, InetSocketAddress(destination, AODV_PORT));
}''')
    source = replace(source, '        if (m_useValidTagReplay)\n        {', '''        if (m_useValidTagReplay)
        {
            if (!m_sniffedValidTags.count(rreqHeader.GetDst())) {
                m_demoEventTrace("REPLAY_CACHE_WAIT", CrispSelfIp(), src, rreqHeader.GetDst(), p->GetUid(), 0);
                return;
            }''')
    source = replace(source, '        if (sniffedTag != 0)', '''        if (sniffedTag != 0 && CrispVerifyTag(dst, sniffedSeq, sniffedEpoch, sniffedTag))''')
    source = replace(source, '            ++m_attackForgedReplies;', '''            ++m_attackForgedReplies;
            NS_ABORT_MSG_IF(m_useValidTagReplay && forgedRrep.GetAuthTag() == 0,
                            "Strict replay transmitted an unauthenticated fallback");
            if (m_useValidTagReplay)
                m_demoEventTrace("REPLAY_RREP_TX", CrispSelfIp(), src, rreqHeader.GetDst(),
                                 forgedPacket->GetUid(), forgedSeq);''')
    source = replace(source, '        CrispUpdateVerified(dst, sClaim, r, epoch);', '''        m_demoEventTrace("OFA_ACCEPT", CrispSelfIp(), previousHop, dst, p->GetUid(), sClaim);
        CrispUpdateVerified(dst, sClaim, r, epoch);''')
    source = replace(source, '    Ptr<UniformRandomVariable> rng = CreateObject<UniformRandomVariable>();', '''    Ptr<UniformRandomVariable> rng = CreateObject<UniformRandomVariable>();
    rng->SetStream(5000 + 65536 * (m_ipv4 ? m_ipv4->GetObject<Node>()->GetId() : 0) + m_crispEpoch);''')
    return header, source


def driver(source):
    source = '#include "defense.h"\n' + source
    source = replace(source, '    bool Configure(int argc, char** argv);', '    bool Configure(int argc, char** argv);')
    source = replace(source, '    uint32_t m_numNodes{40};', '''    std::string m_researchMode{"full"};
    std::string m_researchOutput{"research"};
    bool m_reciprocalRs{false};
    uint32_t m_researchBudget{100};
    double m_researchTimeout{1.0};
    ResearchDefense m_research;
    uint32_t m_numNodes{40};''')
    source = replace(source, '    cmd.Parse(argc, argv);', '''    cmd.AddValue("researchMode", "full, tbmr, ofa_only, ofa_off, replay_only, modified_aodv", m_researchMode);
    cmd.AddValue("researchOutput", "Output prefix", m_researchOutput);
    cmd.AddValue("reciprocalRs", "Use literal reciprocal recommendation count", m_reciprocalRs);
    cmd.AddValue("researchBudget", "TBMR observation block", m_researchBudget);
    cmd.AddValue("watchdogTimeout", "Forwarding watchdog timeout", m_researchTimeout);
    cmd.Parse(argc, argv);
    NS_ABORT_MSG_IF(m_researchBudget < 5 || m_researchTimeout <= 0, "Invalid research parameters");
    const std::set<std::string> modes{"full", "tbmr", "tbmr_literal", "ofa_only", "ofa_off", "replay_only", "modified_aodv"};
    NS_ABORT_MSG_IF(!modes.count(m_researchMode), "Unknown research mode");
    m_enableCrisp = m_researchMode != "tbmr" && m_researchMode != "tbmr_literal" && m_researchMode != "modified_aodv";
    m_crispAuthEnabled = m_researchMode != "ofa_off";
    m_useValidTagReplay = m_researchMode == "replay_only";''')
    source = replace(source, '    aodv.Set("EnableCrisp", BooleanValue(m_enableCrisp));', '''    aodv.Set("EnableCrisp", BooleanValue(m_enableCrisp));
    aodv.Set("ResearchBehaviorEnabled", BooleanValue(m_researchMode != "ofa_only"));
    aodv.Set("ResearchTbmrEnabled", BooleanValue(m_researchMode == "tbmr" || m_researchMode == "tbmr_literal"));''')
    source = replace(source, '    stack.Install(m_nodes);', '    stack.Install(m_nodes);\n    aodv.AssignStreams(m_nodes, 3000);')
    source = replace(source, '    mobility.Install(m_nodes);', '    mobility.Install(m_nodes);\n    mobility.AssignStreams(m_nodes, 1000);', 2)
    source = replace(source, '    m_devices = wifi.Install(phy, mac, m_nodes);',
                     '    m_devices = wifi.Install(phy, mac, m_nodes);\n    wifi.AssignStreams(m_devices, 2000);')
    source = replace(source, '    m_flowMonitor = m_flowMonitorHelper.InstallAll();', '''    m_research.Start(m_nodes, m_devices, m_interfaces, m_colluderNodeIds,
                     m_researchMode == "tbmr" || m_researchMode == "tbmr_literal", m_researchMode == "ofa_only", m_researchOutput,
                     m_reciprocalRs || m_researchMode == "tbmr_literal", m_researchBudget, m_researchTimeout,
                     m_researchMode == "tbmr_literal");
    m_flowMonitor = m_flowMonitorHelper.InstallAll();''')
    source = replace(source, '    Report();\n    Simulator::Destroy();',
                     '    m_research.Finish();\n    Report();\n    Simulator::Destroy();')
    return source


def build(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest_path = output / 'build.json'
    inputs = sorted((ROOT / 'src/aodv').rglob('*.cc')) + sorted((ROOT / 'src/aodv').rglob('*.h'))
    inputs += [ROOT / 'scratch/crisp-aodv.cc', HERE / 'build.py', HERE / 'defense.h', HERE / 'run.py', HERE / 'README.md',
               HERE / 'focused.py', HERE / 'vectors_sizes.cc', HERE / 'complete.py',
               HERE.parent / 'tbmr_drop_visibility_checks.cc']
    inputs += [HERE.parent / (name + '.cc') for name in CHECKS]
    inputs += [HERE / 'firmware_vectors.cc', ROOT / 'embedded/esp8266_ofa_benchmark/crisp_sha256.h',
               ROOT / 'embedded/esp8266_ofa_benchmark/esp8266_ofa_benchmark.ino']
    inputs += sorted(path for path in (ROOT / 'build/include/ns3').iterdir() if path.is_file())
    inputs += sorted(path for path in (ROOT / 'build/lib').glob('*.so*') if path.is_file())
    expected = {str(path.relative_to(ROOT)): sha(path) for path in inputs}
    if manifest_path.exists():
        previous = json.loads(manifest_path.read_text())
        if previous['inputs'] != expected:
            raise RuntimeError('Source changed. Select a new output folder.')
        for relative, checksum in previous['outputs'].items():
            if sha(output / relative) != checksum:
                raise RuntimeError('Frozen build changed: ' + relative)
        return previous
    source_folder = output / 'source'
    shutil.copytree(ROOT / 'src/aodv', source_folder / 'aodv', dirs_exist_ok=True)
    shutil.copy2(ROOT / 'scratch/crisp-aodv.cc', source_folder / 'original-driver.cc')
    for path in HERE.iterdir():
        if path.is_file(): shutil.copy2(path, source_folder / path.name)
    firmware_folder = source_folder / 'esp8266'
    firmware_folder.mkdir(exist_ok=True)
    for name in ('crisp_sha256.h', 'esp8266_ofa_benchmark.ino'):
        shutil.copy2(ROOT / 'embedded/esp8266_ofa_benchmark' / name, firmware_folder / name)
    library_folder = output / 'lib'
    library_folder.mkdir(exist_ok=True)
    for path in (ROOT / 'build/lib').glob('*.so*'):
        if path.is_file(): shutil.copy2(path.resolve(), library_folder / path.name)
    include = output / 'include/ns3'
    include.mkdir(parents=True, exist_ok=True)
    for path in (ROOT / 'build/include/ns3').iterdir():
        if path.is_file(): shutil.copy2(path.resolve(), include / path.name)
    header_path = source_folder / 'aodv/model/aodv-routing-protocol.h'
    code_path = source_folder / 'aodv/model/aodv-routing-protocol.cc'
    header, code = protocol(header_path.read_text(), code_path.read_text())
    header_path.write_text(header)
    code_path.write_text(code)
    for path in (source_folder / 'aodv').rglob('*.h'):
        destination = include / path.name
        if destination.exists() or destination.is_symlink(): destination.unlink()
        shutil.copy2(path, destination)
    driver_path = source_folder / 'driver.cc'
    driver_path.write_text(driver((ROOT / 'scratch/crisp-aodv.cc').read_text()))
    check_source = (HERE.parent / 'tbmr_drop_visibility_checks.cc').read_text()
    check_source = '#include "defense.h"\n' + check_source
    check_source = replace(check_source, '    static void Install(Ptr<RoutingProtocol> observer,', '''    static void SendControl(Ptr<RoutingProtocol> sender, Ipv4Address receiver, bool request)
    {
        auto packet = Create<Packet>();
        SocketIpTtlTag tag;
        tag.SetTtl(1);
        packet->AddPacketTag(tag);
        if (request) {
            RreqHeader header;
            header.SetDst(Ipv4Address("10.89.0.250"));
            header.SetOrigin(sender->CrispSelfIp());
            header.SetId(900);
            packet->AddHeader(header);
            packet->AddHeader(TypeHeader(AODVTYPE_RREQ));
        } else {
            RrepHeader header(0, 0, Ipv4Address("10.89.0.250"), 9999, receiver, Seconds(10));
            packet->AddHeader(header);
            packet->AddHeader(TypeHeader(AODVTYPE_RREP));
        }
        sender->m_socketAddresses.begin()->first->SendTo(packet, 0, InetSocketAddress(receiver, RoutingProtocol::AODV_PORT));
    }
    static void Install(Ptr<RoutingProtocol> observer,''')
    check_source = replace(check_source, '    bool dropping = true;', '    bool dropping = true;\n    std::string output{"checks"};\n    ResearchDefense defense;')
    check_source = replace(check_source, '    command.Parse(argc, argv);', '    command.AddValue("output", "Measurement prefix", output);\n    command.Parse(argc, argv);')
    check_source = replace(check_source, '    aodv.Set("EnableCrisp", BooleanValue(false));',
                           '    aodv.Set("EnableCrisp", BooleanValue(false));\n    aodv.Set("ResearchTbmrEnabled", BooleanValue(true));')
    check_source = replace(check_source, '    Simulator::Schedule(Seconds(1), [=]() {\n        aodv::CrispSoftDisconnectTest::Install(relay, destination, destination, 0);\n        aodv::CrispSoftDisconnectTest::Install(source, destination, relayAddress, 1);',
                           '    Simulator::Schedule(Seconds(1), [=]() {\n        aodv::CrispSoftDisconnectTest::Install(relay, destination, destination, 0);\n        aodv::CrispSoftDisconnectTest::Install(source, destination, relayAddress, 1);\n        aodv::CrispSoftDisconnectTest::Install(relay, interfaces.GetAddress(0), interfaces.GetAddress(0), 0);')
    check_source = replace(check_source, '    uint32_t ipv4DataDrops = 0;', '''    defense.Start(nodes, devices, interfaces, {1}, true, false, output, false, 100, 1.0);
    uint32_t ipv4DataDrops = 0;''')
    check_source = replace(check_source, '    Simulator::Schedule(Seconds(7), [=, &ipv4DataDrops]() {',
                           '    Simulator::Schedule(Seconds(7), [=, &ipv4DataDrops, &defense]() {')
    check_source = replace(check_source, '        const auto received = receiver->GetTotalRx() / 64;', '''        NS_ABORT_MSG_IF(source->ResearchIsBanned(relayAddress) != dropping, "Watchdog classification failed");
        source->ResearchSetTrust(relayAddress, 1.0, false);
        NS_ABORT_MSG_IF(source->ResearchIsBanned(relayAddress) != dropping, "Permanent exclusion failed");
        const auto received = receiver->GetTotalRx() / 64;''')
    check_source = replace(check_source, '    Simulator::Schedule(Seconds(8), [=]() {', '''    if (dropping) {
        Simulator::Schedule(Seconds(7.1), [=]() {
            aodv::CrispSoftDisconnectTest::Install(relay, interfaces.GetAddress(0), interfaces.GetAddress(0), 0);
        });
        Simulator::Schedule(Seconds(7.2), [=]() {
            aodv::CrispSoftDisconnectTest::SendControl(relay, interfaces.GetAddress(0), true);
        });
        Simulator::Schedule(Seconds(7.5), [=]() {
            aodv::CrispSoftDisconnectTest::SendControl(relay, interfaces.GetAddress(0), false);
        });
    }
    Simulator::Schedule(Seconds(8), [=]() {''')
    check_source = replace(check_source, '    Simulator::Stop(Seconds(12.1));', '''    Simulator::Schedule(Seconds(12), [&defense]() { defense.Finish(); });
    Simulator::Stop(Seconds(12.1));''')
    check_path = source_folder / 'checks.cc'
    check_path.write_text(check_source)
    binary_folder = output / 'bin'
    binary_folder.mkdir(exist_ok=True)
    common = ['g++', '-std=c++20', '-O2', '-DNS3_LOG_ENABLE', '-DNS3_ASSERT_ENABLE', '-I' + str(output / 'include')]
    libraries = ['-L' + str(library_folder)] + ['-lns3-dev-' + name + '-optimized' for name in
                  ('applications', 'flow-monitor', 'wifi', 'internet', 'mobility', 'network', 'core')]
    sources = sorted((source_folder / 'aodv/model').glob('*.cc'))
    sources += sorted((source_folder / 'aodv/helper').glob('*.cc'))
    commands = [common + ['-shared', '-fPIC', *map(str, sources), *libraries,
                         '-Wl,-rpath,$ORIGIN', '-o', str(library_folder / 'libreviewer-aodv.so')],
                common + [str(driver_path), '-lreviewer-aodv', *libraries,
                          '-Wl,-rpath,$ORIGIN/../lib', '-o', str(binary_folder / 'reviewer')]]
    commands.append(common + [str(check_path), '-lreviewer-aodv', *libraries,
                             '-Wl,-rpath,$ORIGIN/../lib', '-o', str(binary_folder / 'checks')])
    for name in (*CHECKS, 'vectors_sizes'):
        original = HERE / (name + '.cc') if name == 'vectors_sizes' else HERE.parent / (name + '.cc')
        snapshot = source_folder / (name + '.cc')
        shutil.copy2(original, snapshot)
        commands.append(common + [str(snapshot), '-lreviewer-aodv', *libraries,
                                 '-Wl,-rpath,$ORIGIN/../lib', '-o', str(binary_folder / name)])
    commands.append(['g++', '-std=c++20', '-O2', '-I' + str(firmware_folder),
                     str(source_folder / 'firmware_vectors.cc'), '-o', str(binary_folder / 'firmware_vectors')])
    environment = dict(os.environ, LD_LIBRARY_PATH=str(library_folder))
    with (output / 'build.log').open('w') as log:
        for command in commands:
            result = subprocess.run(command, stdout=log, stderr=log, env=environment)
            if result.returncode: raise RuntimeError('Build failed. See ' + str(output / 'build.log'))
    if {str(path.relative_to(ROOT)): sha(path) for path in inputs} != expected:
        raise RuntimeError('Source changed during build. Use a new output folder.')
    outputs = {str(path.relative_to(output)): sha(path) for folder in (source_folder, library_folder, binary_folder, output / 'include')
               for path in folder.rglob('*') if path.is_file()}
    manifest = {'inputs': expected, 'outputs': outputs, 'commands': commands,
                'compiler': subprocess.check_output(['g++', '--version'], text=True).splitlines()[0],
                'git_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()}
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest
