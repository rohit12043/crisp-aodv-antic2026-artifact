#!/usr/bin/env python3
"""Isolated AODV source overlay for Phase 2 ANTIC experiments (Experiments 2-5)."""
from __future__ import annotations

from pathlib import Path


def _replace_once(text: str, target: str, replacement: str, label: str) -> str:
    if target not in text:
        raise RuntimeError(f"Overlay anchor missing ({label}): {target[:80]!r}")
    return text.replace(target, replacement, 1)


def apply_overlay(src_aodv: Path) -> None:
    """Apply isolated protocol hooks on copied src/aodv inside experiments/build/source/aodv."""
    phdr = src_aodv / "model" / "aodv-packet.h"
    pcc = src_aodv / "model" / "aodv-packet.cc"
    hdr = src_aodv / "model" / "aodv-routing-protocol.h"
    cc = src_aodv / "model" / "aodv-routing-protocol.cc"

    # Shoja (+20 B SHA-1) and SAODV (+128 B ECDSA-P256) packet header extensions.
    ptxt = phdr.read_text()
    ptxt = _replace_once(
        ptxt,
        "#include <iostream>\n#include <map>",
        "#include <array>\n#include <cstring>\n#include <iostream>\n#include <map>",
        "phdr_inc",
    )
    ptxt = _replace_once(
        ptxt,
        "    bool GetUnknownSeqno() const;\n",
        "    bool GetUnknownSeqno() const;\n"
        "    void SetShojaExt(bool f) { if (f) m_flags |= 0x01; else m_flags &= ~0x01; }\n"
        "    bool GetShojaExt() const { return (m_flags & 0x01) != 0; }\n"
        "    void SetSaodvExt(bool f) { if (f) m_flags |= 0x02; else m_flags &= ~0x02; }\n"
        "    bool GetSaodvExt() const { return (m_flags & 0x02) != 0; }\n"
        "    void SetShojaHash(const std::array<uint8_t, 20>& h) { m_shojaHash = h; }\n"
        "    const std::array<uint8_t, 20>& GetShojaHash() const { return m_shojaHash; }\n"
        "    void SetSaodvExtData(const std::array<uint8_t, 128>& d) { m_saodvExt = d; }\n"
        "    const std::array<uint8_t, 128>& GetSaodvExtData() const { return m_saodvExt; }\n",
        "phdr_rreq_methods",
    )
    ptxt = _replace_once(
        ptxt,
        "    uint32_t m_originSeqNo; ///< Source Sequence Number\n};",
        "    uint32_t m_originSeqNo; ///< Source Sequence Number\n"
        "    std::array<uint8_t, 20> m_shojaHash{};\n"
        "    std::array<uint8_t, 128> m_saodvExt{};\n};",
        "phdr_rreq_fields",
    )
    ptxt = _replace_once(
        ptxt,
        "    uint32_t GetMdaFloodingId() const { return m_mdaFloodingId; }\n",
        "    uint32_t GetMdaFloodingId() const { return m_mdaFloodingId; }\n"
        "    void SetShojaExt(bool f) { if (f) m_flags |= 0x01; else m_flags &= ~0x01; }\n"
        "    bool GetShojaExt() const { return (m_flags & 0x01) != 0; }\n"
        "    void SetSaodvExt(bool f) { if (f) m_flags |= 0x02; else m_flags &= ~0x02; }\n"
        "    bool GetSaodvExt() const { return (m_flags & 0x02) != 0; }\n"
        "    void SetShojaHash(const std::array<uint8_t, 20>& h) { m_shojaHash = h; }\n"
        "    const std::array<uint8_t, 20>& GetShojaHash() const { return m_shojaHash; }\n"
        "    void SetSaodvExtData(const std::array<uint8_t, 128>& d) { m_saodvExt = d; }\n"
        "    const std::array<uint8_t, 128>& GetSaodvExtData() const { return m_saodvExt; }\n",
        "phdr_rrep_methods",
    )
    ptxt = _replace_once(
        ptxt,
        "    uint32_t m_mdaFloodingId{0}; ///< MDA-AODV RREQ Flooding-ID extension.\n};",
        "    uint32_t m_mdaFloodingId{0}; ///< MDA-AODV RREQ Flooding-ID extension.\n"
        "    std::array<uint8_t, 20> m_shojaHash{};\n"
        "    std::array<uint8_t, 128> m_saodvExt{};\n};",
        "phdr_rrep_fields",
    )
    phdr.write_text(ptxt)

    pctxt = pcc.read_text()
    pctxt = _replace_once(
        pctxt,
        "uint32_t\nRreqHeader::GetSerializedSize() const\n{\n    return 23;\n}",
        "uint32_t\nRreqHeader::GetSerializedSize() const\n{\n"
        "    uint32_t sz = 23;\n"
        "    if (GetShojaExt()) sz += 20;\n"
        "    if (GetSaodvExt()) sz += 128;\n"
        "    return sz;\n}",
        "pcc_rreq_sz",
    )
    pctxt = _replace_once(
        pctxt,
        "    WriteTo(i, m_origin);\n    i.WriteHtonU32(m_originSeqNo);\n}",
        "    WriteTo(i, m_origin);\n    i.WriteHtonU32(m_originSeqNo);\n"
        "    if (GetShojaExt()) { i.Write(m_shojaHash.data(), 20); }\n"
        "    if (GetSaodvExt()) { i.Write(m_saodvExt.data(), 128); }\n}",
        "pcc_rreq_ser",
    )
    pctxt = _replace_once(
        pctxt,
        "    ReadFrom(i, m_origin);\n    m_originSeqNo = i.ReadNtohU32();\n\n    uint32_t dist = i.GetDistanceFrom(start);",
        "    ReadFrom(i, m_origin);\n    m_originSeqNo = i.ReadNtohU32();\n"
        "    if (GetShojaExt()) { i.Read(m_shojaHash.data(), 20); }\n"
        "    if (GetSaodvExt()) { i.Read(m_saodvExt.data(), 128); }\n\n    uint32_t dist = i.GetDistanceFrom(start);",
        "pcc_rreq_deser",
    )
    pctxt = _replace_once(
        pctxt,
        "    uint32_t size = GetHelloExtension() ? 61 : 29;\n"
        "    if (GetMdaFloodingIdExtension())\n"
        "    {\n"
        "        size += 4;\n"
        "    }\n"
        "    return size;\n"
        "}",
        "    if (GetShojaExt()) return 39; // 19B RFC3561 + 20B SHA-1\n"
        "    if (GetSaodvExt()) return 147; // 19B RFC3561 + 128B SAODV\n"
        "    uint32_t size = GetHelloExtension() ? 61 : 29;\n"
        "    if (GetMdaFloodingIdExtension())\n"
        "    {\n"
        "        size += 4;\n"
        "    }\n"
        "    return size;\n"
        "}",
        "pcc_rrep_sz",
    )
    pctxt = _replace_once(
        pctxt,
        "    i.WriteHtonU64(m_authTag);\n    i.WriteHtonU16(m_epoch);",
        "    if (GetShojaExt()) { i.Write(m_shojaHash.data(), 20); return; }\n"
        "    if (GetSaodvExt()) { i.Write(m_saodvExt.data(), 128); return; }\n"
        "    i.WriteHtonU64(m_authTag);\n    i.WriteHtonU16(m_epoch);",
        "pcc_rrep_ser",
    )
    pctxt = _replace_once(
        pctxt,
        "    m_authTag = i.ReadNtohU64();\n    m_epoch = i.ReadNtohU16();",
        "    if (GetShojaExt()) { i.Read(m_shojaHash.data(), 20); m_authTag = 0; m_epoch = 0; m_anchor = 0; m_mdaFloodingId = 0; return i.GetDistanceFrom(start); }\n"
        "    if (GetSaodvExt()) { i.Read(m_saodvExt.data(), 128); m_authTag = 0; m_epoch = 0; m_anchor = 0; m_mdaFloodingId = 0; return i.GetDistanceFrom(start); }\n"
        "    m_authTag = i.ReadNtohU64();\n    m_epoch = i.ReadNtohU16();",
        "pcc_rrep_deser",
    )
    pcc.write_text(pctxt)

    htxt = hdr.read_text()
    htxt = _replace_once(
        htxt,
        "#include <deque>",
        "#include <array>\n#include <deque>",
        "hdr_array_inc",
    )
    htxt = _replace_once(
        htxt,
        "    uint64_t GetCrispAuthFailures() const;",
        "    uint64_t GetCrispAuthFailures() const;\n"
        "    uint64_t GetCrispIntermediateZeroTagCount() const;\n"
        "    uint64_t GetCryptoSignCount() const;\n"
        "    uint64_t GetCryptoVerifyCount() const;\n"
        "    uint64_t GetCryptoHashOps() const;\n"
        "    double GetCryptoCpuMs() const;",
        "hdr_exp3_getter",
    )
    htxt = _replace_once(
        htxt,
        "    bool m_useValidTagReplay{false};",
        (
            "    bool m_useValidTagReplay{false};\n"
            "    bool m_forgeRrep{true};\n"
            "    bool m_colludeTagShare{false};\n"
            "    bool m_colludeQuorumAlign{false};\n"
            "    uint32_t m_colludeGroupId{0};\n"
            "    bool m_intermediateFallback{false};\n"
            "    uint64_t m_crispIntermediateZeroTagCount{0};\n"
            "    bool m_stage1Enabled{true};\n"
            "    bool m_stage2Enabled{true};\n"
            "    bool m_stage3Enabled{true};\n"
            "    std::string m_baselineMode{\"none\"};\n"
            "    bool m_baselineInited{false};\n"
            "    std::vector<std::array<uint8_t, 20>> m_shojaChain;\n"
            "    std::map<Ipv4Address, std::pair<uint32_t, std::array<uint8_t, 20>>> m_shojaCrit;\n"
            "    std::map<Ipv4Address, std::pair<uint32_t, std::array<uint8_t, 20>>> m_shojaPrevCrit;\n"
            "    std::set<Ipv4Address> m_shojaBlacklisted;\n"
            "    void* m_saodvPrivKey{nullptr};\n"
            "    uint64_t m_cryptoSignCount{0};\n"
            "    uint64_t m_cryptoVerifyCount{0};\n"
            "    uint64_t m_cryptoHashOps{0};\n"
            "    uint64_t m_cryptoTimeNs{0};\n"
            "    bool ShojaVerifyRreq(RreqHeader& h, Ipv4Address src);\n"
            "    void ShojaAdvanceRreq(RreqHeader& h);\n"
            "    bool ShojaVerifyRrep(const RrepHeader& h, Ipv4Address prev);\n"
            "    void ShojaAdvanceRrep(RrepHeader& h);\n"
            "    bool SaodvVerifyRreq(const RreqHeader& h, Ipv4Address src);\n"
            "    void SaodvAdvanceRreq(RreqHeader& h);\n"
            "    bool SaodvVerifyRrep(const RrepHeader& h, Ipv4Address prev);\n"
            "    void SaodvAdvanceRrep(RrepHeader& h);"
        ),
        "hdr_exp2_fields",
    )
    hdr.write_text(htxt)

    ctxt = cc.read_text()

    # Simulation attributes for threat variants, fallback, stage ablations, and baselines.
    ctxt = _replace_once(
        ctxt,
        '            .AddAttribute("UseValidTagReplay",\n'
        '                          "When true the blackhole node sniffs and replays observed valid OFA "\n'
        '                          "tags instead of sending tag=0, bypassing OFA so only behavioral "\n'
        '                          "stages can detect it.",\n'
        '                          BooleanValue(false),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_useValidTagReplay),\n'
        '                          MakeBooleanChecker())',
        '            .AddAttribute("UseValidTagReplay",\n'
        '                          "When true the blackhole node sniffs and replays observed valid OFA "\n'
        '                          "tags instead of sending tag=0, bypassing OFA so only behavioral "\n'
        '                          "stages can detect it.",\n'
        '                          BooleanValue(false),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_useValidTagReplay),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("ForgeRrep",\n'
        '                          "When false, blackhole acts as pure data-plane selective grayhole without forging RREPs.",\n'
        '                          BooleanValue(true),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_forgeRrep),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("ColludeTagShare",\n'
        '                          "Share sniffed OFA tags across colluder group.",\n'
        '                          BooleanValue(false),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_colludeTagShare),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("ColludeQuorumAlign",\n'
        '                          "Align forged seqnos across colluders to test Stage-3 quorum poisoning.",\n'
        '                          BooleanValue(false),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_colludeQuorumAlign),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("ColludeGroupId",\n'
        '                          "Colluder clique identifier.",\n'
        '                          UintegerValue(0),\n'
        '                          MakeUintegerAccessor(&RoutingProtocol::m_colludeGroupId),\n'
        '                          MakeUintegerChecker<uint32_t>())\n'
        '            .AddAttribute("IntermediateFallback",\n'
        '                          "If true, intermediate nodes without a verified m_crispKnown entry forward RREQ instead of replying with AuthTag=0.",\n'
        '                          BooleanValue(false),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_intermediateFallback),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("Stage1Enabled",\n'
        '                          "Ablation switch: enable Stage 1 RREP invariant & token bucket checks.",\n'
        '                          BooleanValue(true),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_stage1Enabled),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("Stage2Enabled",\n'
        '                          "Ablation switch: enable Stage 2 sliding-window scoring & blacklisting.",\n'
        '                          BooleanValue(true),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_stage2Enabled),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("Stage3Enabled",\n'
        '                          "Ablation switch: enable Stage 3 quorum baseline & kinematic scoring.",\n'
        '                          BooleanValue(true),\n'
        '                          MakeBooleanAccessor(&RoutingProtocol::m_stage3Enabled),\n'
        '                          MakeBooleanChecker())\n'
        '            .AddAttribute("BaselineMode",\n'
        '                          "Exp 5 baseline: none | shoja | saodv",\n'
        '                          StringValue("none"),\n'
        '                          MakeStringAccessor(&RoutingProtocol::m_baselineMode),\n'
        '                          MakeStringChecker())',
        "cc_tid_exp2",
    )

    # Shared state for colluding-clique experiments.
    ctxt = _replace_once(
        ctxt,
        "void\nRoutingProtocol::AddColluder(Ipv4Address addr)",
        "namespace {\n"
        "using SharedTagTuple = std::tuple<uint32_t, uint64_t, uint16_t>;\n"
        'std::map<uint32_t, std::map<Ipv4Address, SharedTagTuple>>& SharedColluderTags()\n'
        '{\n'
        '    static std::map<uint32_t, std::map<Ipv4Address, SharedTagTuple>> s_tags;\n'
        '    return s_tags;\n'
        '}\n'
        'std::map<uint32_t, std::map<Ipv4Address, uint32_t>>& SharedAlignedSeq()\n'
        '{\n'
        '    static std::map<uint32_t, std::map<Ipv4Address, uint32_t>> s_seq;\n'
        '    return s_seq;\n'
        '}\n'
        "} // namespace\n\n"
        "void\nRoutingProtocol::AddColluder(Ipv4Address addr)",
        "cc_shared_maps",
    )

    # Forged-RREP, colluder tag-sharing, and quorum-alignment hooks in RecvRequest.
    old_forged = (
        "    if (m_isBlackhole && !IsMyOwnAddress(rreqHeader.GetDst()))\n"
        "    {\n"
        "        uint32_t forgedSeq = std::max<uint32_t>(rreqHeader.GetDstSeqno() + 1000, m_seqNo + 1000);"
    )
    new_forged = (
        "    if (m_isBlackhole && m_forgeRrep && !IsMyOwnAddress(rreqHeader.GetDst()))\n"
        "    {\n"
        "        uint32_t forgedSeq = std::max<uint32_t>(rreqHeader.GetDstSeqno() + 1000, m_seqNo + 1000);\n"
        "        if (!m_useValidTagReplay && m_colludeQuorumAlign)\n"
        "        {\n"
        "            auto& alignMap = SharedAlignedSeq()[m_colludeGroupId];\n"
        "            uint32_t candidate = ((forgedSeq + 99u) / 100u) * 100u;\n"
        "            auto itA = alignMap.find(rreqHeader.GetDst());\n"
        "            if (itA != alignMap.end() && itA->second >= candidate)\n"
        "            {\n"
        "                forgedSeq = itA->second;\n"
        "            }\n"
        "            else\n"
        "            {\n"
        "                alignMap[rreqHeader.GetDst()] = candidate;\n"
        "                forgedSeq = candidate;\n"
        "            }\n"
        "        }"
    )
    ctxt = _replace_once(ctxt, old_forged, new_forged, "cc_recvreq_forgerrep")

    old_replay = (
        "        if (m_useValidTagReplay)\n"
        "        {\n"
        "            auto it = m_sniffedValidTags.find(rreqHeader.GetDst());\n"
        "            if (it != m_sniffedValidTags.end())\n"
        "            {\n"
        "                const auto& [sSeq, sTag, sEpoch] = it->second;\n"
        "                // Override the forged sequence to match the sniffed one — still\n"
        "                // inflated relative to honest nodes because attackers sniff recent\n"
        "                // high-seq RREPs, but now carries a valid chain element.\n"
        "                forgedSeq = sSeq;\n"
        "                forgedRrep.SetDstSeqno(forgedSeq);\n"
        "                forgedRrep.SetAuthTag(sTag);\n"
        "                forgedRrep.SetEpoch(sEpoch);\n"
        "            }\n"
        "            else\n"
        "            {\n"
        "                forgedRrep.SetAuthTag(0); // Zero tag until valid destination tuple is sniffed\n"
        "            }\n"
        "        }"
    )
    new_replay = (
        "        if (m_useValidTagReplay)\n"
        "        {\n"
        "            bool hasTuple = false;\n"
        "            SharedTagTuple chosen{0, 0, 0};\n"
        "            auto it = m_sniffedValidTags.find(rreqHeader.GetDst());\n"
        "            if (it != m_sniffedValidTags.end())\n"
        "            {\n"
        "                chosen = it->second;\n"
        "                hasTuple = true;\n"
        "            }\n"
        "            if (m_colludeTagShare)\n"
        "            {\n"
        "                auto& gmap = SharedColluderTags()[m_colludeGroupId];\n"
        "                auto git = gmap.find(rreqHeader.GetDst());\n"
        "                if (git != gmap.end())\n"
        "                {\n"
        "                    const auto& [gSeq, gTag, gEp] = git->second;\n"
        "                    const auto& [cSeq, cTag, cEp] = chosen;\n"
        "                    (void)cTag;\n"
        "                    if (!hasTuple || gEp > cEp || (gEp == cEp && gSeq > cSeq))\n"
        "                    {\n"
        "                        chosen = git->second;\n"
        "                        hasTuple = true;\n"
        "                    }\n"
        "                }\n"
        "            }\n"
        "            if (hasTuple)\n"
        "            {\n"
        "                const auto& [sSeq, sTag, sEpoch] = chosen;\n"
        "                forgedSeq = sSeq;\n"
        "                forgedRrep.SetDstSeqno(forgedSeq);\n"
        "                forgedRrep.SetAuthTag(sTag);\n"
        "                forgedRrep.SetEpoch(sEpoch);\n"
        "            }\n"
        "            else\n"
        "            {\n"
        "                forgedRrep.SetAuthTag(0); // Zero tag until valid destination tuple is sniffed\n"
        "            }\n"
        "        }"
    )
    ctxt = _replace_once(ctxt, old_replay, new_replay, "cc_recvreq_replay")

    # Propagate sniffed valid tags across colluder cliques in RecvReply.
    old_sniff = (
        "        if (sniffedTag != 0)\n"
        "        {\n"
        "            m_sniffedValidTags[dst] = {sniffedSeq, sniffedTag, sniffedEpoch};\n"
        "        }"
    )
    new_sniff = (
        "        if (sniffedTag != 0)\n"
        "        {\n"
        "            m_sniffedValidTags[dst] = {sniffedSeq, sniffedTag, sniffedEpoch};\n"
        "            if (m_colludeTagShare)\n"
        "            {\n"
        "                auto& gmap = SharedColluderTags()[m_colludeGroupId];\n"
        "                auto git = gmap.find(dst);\n"
        "                if (git == gmap.end())\n"
        "                {\n"
        "                    gmap[dst] = {sniffedSeq, sniffedTag, sniffedEpoch};\n"
        "                }\n"
        "                else\n"
        "                {\n"
        "                    const auto& [curSeq, curTag, curEp] = git->second;\n"
        "                    (void)curTag;\n"
        "                    if (sniffedEpoch > curEp || (sniffedEpoch == curEp && sniffedSeq > curSeq))\n"
        "                    {\n"
        "                        gmap[dst] = {sniffedSeq, sniffedTag, sniffedEpoch};\n"
        "                    }\n"
        "                }\n"
        "            }\n"
        "        }"
    )
    ctxt = _replace_once(ctxt, old_sniff, new_sniff, "cc_recvreply_sniff")

    # Intermediate-reply fallback check and zero-tag counter.
    ctxt = _replace_once(
        ctxt,
        "uint64_t\nRoutingProtocol::GetCrispAuthFailures() const\n{\n    return m_crispAuthFailures;\n}",
        "uint64_t\nRoutingProtocol::GetCrispAuthFailures() const\n{\n    return m_crispAuthFailures;\n}\n\n"
        "uint64_t\nRoutingProtocol::GetCrispIntermediateZeroTagCount() const\n{\n    return m_crispIntermediateZeroTagCount;\n}",
        "cc_zero_tag_getter",
    )
    ctxt = _replace_once(
        ctxt,
        "            if (!rreqHeader.GetDestinationOnly() && toDst.GetFlag() == VALID)\n"
        "            {\n"
        "                m_routingTable.LookupRoute(origin, toOrigin);\n"
        "                SendReplyByIntermediateNode(toDst,\n"
        "                                            toOrigin,\n"
        "                                            rreqHeader.GetId(),\n"
        "                                            rreqHeader.GetGratuitousRrep());\n"
        "                return;\n"
        "            }",
        "            if (!rreqHeader.GetDestinationOnly() && toDst.GetFlag() == VALID)\n"
        "            {\n"
        "                const bool missingKnown =\n"
        "                    m_enableCrisp && m_crispAuthEnabled && m_intermediateFallback &&\n"
        "                    (m_crispKnown.find(dst) == m_crispKnown.end());\n"
        "                if (!missingKnown)\n"
        "                {\n"
        "                    m_routingTable.LookupRoute(origin, toOrigin);\n"
        "                    SendReplyByIntermediateNode(toDst,\n"
        "                                                toOrigin,\n"
        "                                                rreqHeader.GetId(),\n"
        "                                                rreqHeader.GetGratuitousRrep());\n"
        "                    return;\n"
        "                }\n"
        "            }",
        "cc_intermediate_fallback",
    )
    ctxt = _replace_once(
        ctxt,
        "    else\n"
        "    {\n"
        "        rrepHeader.SetAuthTag(0); // Zero tag marks unverified intermediate reply\n"
        "        rrepHeader.SetEpoch(0);\n"
        "    }",
        "    else\n"
        "    {\n"
        "        ++m_crispIntermediateZeroTagCount;\n"
        "        rrepHeader.SetAuthTag(0); // Zero tag marks unverified intermediate reply\n"
        "        rrepHeader.SetEpoch(0);\n"
        "    }",
        "cc_intermediate_zero_tag_count",
    )

    # Stage 1-3 component ablation hooks.
    ctxt = _replace_once(
        ctxt,
        "    // Refill token bucket unconditionally on every RREP arrival.\n"
        "    UpdateTokenBucket(prev);",
        "    if (m_stage1Enabled)\n"
        "    {\n"
        "    // Refill token bucket unconditionally on every RREP arrival.\n"
        "    UpdateTokenBucket(prev);",
        "cc_stage1_begin",
    )
    ctxt = _replace_once(
        ctxt,
        "    m_tokenBucket[prev] = tokens - 1.0;\n"
        "    m_dbgCheck1Pass++;\n\n"
        "    bool baselineExists = (m_lastKnownSeq.find(dst) != m_lastKnownSeq.end());",
        "    m_tokenBucket[prev] = tokens - 1.0;\n"
        "    }\n\n"
        "    m_dbgCheck1Pass++;\n\n"
        "    if (!m_stage3Enabled)\n"
        "    {\n"
        "        uint32_t cur = 0;\n"
        "        auto itK = m_lastKnownSeq.find(dst);\n"
        "        if (itK != m_lastKnownSeq.end()) cur = itK->second;\n"
        "        if (seq > cur) m_lastKnownSeq[dst] = seq;\n"
        "        return true;\n"
        "    }\n\n"
        "    bool baselineExists = (m_lastKnownSeq.find(dst) != m_lastKnownSeq.end());",
        "cc_stage1_end_stage3_bypass",
    )
    ctxt = _replace_once(
        ctxt,
        "RoutingProtocol::RecordObservation(const ReputationObservation& obs)\n"
        "{\n"
        "    NS_LOG_FUNCTION(this << obs.previousHop);\n"
        "    m_dbgRecordObsCalls++;",
        "RoutingProtocol::RecordObservation(const ReputationObservation& obs)\n"
        "{\n"
        "    NS_LOG_FUNCTION(this << obs.previousHop);\n"
        "    if (!m_stage2Enabled) { return; }\n"
        "    m_dbgRecordObsCalls++;",
        "cc_stage2_record",
    )
    ctxt = _replace_once(
        ctxt,
        "        if (obs.isSeqDecrement && IsCorroboratorEligible(neighbor))",
        "        if (m_stage3Enabled && obs.isSeqDecrement && IsCorroboratorEligible(neighbor))",
        "cc_stage3_downward",
    )
    ctxt = _replace_once(
        ctxt,
        "RoutingProtocol::EvalWindowBoundary()\n"
        "{\n"
        "    NS_LOG_FUNCTION(this);\n\n"
        "    Time now = Simulator::Now();",
        "RoutingProtocol::EvalWindowBoundary()\n"
        "{\n"
        "    NS_LOG_FUNCTION(this);\n"
        "    if (!m_stage2Enabled) { return; }\n\n"
        "    Time now = Simulator::Now();",
        "cc_stage2_eval",
    )
    ctxt = _replace_once(
        ctxt,
        "RoutingProtocol::EvalTimerExpire()\n"
        "{\n"
        "    NS_LOG_FUNCTION(this);\n"
        "    \n"
        "    std::set<Ipv4Address> activeNextHops;",
        "RoutingProtocol::EvalTimerExpire()\n"
        "{\n"
        "    NS_LOG_FUNCTION(this);\n"
        "    if (m_stage3Enabled)\n"
        "    {\n"
        "    std::set<Ipv4Address> activeNextHops;",
        "cc_stage3_timer_begin",
    )
    ctxt = _replace_once(
        ctxt,
        "        ++it;\n"
        "    }\n"
        "    \n"
        "    m_evalTimer.Schedule(m_evalTimerInterval);",
        "        ++it;\n"
        "    }\n"
        "    }\n"
        "    \n"
        "    m_evalTimer.Schedule(m_evalTimerInterval);",
        "cc_stage3_timer_end",
    )

    # Shoja (2011) and SAODV (ECDSA-P256) baseline implementations.
    ctxt = _replace_once(
        ctxt,
        '#include "aodv-routing-protocol.h"',
        '#include "aodv-routing-protocol.h"\n'
        '#include "ns3/string.h"\n'
        '#include <chrono>\n'
        '#include <openssl/bn.h>\n'
        '#include <openssl/ecdsa.h>\n'
        '#include <openssl/evp.h>\n'
        '#include <openssl/rand.h>\n'
        '#include <openssl/sha.h>',
        "cc_openssl_inc",
    )
    ctxt = _replace_once(
        ctxt,
        "uint64_t\nRoutingProtocol::GetCrispIntermediateZeroTagCount() const\n{\n    return m_crispIntermediateZeroTagCount;\n}",
        "uint64_t\nRoutingProtocol::GetCrispIntermediateZeroTagCount() const\n{\n    return m_crispIntermediateZeroTagCount;\n}\n"
        "uint64_t RoutingProtocol::GetCryptoSignCount() const { return m_cryptoSignCount; }\n"
        "uint64_t RoutingProtocol::GetCryptoVerifyCount() const { return m_cryptoVerifyCount; }\n"
        "uint64_t RoutingProtocol::GetCryptoHashOps() const { return m_cryptoHashOps; }\n"
        "double RoutingProtocol::GetCryptoCpuMs() const { return static_cast<double>(m_cryptoTimeNs) / 1e6; }",
        "cc_exp5_getters",
    )

    saodv_shoja_helpers = r"""
namespace {
constexpr uint32_t SHOJA_A = 1000u;
constexpr uint32_t SHOJA_B = 16u;
constexpr uint32_t SHOJA_ROOT_ORD = (SHOJA_A + 1u) * SHOJA_B;
constexpr uint32_t SAODV_MAX_HOP = 35u;

std::map<Ipv4Address, std::array<uint8_t, 20>>& ShojaRootRegistry()
{
    static std::map<Ipv4Address, std::array<uint8_t, 20>> reg;
    return reg;
}

std::map<Ipv4Address, EVP_PKEY*>& SaodvPubRegistry()
{
    static std::map<Ipv4Address, EVP_PKEY*> reg;
    return reg;
}

inline void Sha1Once(const uint8_t in[20], uint8_t out[20])
{
    SHA1(in, 20, out);
}

inline void Sha256Once(const uint8_t in[32], uint8_t out[32])
{
    SHA256(in, 32, out);
}

void BuildRreqSignPayload(const RreqHeader& h, const uint8_t topHash[32], uint8_t out[53])
{
    out[0] = 1;
    out[1] = h.GetGratuitousRrep() ? 1 : 0;
    uint32_t id = h.GetId();
    uint32_t dst = h.GetDst().Get();
    uint32_t org = h.GetOrigin().Get();
    uint32_t oseq = h.GetOriginSeqno();
    std::memcpy(out + 2, &id, 4);
    std::memcpy(out + 6, &dst, 4);
    std::memcpy(out + 10, &org, 4);
    std::memcpy(out + 14, &oseq, 4);
    out[18] = static_cast<uint8_t>(SAODV_MAX_HOP);
    std::memcpy(out + 19, topHash, 32);
    out[51] = 0;
    out[52] = 0;
}

void BuildRrepSignPayload(const RrepHeader& h, const uint8_t topHash[32], uint8_t out[53])
{
    out[0] = 2;
    out[1] = 0;
    uint32_t dst = h.GetDst().Get();
    uint32_t dseq = h.GetDstSeqno();
    uint32_t org = h.GetOrigin().Get();
    uint32_t lt = static_cast<uint32_t>(h.GetLifeTime().GetMilliSeconds());
    std::memcpy(out + 2, &dst, 4);
    std::memcpy(out + 6, &dseq, 4);
    std::memcpy(out + 10, &org, 4);
    std::memcpy(out + 14, &lt, 4);
    out[18] = static_cast<uint8_t>(SAODV_MAX_HOP);
    std::memcpy(out + 19, topHash, 32);
    out[51] = 0;
    out[52] = 0;
}

bool EcdsaSign53(EVP_PKEY* pkey, const uint8_t msg[53], uint8_t sigOut[64])
{
    if (!pkey) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    size_t derLen = 0;
    uint8_t der[80]{};
    bool ok = false;
    if (ctx && EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
        EVP_DigestSign(ctx, nullptr, &derLen, msg, 53) == 1 && derLen <= sizeof(der) &&
        EVP_DigestSign(ctx, der, &derLen, msg, 53) == 1)
    {
        const unsigned char* p = der;
        ECDSA_SIG* esig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(derLen));
        if (esig)
        {
            const BIGNUM* r = nullptr;
            const BIGNUM* s = nullptr;
            ECDSA_SIG_get0(esig, &r, &s);
            if (r && s && BN_bn2binpad(r, sigOut, 32) == 32 && BN_bn2binpad(s, sigOut + 32, 32) == 32)
            {
                ok = true;
            }
            ECDSA_SIG_free(esig);
        }
    }
    if (ctx) EVP_MD_CTX_free(ctx);
    return ok;
}

bool EcdsaVerify53(EVP_PKEY* pub, const uint8_t msg[53], const uint8_t sigIn[64])
{
    if (!pub) return false;
    ECDSA_SIG* esig = ECDSA_SIG_new();
    BIGNUM* r = BN_bin2bn(sigIn, 32, nullptr);
    BIGNUM* s = BN_bin2bn(sigIn + 32, 32, nullptr);
    if (!esig || !r || !s || ECDSA_SIG_set0(esig, r, s) != 1)
    {
        if (esig) ECDSA_SIG_free(esig);
        else { if (r) BN_free(r); if (s) BN_free(s); }
        return false;
    }
    uint8_t der[80]{};
    unsigned char* p = der;
    int derLen = i2d_ECDSA_SIG(esig, &p);
    ECDSA_SIG_free(esig);
    if (derLen <= 0) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = (ctx &&
               EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pub) == 1 &&
               EVP_DigestVerify(ctx, der, static_cast<size_t>(derLen), msg, 53) == 1);
    if (ctx) EVP_MD_CTX_free(ctx);
    return ok;
}
} // namespace
"""

    ctxt = _replace_once(
        ctxt,
        "void\nRoutingProtocol::AddColluder(Ipv4Address addr)",
        saodv_shoja_helpers + "\nvoid\nRoutingProtocol::AddColluder(Ipv4Address addr)",
        "cc_exp5_helpers",
    )

    shoja_saodv_methods = r"""
bool RoutingProtocol::ShojaVerifyRreq(RreqHeader& h, Ipv4Address src)
{
    if (!h.GetShojaExt() || m_shojaBlacklisted.count(src)) return false;
    auto t0 = std::chrono::steady_clock::now();
    const Ipv4Address org = h.GetOrigin();
    const uint32_t seq = h.GetOriginSeqno();
    const uint32_t rawHop = h.GetHopCount();
    if (seq > SHOJA_A || rawHop >= SHOJA_B) return false;
    const uint32_t claimedOrd = (SHOJA_A - seq) * SHOJA_B + rawHop;
    auto itRoot = ShojaRootRegistry().find(org);
    if (itRoot == ShojaRootRegistry().end()) return false;

    uint32_t targetOrd = SHOJA_ROOT_ORD;
    std::array<uint8_t, 20> targetDig = itRoot->second;
    auto itCrit = m_shojaCrit.find(org);
    if (itCrit != m_shojaCrit.end())
    {
        if (claimedOrd <= itCrit->second.first)
        {
            targetOrd = itCrit->second.first;
            targetDig = itCrit->second.second;
        }
        else
        {
            auto itPrev = m_shojaPrevCrit.find(org);
            if (itPrev != m_shojaPrevCrit.end() && claimedOrd <= itPrev->second.first)
            {
                targetOrd = itPrev->second.first;
                targetDig = itPrev->second.second;
            }
        }
    }
    const uint32_t steps = targetOrd - claimedOrd;
    std::array<uint8_t, 20> cur = h.GetShojaHash();
    for (uint32_t k = 0; k < steps; ++k)
    {
        std::array<uint8_t, 20> nxt;
        Sha1Once(cur.data(), nxt.data());
        cur = nxt;
        ++m_cryptoHashOps;
    }
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
    ++m_cryptoVerifyCount;
    if (cur != targetDig) return false;
    if (itCrit == m_shojaCrit.end() || claimedOrd < itCrit->second.first)
    {
        if (itCrit != m_shojaCrit.end() && (SHOJA_A - (itCrit->second.first / SHOJA_B)) < seq)
        {
            m_shojaPrevCrit[org] = itCrit->second;
        }
        m_shojaCrit[org] = {claimedOrd, h.GetShojaHash()};
    }
    return true;
}

void RoutingProtocol::ShojaAdvanceRreq(RreqHeader& h)
{
    auto t0 = std::chrono::steady_clock::now();
    std::array<uint8_t, 20> nxt;
    Sha1Once(h.GetShojaHash().data(), nxt.data());
    ++m_cryptoHashOps;
    h.SetShojaHash(nxt);
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
}

bool RoutingProtocol::ShojaVerifyRrep(const RrepHeader& h, Ipv4Address prev)
{
    if (!h.GetShojaExt() || m_shojaBlacklisted.count(prev)) return false;
    auto t0 = std::chrono::steady_clock::now();
    const Ipv4Address dst = h.GetDst();
    const uint32_t seq = h.GetDstSeqno();
    const uint32_t rawHop = h.GetHopCount();
    if (seq > SHOJA_A || rawHop >= SHOJA_B) return false;
    const uint32_t claimedOrd = (SHOJA_A - seq) * SHOJA_B + rawHop;
    auto itRoot = ShojaRootRegistry().find(dst);
    if (itRoot == ShojaRootRegistry().end()) return false;

    uint32_t targetOrd = SHOJA_ROOT_ORD;
    std::array<uint8_t, 20> targetDig = itRoot->second;
    auto itCrit = m_shojaCrit.find(dst);
    if (itCrit != m_shojaCrit.end())
    {
        if (claimedOrd <= itCrit->second.first)
        {
            targetOrd = itCrit->second.first;
            targetDig = itCrit->second.second;
        }
        else
        {
            auto itPrev = m_shojaPrevCrit.find(dst);
            if (itPrev != m_shojaPrevCrit.end() && claimedOrd <= itPrev->second.first)
            {
                targetOrd = itPrev->second.first;
                targetDig = itPrev->second.second;
            }
        }
    }
    const uint32_t steps = targetOrd - claimedOrd;
    std::array<uint8_t, 20> cur = h.GetShojaHash();
    for (uint32_t k = 0; k < steps; ++k)
    {
        std::array<uint8_t, 20> nxt;
        Sha1Once(cur.data(), nxt.data());
        cur = nxt;
        ++m_cryptoHashOps;
    }
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
    ++m_cryptoVerifyCount;
    if (cur != targetDig) return false;
    if (itCrit == m_shojaCrit.end() || claimedOrd < itCrit->second.first)
    {
        if (itCrit != m_shojaCrit.end() && (SHOJA_A - (itCrit->second.first / SHOJA_B)) < seq)
        {
            m_shojaPrevCrit[dst] = itCrit->second;
        }
        m_shojaCrit[dst] = {claimedOrd, h.GetShojaHash()};
    }
    return true;
}

void RoutingProtocol::ShojaAdvanceRrep(RrepHeader& h)
{
    auto t0 = std::chrono::steady_clock::now();
    std::array<uint8_t, 20> nxt;
    Sha1Once(h.GetShojaHash().data(), nxt.data());
    ++m_cryptoHashOps;
    h.SetShojaHash(nxt);
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
}

bool RoutingProtocol::SaodvVerifyRreq(const RreqHeader& h, Ipv4Address src)
{
    (void)src;
    if (!h.GetSaodvExt()) return false;
    auto itPub = SaodvPubRegistry().find(h.GetOrigin());
    if (itPub == SaodvPubRegistry().end()) return false;
    const uint32_t rawHop = h.GetHopCount();
    if (rawHop > SAODV_MAX_HOP) return false;
    auto t0 = std::chrono::steady_clock::now();
    const auto& ext = h.GetSaodvExtData();
    uint8_t msg[53];
    BuildRreqSignPayload(h, ext.data() + 64, msg);
    bool sigOk = EcdsaVerify53(itPub->second, msg, ext.data());
    bool hashOk = false;
    if (sigOk)
    {
        std::array<uint8_t, 32> cur;
        std::memcpy(cur.data(), ext.data() + 96, 32);
        for (uint32_t k = 0; k < SAODV_MAX_HOP - rawHop; ++k)
        {
            std::array<uint8_t, 32> nxt;
            Sha256Once(cur.data(), nxt.data());
            cur = nxt;
            ++m_cryptoHashOps;
        }
        hashOk = (std::memcmp(cur.data(), ext.data() + 64, 32) == 0);
    }
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
    ++m_cryptoVerifyCount;
    return sigOk && hashOk;
}

void RoutingProtocol::SaodvAdvanceRreq(RreqHeader& h)
{
    auto t0 = std::chrono::steady_clock::now();
    std::array<uint8_t, 128> ext = h.GetSaodvExtData();
    std::array<uint8_t, 32> nxt;
    Sha256Once(ext.data() + 96, nxt.data());
    ++m_cryptoHashOps;
    std::memcpy(ext.data() + 96, nxt.data(), 32);
    h.SetSaodvExtData(ext);
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
}

bool RoutingProtocol::SaodvVerifyRrep(const RrepHeader& h, Ipv4Address prev)
{
    (void)prev;
    if (!h.GetSaodvExt()) return false;
    auto itPub = SaodvPubRegistry().find(h.GetDst());
    if (itPub == SaodvPubRegistry().end()) return false;
    const uint32_t rawHop = h.GetHopCount();
    if (rawHop > SAODV_MAX_HOP) return false;
    auto t0 = std::chrono::steady_clock::now();
    const auto& ext = h.GetSaodvExtData();
    uint8_t msg[53];
    BuildRrepSignPayload(h, ext.data() + 64, msg);
    bool sigOk = EcdsaVerify53(itPub->second, msg, ext.data());
    bool hashOk = false;
    if (sigOk)
    {
        std::array<uint8_t, 32> cur;
        std::memcpy(cur.data(), ext.data() + 96, 32);
        for (uint32_t k = 0; k < SAODV_MAX_HOP - rawHop; ++k)
        {
            std::array<uint8_t, 32> nxt;
            Sha256Once(cur.data(), nxt.data());
            cur = nxt;
            ++m_cryptoHashOps;
        }
        hashOk = (std::memcmp(cur.data(), ext.data() + 64, 32) == 0);
    }
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
    ++m_cryptoVerifyCount;
    return sigOk && hashOk;
}

void RoutingProtocol::SaodvAdvanceRrep(RrepHeader& h)
{
    auto t0 = std::chrono::steady_clock::now();
    std::array<uint8_t, 128> ext = h.GetSaodvExtData();
    std::array<uint8_t, 32> nxt;
    Sha256Once(ext.data() + 96, nxt.data());
    ++m_cryptoHashOps;
    std::memcpy(ext.data() + 96, nxt.data(), 32);
    h.SetSaodvExtData(ext);
    auto t1 = std::chrono::steady_clock::now();
    m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
}
"""

    ctxt = _replace_once(
        ctxt,
        "uint64_t\nRoutingProtocol::GetCrispAuthFailures() const",
        shoja_saodv_methods + "\nuint64_t\nRoutingProtocol::GetCrispAuthFailures() const",
        "cc_exp5_methods",
    )

    ctxt = _replace_once(
        ctxt,
        "RoutingProtocol::CrispComputeAuthTag(Ipv4Address dst, uint32_t& seq, uint16_t& outEpoch)\n"
        "{\n"
        "    CrispInitChain();",
        "RoutingProtocol::CrispComputeAuthTag(Ipv4Address dst, uint32_t& seq, uint16_t& outEpoch)\n"
        "{\n"
        "    if (m_baselineMode != \"none\") { CrispInitChain(); outEpoch = 0; return 0; }\n"
        "    CrispInitChain();",
        "cc_exp5_compute_guard",
    )

    ctxt = _replace_once(
        ctxt,
        "void\nRoutingProtocol::CrispInitChain()\n{\n    if (!m_crispSeed.empty())",
        "void\nRoutingProtocol::CrispInitChain()\n{\n"
        "    if (m_baselineMode == \"shoja\")\n"
        "    {\n"
        "        if (m_baselineInited) return;\n"
        "        m_baselineInited = true;\n"
        "        m_destinationOnly = true;\n"
        "        std::array<uint8_t, 20> seed{};\n"
        "        RAND_bytes(seed.data(), 20);\n"
        "        m_shojaChain.resize(SHOJA_ROOT_ORD + 1u);\n"
        "        m_shojaChain[0] = seed;\n"
        "        for (uint32_t k = 1; k <= SHOJA_ROOT_ORD; ++k)\n"
        "        {\n"
        "            Sha1Once(m_shojaChain[k - 1u].data(), m_shojaChain[k].data());\n"
        "        }\n"
        "        if (CrispSelfIp() != Ipv4Address())\n"
        "        {\n"
        "            ShojaRootRegistry()[CrispSelfIp()] = m_shojaChain[SHOJA_ROOT_ORD];\n"
        "        }\n"
        "        return;\n"
        "    }\n"
        "    if (m_baselineMode == \"saodv\")\n"
        "    {\n"
        "        if (m_baselineInited) return;\n"
        "        m_baselineInited = true;\n"
        "        m_destinationOnly = true;\n"
        "        EVP_PKEY* pkey = EVP_EC_gen(\"P-256\");\n"
        "        m_saodvPrivKey = pkey;\n"
        "        if (pkey && CrispSelfIp() != Ipv4Address())\n"
        "        {\n"
        "            EVP_PKEY_up_ref(pkey);\n"
        "            SaodvPubRegistry()[CrispSelfIp()] = pkey;\n"
        "        }\n"
        "        return;\n"
        "    }\n"
        "    if (!m_crispSeed.empty())",
        "cc_exp5_init",
    )

    ctxt = _replace_once(
        ctxt,
        "    m_seqNo++;\n    rreqHeader.SetOriginSeqno(m_seqNo);\n    m_requestId++;\n    rreqHeader.SetId(m_requestId);",
        "    m_seqNo++;\n    rreqHeader.SetOriginSeqno(m_seqNo);\n    m_requestId++;\n    rreqHeader.SetId(m_requestId);\n"
        "    if (m_baselineMode == \"shoja\" || m_baselineMode == \"saodv\") { rreqHeader.SetDestinationOnly(true); }",
        "cc_exp5_sendreq_seq",
    )
    ctxt = _replace_once(
        ctxt,
        "        rreqHeader.SetOrigin(iface.GetLocal());\n        m_rreqIdCache.IsDuplicate(iface.GetLocal(), m_requestId);",
        "        rreqHeader.SetOrigin(iface.GetLocal());\n"
        "        if (m_baselineMode == \"shoja\")\n"
        "        {\n"
        "            CrispInitChain();\n"
        "            uint32_t s = std::min<uint32_t>(m_seqNo, SHOJA_A);\n"
        "            rreqHeader.SetShojaExt(true);\n"
        "            rreqHeader.SetShojaHash(m_shojaChain[(SHOJA_A - s) * SHOJA_B]);\n"
        "        }\n"
        "        else if (m_baselineMode == \"saodv\")\n"
        "        {\n"
        "            CrispInitChain();\n"
        "            auto t0 = std::chrono::steady_clock::now();\n"
        "            std::array<uint8_t, 128> ext{};\n"
        "            uint8_t h0[32];\n"
        "            RAND_bytes(h0, 32);\n"
        "            std::memcpy(ext.data() + 96, h0, 32);\n"
        "            std::array<uint8_t, 32> cur;\n"
        "            std::memcpy(cur.data(), h0, 32);\n"
        "            for (uint32_t k = 0; k < SAODV_MAX_HOP; ++k)\n"
        "            {\n"
        "                std::array<uint8_t, 32> nxt;\n"
        "                Sha256Once(cur.data(), nxt.data());\n"
        "                cur = nxt;\n"
        "                ++m_cryptoHashOps;\n"
        "            }\n"
        "            std::memcpy(ext.data() + 64, cur.data(), 32);\n"
        "            uint8_t msg[53];\n"
        "            BuildRreqSignPayload(rreqHeader, ext.data() + 64, msg);\n"
        "            EcdsaSign53(static_cast<EVP_PKEY*>(m_saodvPrivKey), msg, ext.data());\n"
        "            auto t1 = std::chrono::steady_clock::now();\n"
        "            m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();\n"
        "            ++m_cryptoSignCount;\n"
        "            rreqHeader.SetSaodvExt(true);\n"
        "            rreqHeader.SetSaodvExtData(ext);\n"
        "        }\n"
        "        m_rreqIdCache.IsDuplicate(iface.GetLocal(), m_requestId);",
        "cc_exp5_sendreq_sign",
    )

    ctxt = _replace_once(
        ctxt,
        "    if (m_rreqIdCache.IsDuplicate(origin, id))",
        "    if (m_baselineMode == \"shoja\")\n"
        "    {\n"
        "        if (!ShojaVerifyRreq(rreqHeader, src))\n"
        "        {\n"
        "            ++m_crispAuthFailures;\n"
        "            m_shojaBlacklisted.insert(src);\n"
        "            m_confirmedMalicious[src] = true;\n"
        "            m_crispClass[src] = CrispClass::Malicious;\n"
        "            return;\n"
        "        }\n"
        "    }\n"
        "    else if (m_baselineMode == \"saodv\")\n"
        "    {\n"
        "        if (!SaodvVerifyRreq(rreqHeader, src))\n"
        "        {\n"
        "            ++m_crispAuthFailures;\n"
        "            m_confirmedMalicious[src] = true;\n"
        "            return;\n"
        "        }\n"
        "    }\n"
        "    if (m_rreqIdCache.IsDuplicate(origin, id))",
        "cc_exp5_recvreq_verify",
    )
    ctxt = _replace_once(
        ctxt,
        "        else\n        {\n            forgedRrep.SetAuthTag(0);\n        }",
        "        else\n        {\n            forgedRrep.SetAuthTag(0);\n        }\n"
        "        if (m_baselineMode == \"shoja\") { forgedRrep.SetShojaExt(true); forgedRrep.SetShojaHash({}); }\n"
        "        else if (m_baselineMode == \"saodv\") { forgedRrep.SetSaodvExt(true); forgedRrep.SetSaodvExtData({}); }",
        "cc_exp5_forged_ext",
    )
    ctxt = _replace_once(
        ctxt,
        "        ttl.SetTtl(tag.GetTtl() - 1);\n        packet->AddPacketTag(ttl);\n        packet->AddHeader(rreqHeader);\n        TypeHeader tHeader(AODVTYPE_RREQ);",
        "        ttl.SetTtl(tag.GetTtl() - 1);\n        packet->AddPacketTag(ttl);\n"
        "        if (m_baselineMode == \"shoja\") { ShojaAdvanceRreq(rreqHeader); }\n"
        "        else if (m_baselineMode == \"saodv\") { SaodvAdvanceRreq(rreqHeader); }\n"
        "        packet->AddHeader(rreqHeader);\n        TypeHeader tHeader(AODVTYPE_RREQ);",
        "cc_exp5_recvreq_adv",
    )

    ctxt = _replace_once(
        ctxt,
        "    uint16_t authEpoch = 0;\n"
        "    uint32_t authSeq = rrepHeader.GetDstSeqno();\n"
        "    rrepHeader.SetAuthTag(CrispComputeAuthTag(rrepHeader.GetDst(), authSeq, authEpoch));\n"
        "    rrepHeader.SetDstSeqno(authSeq);\n"
        "    rrepHeader.SetEpoch(authEpoch);",
        "    if (m_baselineMode == \"shoja\")\n"
        "    {\n"
        "        CrispInitChain();\n"
        "        uint32_t s = std::min<uint32_t>(rrepHeader.GetDstSeqno(), SHOJA_A);\n"
        "        rrepHeader.SetShojaExt(true);\n"
        "        rrepHeader.SetShojaHash(m_shojaChain[(SHOJA_A - s) * SHOJA_B]);\n"
        "    }\n"
        "    else if (m_baselineMode == \"saodv\")\n"
        "    {\n"
        "        CrispInitChain();\n"
        "        auto t0 = std::chrono::steady_clock::now();\n"
        "        std::array<uint8_t, 128> ext{};\n"
        "        uint8_t h0[32];\n"
        "        RAND_bytes(h0, 32);\n"
        "        std::memcpy(ext.data() + 96, h0, 32);\n"
        "        std::array<uint8_t, 32> cur;\n"
        "        std::memcpy(cur.data(), h0, 32);\n"
        "        for (uint32_t k = 0; k < SAODV_MAX_HOP; ++k)\n"
        "        {\n"
        "            std::array<uint8_t, 32> nxt;\n"
        "            Sha256Once(cur.data(), nxt.data());\n"
        "            cur = nxt;\n"
        "            ++m_cryptoHashOps;\n"
        "        }\n"
        "        std::memcpy(ext.data() + 64, cur.data(), 32);\n"
        "        uint8_t msg[53];\n"
        "        BuildRrepSignPayload(rrepHeader, ext.data() + 64, msg);\n"
        "        EcdsaSign53(static_cast<EVP_PKEY*>(m_saodvPrivKey), msg, ext.data());\n"
        "        auto t1 = std::chrono::steady_clock::now();\n"
        "        m_cryptoTimeNs += std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();\n"
        "        ++m_cryptoSignCount;\n"
        "        rrepHeader.SetSaodvExt(true);\n"
        "        rrepHeader.SetSaodvExtData(ext);\n"
        "    }\n"
        "    else\n"
        "    {\n"
        "        uint16_t authEpoch = 0;\n"
        "        uint32_t authSeq = rrepHeader.GetDstSeqno();\n"
        "        rrepHeader.SetAuthTag(CrispComputeAuthTag(rrepHeader.GetDst(), authSeq, authEpoch));\n"
        "        rrepHeader.SetDstSeqno(authSeq);\n"
        "        rrepHeader.SetEpoch(authEpoch);\n"
        "    }",
        "cc_exp5_sendrep_sign",
    )

    ctxt = _replace_once(
        ctxt,
        "    uint64_t verifiedCrispTag = 0;",
        "    if (m_baselineMode == \"shoja\")\n"
        "    {\n"
        "        if (!ShojaVerifyRrep(rrepHeader, previousHop))\n"
        "        {\n"
        "            ++m_crispAuthFailures;\n"
        "            m_shojaBlacklisted.insert(previousHop);\n"
        "            if (m_confirmedMalicious.find(previousHop) == m_confirmedMalicious.end())\n"
        "            {\n"
        "                m_confirmedMalicious[previousHop] = true;\n"
        "                m_crispClass[previousHop] = CrispClass::Malicious;\n"
        "                m_demoEventTrace(\"LOCAL_BLACKLIST\", CrispSelfIp(), previousHop, dst, p->GetUid(), 0);\n"
        "            }\n"
        "            return;\n"
        "        }\n"
        "    }\n"
        "    else if (m_baselineMode == \"saodv\")\n"
        "    {\n"
        "        if (!SaodvVerifyRrep(rrepHeader, previousHop))\n"
        "        {\n"
        "            ++m_crispAuthFailures;\n"
        "            if (m_confirmedMalicious.find(previousHop) == m_confirmedMalicious.end())\n"
        "            {\n"
        "                m_confirmedMalicious[previousHop] = true;\n"
        "                m_crispClass[previousHop] = CrispClass::Malicious;\n"
        "                m_demoEventTrace(\"LOCAL_BLACKLIST\", CrispSelfIp(), previousHop, dst, p->GetUid(), 0);\n"
        "            }\n"
        "            return;\n"
        "        }\n"
        "    }\n"
        "    uint64_t verifiedCrispTag = 0;",
        "cc_exp5_recvrep_verify",
    )
    ctxt = _replace_once(
        ctxt,
        "    ttl.SetTtl(tag.GetTtl() - 1);\n    packet->AddPacketTag(ttl);\n    packet->AddHeader(rrepHeader);\n    TypeHeader tHeader(AODVTYPE_RREP);",
        "    ttl.SetTtl(tag.GetTtl() - 1);\n    packet->AddPacketTag(ttl);\n"
        "    if (m_baselineMode == \"shoja\") { ShojaAdvanceRrep(rrepHeader); }\n"
        "    else if (m_baselineMode == \"saodv\") { SaodvAdvanceRrep(rrepHeader); }\n"
        "    packet->AddHeader(rrepHeader);\n    TypeHeader tHeader(AODVTYPE_RREP);",
        "cc_exp5_recvrep_adv",
    )

    cc.write_text(ctxt)
