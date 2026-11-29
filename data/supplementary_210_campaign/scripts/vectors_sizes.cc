#include "defense.h"
#include "ns3/crisp-sha256.h"

#include <array>
#include <bit>
#include <iomanip>
#include <iostream>
#include <stdexcept>

using namespace ns3;

int main()
{
    static_assert(std::endian::native == std::endian::little);
    std::cout << "kind,name,index,value\n";
    for (uint32_t variant = 0; variant < 4; ++variant)
    {
        std::array<uint8_t, 32> seed{};
        size_t length = variant < 2 ? 8 : 32;
        if (variant == 1)
        {
            const uint64_t input = 0x0123456789abcdefULL;
            for (uint32_t index = 0; index < 8; ++index) seed[index] = input >> (8 * index);
        }
        if (variant == 3)
            for (uint32_t index = 0; index < seed.size(); ++index) seed[index] = index;
        uint64_t value = crisp_crypto::Sha256Trunc64(seed.data(), length);
        for (uint32_t index = 0; index <= 8; ++index)
        {
            std::cout << "hash," << variant << ',' << std::dec << index << ','
                      << std::hex << std::setfill('0') << std::setw(16) << value << '\n';
            value = crisp_crypto::Sha256Trunc64(reinterpret_cast<const uint8_t*>(&value), sizeof(value));
        }
    }
    std::cout << std::dec;
    for (uint32_t variant = 0; variant < 3; ++variant)
    {
        aodv::RrepHeader header;
        header.SetAuthTag(0x0123456789abcdefULL);
        header.SetEpoch(19);
        header.SetMdaFloodingIdExtension(variant == 1);
        header.SetHelloExtension(variant == 2);
        auto packet = Create<Packet>();
        packet->AddHeader(header);
        const auto bytes = packet->GetSize();
        if (bytes != header.GetSerializedSize()) throw std::runtime_error("Header serialization size mismatch");
        aodv::RrepHeader decoded;
        packet->RemoveHeader(decoded);
        if (packet->GetSize() || decoded.GetAuthTag() != header.GetAuthTag() || decoded.GetEpoch() != 19)
            throw std::runtime_error("Header round trip failed");
        std::cout << "size," << variant << ",0," << bytes << '\n';
    }
    const auto healthy = ResearchDefense::TrustScore(1, 1, 1, 1, 0, false);
    const auto dropping = ResearchDefense::TrustScore(0, 1, 1, 1, 0, false);
    const auto missing = ResearchDefense::TrustScore(0, 0, 0, 0, 0, true);
    if (std::abs(healthy - 1) > 1e-12 || std::abs(dropping - 0.5) > 1e-12 || missing != 0)
        throw std::runtime_error("TBMR trust inputs or empty recommendation rule failed");
    if (ResearchDefense::TrustScore(1, 1, 1, 1, 1, true) != 1)
        throw std::runtime_error("TBMR reciprocal normalization failed");
    std::cout << "rule,tbmr_trust,0,4\n";
    Simulator::Destroy();
}
