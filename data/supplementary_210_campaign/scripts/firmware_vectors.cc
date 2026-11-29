#include "crisp_sha256.h"

#include <array>
#include <bit>
#include <iomanip>
#include <iostream>

int main()
{
    static_assert(std::endian::native == std::endian::little);
    std::array<uint8_t, 32> seed{};
    for (uint32_t index = 0; index < seed.size(); ++index) seed[index] = index;
    uint64_t value = crisp_crypto::Sha256Trunc64(seed.data(), seed.size());
    std::cout << "index,value\n";
    for (uint32_t index = 0; index <= 10000; ++index)
    {
        if (index <= 1 || index == 10000)
            std::cout << std::dec << index << ',' << std::hex << std::setfill('0')
                      << std::setw(16) << value << '\n';
        value = crisp_crypto::Sha256Trunc64(reinterpret_cast<const uint8_t*>(&value), sizeof(value));
    }
}
