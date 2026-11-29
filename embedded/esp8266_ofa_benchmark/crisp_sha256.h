#ifndef CRISP_ESP8266_SHA256_H
#define CRISP_ESP8266_SHA256_H

#include <array>
#include <cstdint>

namespace crisp_crypto
{

// Same SHA-256 and 64-bit truncation used by CRISP-AODV in ns-3.
class Sha256
{
  public:
    Sha256()
    {
        Reset();
    }

    void Reset()
    {
        m_h[0] = 0x6a09e667ul;
        m_h[1] = 0xbb67ae85ul;
        m_h[2] = 0x3c6ef372ul;
        m_h[3] = 0xa54ff53aul;
        m_h[4] = 0x510e527ful;
        m_h[5] = 0x9b05688cul;
        m_h[6] = 0x1f83d9abul;
        m_h[7] = 0x5be0cd19ul;
        m_len = 0;
        m_bufLen = 0;
    }

    void Update(const uint8_t* data, uint64_t len)
    {
        for (uint64_t i = 0; i < len; ++i)
        {
            m_buf[m_bufLen++] = data[i];
            if (m_bufLen == 64)
            {
                ProcessBlock(m_buf.data());
                m_len += 512;
                m_bufLen = 0;
            }
        }
    }

    void Final(uint8_t* digest)
    {
        uint64_t bits = m_len + m_bufLen * 8;
        m_buf[m_bufLen++] = 0x80;
        if (m_bufLen > 56)
        {
            while (m_bufLen < 64)
            {
                m_buf[m_bufLen++] = 0;
            }
            ProcessBlock(m_buf.data());
            m_bufLen = 0;
        }
        while (m_bufLen < 56)
        {
            m_buf[m_bufLen++] = 0;
        }
        for (int i = 7; i >= 0; --i)
        {
            m_buf[56 + i] = bits & 0xff;
            bits >>= 8;
        }
        ProcessBlock(m_buf.data());
        for (int i = 0; i < 8; ++i)
        {
            for (int j = 0; j < 4; ++j)
            {
                digest[i * 4 + j] = (m_h[i] >> (24 - j * 8)) & 0xff;
            }
        }
    }

  private:
    static constexpr uint32_t K[64] = {
        0x428a2f98ul, 0x71374491ul, 0xb5c0fbcful, 0xe9b5dba5ul,
        0x3956c25bul, 0x59f111f1ul, 0x923f82a4ul, 0xab1c5ed5ul,
        0xd807aa98ul, 0x12835b01ul, 0x243185beul, 0x550c7dc3ul,
        0x72be5d74ul, 0x80deb1feul, 0x9bdc06a7ul, 0xc19bf174ul,
        0xe49b69c1ul, 0xefbe4786ul, 0x0fc19dc6ul, 0x240ca1ccul,
        0x2de92c6ful, 0x4a7484aaul, 0x5cb0a9dcul, 0x76f988daul,
        0x983e5152ul, 0xa831c66dul, 0xb00327c8ul, 0xbf597fc7ul,
        0xc6e00bf3ul, 0xd5a79147ul, 0x06ca6351ul, 0x14292967ul,
        0x27b70a85ul, 0x2e1b2138ul, 0x4d2c6dfcul, 0x53380d13ul,
        0x650a7354ul, 0x766a0abbul, 0x81c2c92eul, 0x92722c85ul,
        0xa2bfe8a1ul, 0xa81a664bul, 0xc24b8b70ul, 0xc76c51a3ul,
        0xd192e819ul, 0xd6990624ul, 0xf40e3585ul, 0x106aa070ul,
        0x19a4c116ul, 0x1e376c08ul, 0x2748774cul, 0x34b0bcb5ul,
        0x391c0cb3ul, 0x4ed8aa4aul, 0x5b9cca4ful, 0x682e6ff3ul,
        0x748f82eeul, 0x78a5636ful, 0x84c87814ul, 0x8cc70208ul,
        0x90befffaul, 0xa4506cebul, 0xbef9a3f7ul, 0xc67178f2ul,
    };

    static uint32_t RoR(uint32_t x, uint32_t n)
    {
        return (x >> n) | (x << (32 - n));
    }
    static uint32_t Ch(uint32_t x, uint32_t y, uint32_t z)
    {
        return (x & y) ^ (~x & z);
    }
    static uint32_t Maj(uint32_t x, uint32_t y, uint32_t z)
    {
        return (x & y) ^ (x & z) ^ (y & z);
    }
    static uint32_t Sigma0(uint32_t x)
    {
        return RoR(x, 2) ^ RoR(x, 13) ^ RoR(x, 22);
    }
    static uint32_t Sigma1(uint32_t x)
    {
        return RoR(x, 6) ^ RoR(x, 11) ^ RoR(x, 25);
    }
    static uint32_t ss0(uint32_t x)
    {
        return RoR(x, 7) ^ RoR(x, 18) ^ (x >> 3);
    }
    static uint32_t ss1(uint32_t x)
    {
        return RoR(x, 17) ^ RoR(x, 19) ^ (x >> 10);
    }

    void ProcessBlock(const uint8_t* block)
    {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
        {
            w[i] = (uint32_t(block[i * 4]) << 24) |
                   (uint32_t(block[i * 4 + 1]) << 16) |
                   (uint32_t(block[i * 4 + 2]) << 8) |
                   uint32_t(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i)
        {
            w[i] = ss1(w[i - 2]) + w[i - 7] + ss0(w[i - 15]) + w[i - 16];
        }
        uint32_t a = m_h[0], b = m_h[1], c = m_h[2], d = m_h[3];
        uint32_t e = m_h[4], f = m_h[5], g = m_h[6], h = m_h[7];
        for (int i = 0; i < 64; ++i)
        {
            const uint32_t t1 = h + Sigma1(e) + Ch(e, f, g) + K[i] + w[i];
            const uint32_t t2 = Sigma0(a) + Maj(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        m_h[0] += a;
        m_h[1] += b;
        m_h[2] += c;
        m_h[3] += d;
        m_h[4] += e;
        m_h[5] += f;
        m_h[6] += g;
        m_h[7] += h;
    }

    uint32_t m_h[8];
    uint64_t m_len;
    uint32_t m_bufLen;
    std::array<uint8_t, 64> m_buf;
};

// Required by Arduino cores that compile sketches as pre-C++17.
constexpr uint32_t Sha256::K[64];

inline uint64_t Sha256Trunc64(const uint8_t* data, uint64_t len)
{
    uint8_t digest[32];
    Sha256 h;
    h.Update(data, len);
    h.Final(digest);
    uint64_t result = 0;
    for (int i = 0; i < 8; ++i)
    {
        result = (result << 8) | digest[i];
    }
    return result;
}

} // namespace crisp_crypto

#endif
