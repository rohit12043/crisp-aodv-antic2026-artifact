#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <vector>

template <typename Fn>
double BenchUs(int iters, Fn&& fn)
{
    for (int i = 0; i < 50; ++i) fn();
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) fn();
    auto t1 = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::micro>(t1 - t0).count() / iters;
}

int main()
{
    uint8_t msg[53]{};
    uint8_t h32[32]{};
    uint8_t h20[20]{};
    for (int i = 0; i < 53; ++i) msg[i] = static_cast<uint8_t>(i);

    double sha256_1 = BenchUs(20000, [&]() {
        SHA256(h32, 32, h32);
    });
    double sha256_100 = BenchUs(2000, [&]() {
        uint8_t tmp[32];
        std::memcpy(tmp, h32, 32);
        for (int k = 0; k < 100; ++k) SHA256(tmp, 32, tmp);
    });
    double sha1_1 = BenchUs(20000, [&]() {
        SHA1(h20, 20, h20);
    });
    double sha1_16 = BenchUs(5000, [&]() {
        uint8_t tmp[20];
        std::memcpy(tmp, h20, 20);
        for (int k = 0; k < 16; ++k) SHA1(tmp, 20, tmp);
    });

    EVP_PKEY* ec = EVP_EC_gen("P-256");
    uint8_t der[100]{};
    size_t derLen = sizeof(der);
    double ecdsa_sign = BenchUs(1000, [&]() {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        derLen = sizeof(der);
        EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, ec);
        EVP_DigestSign(ctx, der, &derLen, msg, 53);
        EVP_MD_CTX_free(ctx);
    });
    double ecdsa_verify = BenchUs(1000, [&]() {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, ec);
        EVP_DigestVerify(ctx, der, derLen, msg, 53);
        EVP_MD_CTX_free(ctx);
    });

    EVP_PKEY* rsa = EVP_RSA_gen(2048);
    uint8_t rsig[300]{};
    size_t rlen = sizeof(rsig);
    double rsa_sign = BenchUs(200, [&]() {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        rlen = sizeof(rsig);
        EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, rsa);
        EVP_DigestSign(ctx, rsig, &rlen, msg, 53);
        EVP_MD_CTX_free(ctx);
    });
    double rsa_verify = BenchUs(1000, [&]() {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, rsa);
        EVP_DigestVerify(ctx, rsig, rlen, msg, 53);
        EVP_MD_CTX_free(ctx);
    });

    std::cout << std::fixed << std::setprecision(3);
    std::cout << "crisp_sha256_1_us=" << sha256_1 << "\n";
    std::cout << "crisp_sha256_100_us=" << sha256_100 << "\n";
    std::cout << "shoja_sha1_1_us=" << sha1_1 << "\n";
    std::cout << "shoja_sha1_16_us=" << sha1_16 << "\n";
    std::cout << "saodv_ecdsa_p256_sign_us=" << ecdsa_sign << "\n";
    std::cout << "saodv_ecdsa_p256_verify_us=" << ecdsa_verify << "\n";
    std::cout << "saodv_rsa_2048_sign_us=" << rsa_sign << "\n";
    std::cout << "saodv_rsa_2048_verify_us=" << rsa_verify << "\n";

    EVP_PKEY_free(ec);
    EVP_PKEY_free(rsa);
    return 0;
}
