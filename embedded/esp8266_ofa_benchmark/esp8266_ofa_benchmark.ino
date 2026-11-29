#include <Arduino.h>
#include <ESP8266WiFi.h>

#include "crisp_sha256.h"

namespace
{
constexpr uint32_t CHAIN_LENGTH = 10000;
constexpr uint32_t CHAIN_STORAGE_BYTES = (CHAIN_LENGTH + 1) * sizeof(uint64_t);
constexpr uint64_t EXPECTED_H0 = 0x630dcd2966c43366ULL;
constexpr uint64_t EXPECTED_H1 = 0x4f4d497a6d362fffULL;
constexpr uint64_t EXPECTED_H10000 = 0x42dc347147280f0dULL;

uint8_t g_seed[32];
volatile uint64_t g_sink = 0;

uint64_t Hash64(uint64_t value)
{
    return crisp_crypto::Sha256Trunc64(reinterpret_cast<const uint8_t*>(&value),
                                       sizeof(value));
}

uint64_t ApplySteps(uint64_t value, uint32_t steps)
{
    for (uint32_t i = 0; i < steps; ++i)
    {
        value = Hash64(value);
    }
    return value;
}

struct Timing
{
    uint64_t totalUs = 0;
    uint32_t minUs = UINT32_MAX;
    uint32_t maxUs = 0;
    uint32_t repetitions = 0;
};

void AddSample(Timing& timing, uint32_t elapsedUs)
{
    timing.totalUs += elapsedUs;
    timing.minUs = min(timing.minUs, elapsedUs);
    timing.maxUs = max(timing.maxUs, elapsedUs);
    ++timing.repetitions;
}

void PrintResult(const char* metric,
                 uint32_t hashSteps,
                 const Timing& timing,
                 bool verified)
{
    Serial.print(metric);
    Serial.print(',');
    Serial.print(timing.repetitions);
    Serial.print(',');
    Serial.print(hashSteps);
    Serial.print(',');
    Serial.print(static_cast<double>(timing.totalUs) / timing.repetitions, 2);
    Serial.print(',');
    Serial.print(timing.minUs);
    Serial.print(',');
    Serial.print(timing.maxUs);
    Serial.print(',');
    Serial.println(verified ? "PASS" : "FAIL");
}

void BenchmarkSeedHash(uint32_t repetitions)
{
    Timing timing;
    bool verified = true;
    for (uint32_t trial = 0; trial < repetitions; ++trial)
    {
        const uint32_t start = micros();
        const uint64_t result = crisp_crypto::Sha256Trunc64(g_seed, sizeof(g_seed));
        const uint32_t elapsed = micros() - start;
        AddSample(timing, elapsed);
        verified &= result == EXPECTED_H0;
        g_sink ^= result;
        yield();
    }
    PrintResult("seed_hash_32B", 1, timing, verified);
}

void BenchmarkVerification(const char* metric,
                           uint32_t steps,
                           uint32_t repetitions,
                           uint64_t expected)
{
    Timing timing;
    bool verified = true;
    for (uint32_t trial = 0; trial < repetitions; ++trial)
    {
        const uint32_t start = micros();
        const uint64_t result = ApplySteps(EXPECTED_H0, steps);
        const uint32_t elapsed = micros() - start;
        AddSample(timing, elapsed);
        verified &= result == expected;
        g_sink ^= result;
        yield();
    }
    PrintResult(metric, steps, timing, verified);
}

void BenchmarkChainInitialization(uint32_t repetitions)
{
    Timing timing;
    bool verified = true;
    for (uint32_t trial = 0; trial < repetitions; ++trial)
    {
        const uint32_t start = micros();
        uint64_t result = crisp_crypto::Sha256Trunc64(g_seed, sizeof(g_seed));
        result = ApplySteps(result, CHAIN_LENGTH);
        const uint32_t elapsed = micros() - start;
        AddSample(timing, elapsed);
        verified &= result == EXPECTED_H10000;
        g_sink ^= result;
        yield();
    }
    PrintResult("chain_generation_10000_hashes", CHAIN_LENGTH + 1, timing, verified);
}

bool RunCorrectnessCheck()
{
    const uint64_t h0 = crisp_crypto::Sha256Trunc64(g_seed, sizeof(g_seed));
    const uint64_t h1 = Hash64(h0);
    const uint64_t anchor = ApplySteps(h0, CHAIN_LENGTH);
    return h0 == EXPECTED_H0 && h1 == EXPECTED_H1 && anchor == EXPECTED_H10000;
}
} // namespace

void setup()
{
    Serial.begin(115200);
    delay(1000);

    WiFi.mode(WIFI_OFF);
    WiFi.forceSleepBegin();
    delay(10);

    for (uint8_t i = 0; i < sizeof(g_seed); ++i)
    {
        g_seed[i] = i;
    }

    Serial.println("CRISP_OFA_ESP8266_BENCHMARK,v1");
    Serial.print("chip_id,");
    Serial.println(ESP.getChipId(), HEX);
    Serial.print("cpu_mhz,");
    Serial.println(ESP.getCpuFreqMHz());
    Serial.print("sdk_version,");
    Serial.println(ESP.getSdkVersion());
    Serial.print("core_version,");
    Serial.println(ESP.getCoreVersion());
    Serial.print("free_heap_before_bytes,");
    const uint32_t freeHeapBefore = ESP.getFreeHeap();
    Serial.println(freeHeapBefore);
    Serial.print("full_chain_storage_required_bytes,");
    Serial.println(CHAIN_STORAGE_BYTES);
    Serial.print("full_chain_fits_current_free_heap,");
    Serial.println(CHAIN_STORAGE_BYTES < freeHeapBefore ? "YES" : "NO");
    Serial.print("sketch_size_bytes,");
    Serial.println(ESP.getSketchSize());

    const bool correct = RunCorrectnessCheck();
    Serial.print("correctness_check,");
    Serial.println(correct ? "PASS" : "FAIL");
    if (!correct)
    {
        Serial.println("ERROR,Hash-chain output differs from CRISP-AODV; results discarded");
        return;
    }

    Serial.println("metric,repetitions,hash_steps,mean_us,min_us,max_us,verified");
    BenchmarkSeedHash(1000);
    BenchmarkVerification("continuity_gap_1", 1, 1000, EXPECTED_H1);
    BenchmarkVerification("continuity_gap_10", 10, 500, ApplySteps(EXPECTED_H0, 10));
    BenchmarkVerification("continuity_gap_100", 100, 100, ApplySteps(EXPECTED_H0, 100));
    BenchmarkVerification("anchor_fallback_10000", CHAIN_LENGTH, 10, EXPECTED_H10000);
    BenchmarkChainInitialization(10);

    Serial.print("free_heap_after_bytes,");
    Serial.println(ESP.getFreeHeap());
    Serial.print("result_sink,");
    Serial.println(static_cast<uint32_t>(g_sink));
    Serial.println("BENCHMARK_COMPLETE");
}

void loop()
{
    delay(1000);
}
