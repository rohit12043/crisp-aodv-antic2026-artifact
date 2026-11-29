// Standalone Task 4 hash-chain truncation harness using unmodified crisp-sha256.h.
#include "ns3_src/aodv/model/crisp-sha256.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

uint64_t TruncStep(uint64_t x, int bits) {
    uint64_t h = crisp_crypto::Sha256Trunc64(reinterpret_cast<const uint8_t*>(&x), sizeof(uint64_t));
    if (bits == 64) return h;
    return h >> (64 - bits);
}

uint64_t TruncSeed(const uint8_t seed[32], int bits) {
    uint64_t h = crisp_crypto::Sha256Trunc64(seed, 32);
    if (bits == 64) return h;
    return h >> (64 - bits);
}

void MakeSeed(uint32_t seedIdx, uint8_t out[32]) {
    // Deterministic splitmix64 expansion per seed index -> 32-byte seed.
    uint64_t z = 0x9e3779b97f4a7c15ULL * (static_cast<uint64_t>(seedIdx) + 1ULL);
    for (int i = 0; i < 4; ++i) {
        z += 0x9e3779b97f4a7c15ULL;
        uint64_t r = z;
        r = (r ^ (r >> 30)) * 0xbf58476d1ce4e5b9ULL;
        r = (r ^ (r >> 27)) * 0x94d049bb133111ebULL;
        r = r ^ (r >> 31);
        std::memcpy(out + i * 8, &r, 8);
    }
}

struct Stats {
    int bits = 0;
    uint64_t seeds = 0;
    uint32_t chainLen = 0;
    uint64_t chainsWithRepeat = 0;
    uint64_t totalExcessRepeats = 0;
    uint64_t sumDistinct = 0;
    double elapsedSec = 0.0;
};

Stats RunBitWidth(int bits, uint32_t nSteps, uint64_t numSeeds, int numThreads) {
    auto t0 = std::chrono::steady_clock::now();
    std::atomic<uint64_t> nextSeed{0};
    std::mutex mtx;
    uint64_t totChainsRep = 0;
    uint64_t totExcess = 0;
    uint64_t totDistinct = 0;

    auto worker = [&]() {
        uint64_t localRep = 0;
        uint64_t localExcess = 0;
        uint64_t localDistinct = 0;
        std::unordered_set<uint64_t> seen;
        seen.reserve(static_cast<size_t>(nSteps) * 2);
        uint8_t seed[32];

        while (true) {
            uint64_t s = nextSeed.fetch_add(1, std::memory_order_relaxed);
            if (s >= numSeeds) break;
            MakeSeed(static_cast<uint32_t>(s), seed);
            seen.clear();

            uint64_t h = TruncSeed(seed, bits);
            seen.insert(h);
            for (uint32_t i = 1; i <= nSteps; ++i) {
                h = TruncStep(h, bits);
                seen.insert(h);
            }
            const uint64_t distinct = seen.size();
            const uint64_t totalEntries = static_cast<uint64_t>(nSteps) + 1ULL;
            if (distinct < totalEntries) {
                ++localRep;
                localExcess += (totalEntries - distinct);
            }
            localDistinct += distinct;
        }
        std::lock_guard<std::mutex> lk(mtx);
        totChainsRep += localRep;
        totExcess += localExcess;
        totDistinct += localDistinct;
    };

    std::vector<std::thread> threads;
    for (int t = 0; t < numThreads; ++t) threads.emplace_back(worker);
    for (auto& th : threads) th.join();

    auto t1 = std::chrono::steady_clock::now();
    Stats st;
    st.bits = bits;
    st.seeds = numSeeds;
    st.chainLen = nSteps;
    st.chainsWithRepeat = totChainsRep;
    st.totalExcessRepeats = totExcess;
    st.sumDistinct = totDistinct;
    st.elapsedSec = std::chrono::duration<double>(t1 - t0).count();
    return st;
}

} // namespace

int main(int argc, char** argv) {
    uint64_t numSeeds = 10000;
    uint32_t nSteps = 10000;
    int numThreads = static_cast<int>(std::thread::hardware_concurrency());
    if (numThreads <= 0) numThreads = 8;
    if (argc >= 2) numSeeds = std::stoull(argv[1]);
    if (argc >= 3) nSteps = static_cast<uint32_t>(std::stoul(argv[2]));

    std::ofstream out("experiments/results/antic_final/task4_truncation.csv");
    out << "bits,seeds,chain_len,chains_with_repeat,repeat_rate_pct,total_excess_repeats,mean_distinct_out_of_10001,est_cycle_prob_N2_div_2b1_pct,est_Poisson_repeat_chain_pct,elapsed_s\n";

    std::cout << std::fixed << std::setprecision(6);
    for (int bits : {64, 32, 28, 24}) {
        Stats st = RunBitWidth(bits, nSteps, numSeeds, numThreads);
        double repRatePct = 100.0 * static_cast<double>(st.chainsWithRepeat) / static_cast<double>(st.seeds);
        double meanDistinct = static_cast<double>(st.sumDistinct) / static_cast<double>(st.seeds);
        double lambda = std::pow(static_cast<double>(nSteps), 2.0) / std::pow(2.0, static_cast<double>(bits + 1));
        double estPct = lambda * 100.0;
        double poissonPct = (1.0 - std::exp(-lambda)) * 100.0;

        std::cout << "bits=" << bits
                  << " chains_with_repeat=" << st.chainsWithRepeat << "/" << st.seeds
                  << " (" << repRatePct << "%)"
                  << " total_excess_repeats=" << st.totalExcessRepeats
                  << " mean_distinct=" << meanDistinct
                  << " est_N2_2b1=" << lambda
                  << " est_Poisson_pct=" << poissonPct << "%"
                  << " elapsed=" << st.elapsedSec << "s\n";

        out << bits << "," << st.seeds << "," << st.chainLen << ","
            << st.chainsWithRepeat << "," << std::setprecision(6) << repRatePct << ","
            << st.totalExcessRepeats << "," << std::setprecision(4) << meanDistinct << ","
            << std::scientific << estPct << "," << std::fixed << std::setprecision(6) << poissonPct << ","
            << std::setprecision(2) << st.elapsedSec << "\n";
    }
    return 0;
}
