#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <random>
#include <utility>
#include <vector>

enum class NodeClass : uint8_t
{
    Normal,
    Provisional,
    Malicious
};

using Window = std::array<std::pair<uint32_t, uint32_t>, 4>;

static NodeClass
Classify(const Window& window)
{
    uint32_t anomaly = 0;
    uint32_t total = 0;
    for (const auto& [a, t] : window)
    {
        anomaly += a;
        total += t;
    }
    if (total < 10)
    {
        return NodeClass::Provisional;
    }
    return static_cast<double>(anomaly) / total > 0.6 ? NodeClass::Malicious : NodeClass::Normal;
}

static double
Median(std::vector<double> values)
{
    std::sort(values.begin(), values.end());
    const size_t n = values.size();
    return n % 2 ? values[n / 2] : 0.5 * (values[n / 2 - 1] + values[n / 2]);
}

int
main(int argc, char** argv)
{
    const uint64_t queries = argc > 1 ? std::stoull(argv[1]) : 1000000ULL;
    const uint32_t trials = argc > 2 ? static_cast<uint32_t>(std::stoul(argv[2])) : 11U;
    std::ofstream csv("generated/blacklist_cache_benchmark.csv");
    csv << "nodes,queries,trials,cachedMedianNs,recomputeMedianNs,speedup,checksumMatch\n";

    for (uint32_t nodes : {40U, 60U, 80U})
    {
        std::mt19937 rng(0xC015A0D0U + nodes);
        std::uniform_int_distribution<uint32_t> observations(3, 12);
        std::uniform_int_distribution<uint32_t> anomalies(0, 8);
        std::uniform_int_distribution<uint32_t> addresses(1, nodes);
        std::map<uint32_t, Window> histories;
        std::map<uint32_t, NodeClass> cached;
        for (uint32_t addr = 1; addr <= nodes; ++addr)
        {
            Window window{};
            for (auto& [a, t] : window)
            {
                t = observations(rng);
                a = std::min(anomalies(rng), t);
            }
            histories.emplace(addr, window);
            cached.emplace(addr, Classify(window));
        }

        std::vector<uint32_t> queryAddresses(queries);
        for (auto& addr : queryAddresses)
        {
            addr = addresses(rng);
        }

        std::vector<double> cachedNs;
        std::vector<double> recomputeNs;
        uint64_t cachedChecksum = 0;
        uint64_t recomputeChecksum = 0;
        for (uint32_t trial = 0; trial < trials; ++trial)
        {
            auto start = std::chrono::steady_clock::now();
            uint64_t localCached = 0;
            for (uint32_t addr : queryAddresses)
            {
                localCached += static_cast<uint8_t>(cached.at(addr));
            }
            auto middle = std::chrono::steady_clock::now();
            uint64_t localRecompute = 0;
            for (uint32_t addr : queryAddresses)
            {
                localRecompute += static_cast<uint8_t>(Classify(histories.at(addr)));
            }
            auto end = std::chrono::steady_clock::now();
            cachedNs.push_back(std::chrono::duration<double, std::nano>(middle - start).count() / queries);
            recomputeNs.push_back(std::chrono::duration<double, std::nano>(end - middle).count() / queries);
            cachedChecksum ^= localCached;
            recomputeChecksum ^= localRecompute;
        }
        const double cachedMedian = Median(cachedNs);
        const double recomputeMedian = Median(recomputeNs);
        const bool match = cachedChecksum == recomputeChecksum;
        csv << nodes << ',' << queries << ',' << trials << ',' << std::fixed << std::setprecision(3)
            << cachedMedian << ',' << recomputeMedian << ',' << recomputeMedian / cachedMedian << ','
            << (match ? "true" : "false") << '\n';
        std::cout << nodes << " nodes: cached=" << cachedMedian << " ns, recompute=" << recomputeMedian
                  << " ns, speedup=" << recomputeMedian / cachedMedian << "x, match=" << match << '\n';
    }
    return 0;
}
