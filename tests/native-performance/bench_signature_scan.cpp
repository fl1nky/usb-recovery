/* SPDX-License-Identifier: AGPL-3.0-or-later
 * CPU-only paired microbenchmark. Equal immutable input, prefix index and
 * match semantics. Native pays DLL, validation and 256-header page overhead;
 * the independent optimized scalar baseline may keep its index across blocks.
 * Outputs are consumed, not accumulated. No storage I/O or app-wide claims. */
#include "../../src/Recovery.Native/performance/signature_scan.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;
struct Bank {
    Bytes packed;
    std::vector<uint32_t> starts{0};
    std::array<std::vector<uint32_t>, 256> by_prefix;
    uint32_t longest = 0;
    void add(std::initializer_list<uint8_t> v) {
        const auto id = static_cast<uint32_t>(starts.size() - 1);
        by_prefix[*v.begin()].push_back(id);
        packed.insert(packed.end(), v);
        starts.push_back(static_cast<uint32_t>(packed.size()));
        longest = std::max(longest, static_cast<uint32_t>(v.size()));
    }
};
static Bank make_bank() {
    Bank b;
    b.add({'F','I','L','E'}); b.add({'r','e','g','f'});
    b.add({'S','Q','L','i','t','e',' ','f'}); b.add({'E','l','f','F','i','l','e',0});
    b.add({'%','P','D','F','-'}); b.add({'P','K',3,4}); b.add({0xff,0xd8,0xff});
    b.add({0x89,'P','N','G',13,10,26,10}); b.add({'E','V','F',9,13,10,255,0});
    b.add({'Q','F','I',0xfb});
    return b;
}
struct Digest {
    uint64_t count=0, sum=0;
    void hit(uint64_t off, uint32_t id) {
        ++count;
        sum = (sum * UINT64_C(1099511628211)) ^ (off + (static_cast<uint64_t>(id) << 32));
    }
    bool matches(const Digest& d) const { return count==d.count && sum==d.sum; }
};
static constexpr uint32_t block_size = 65536;
static Digest scalar(const Bytes& data, const Bank& bank) {
    Digest d;
    for (size_t block = 0; block < data.size(); block += block_size) {
        const size_t stop = std::min(data.size(), block+block_size);
        for (size_t pos=block; pos<stop; ++pos) {
            for (const uint32_t id: bank.by_prefix[data[pos]]) {
                const uint32_t off = bank.starts[id], len = bank.starts[id+1] - off;
                if (len <= data.size()-pos &&
                    std::memcmp(data.data()+pos+1, bank.packed.data()+off+1, len-1) == 0)
                    d.hit(pos,id);
            }
        }
    }
    return d;
}
static Digest native(const Bytes& data, const Bank& bank) {
    Digest d;
    ur_match_v1 page[256];
    for (size_t block=0; block<data.size(); block+=block_size) {
        const uint32_t stop = static_cast<uint32_t>(std::min<size_t>(block_size, data.size()-block));
        const uint32_t len = static_cast<uint32_t>(
            std::min<size_t>(stop+bank.longest-1, data.size()-block));
        uint32_t pos=0, id=0, written=0;
        int32_t rc;
        do {
            rc=ur_scan_v1(data.data()+block, len, block, stop, bank.packed.data(),
                          static_cast<uint32_t>(bank.packed.size()), bank.starts.data(),
                          static_cast<uint32_t>(bank.starts.size()-1), &pos, &id, page, 256, &written);
            if (rc < 0 || written>256) throw std::runtime_error("native status");
            for (uint32_t i=0;i<written;++i) d.hit(page[i].offset,page[i].pattern_id);
        } while (rc==UR_SCAN_MORE);
    }
    return d;
}
static Bytes make_image(size_t bytes, const Bank& bank, const std::string& kind) {
    Bytes b(bytes);
    std::mt19937 rng(90317);
    for (size_t i=0;i<bytes;++i) {
        if (kind=="uniform" || (kind=="mostly-zero" && ((i/4096)%97==0)))
            b[i]=static_cast<uint8_t>(rng());
        else if (kind=="dense-prefix") {
            constexpr uint8_t miss[8] = {0xff,0xd8,0x01,0x01,'P','K',7,8};
            b[i]=miss[i%8];
        }
    }
    size_t i=0;
    for (size_t at=65534; at+16<bytes; at+=256*1024-7, ++i) {
        const size_t id=i%(bank.starts.size()-1);
        std::copy(bank.packed.begin()+bank.starts[id], bank.packed.begin()+bank.starts[id+1], b.begin()+at);
    }
    return b;
}
using Scan = Digest (*)(const Bytes&, const Bank&);
static double timed(Scan f, const Bytes& data, const Bank& bank, const Digest& expected) {
    const auto t0=std::chrono::steady_clock::now();
    const auto result=f(data,bank);
    const auto t1=std::chrono::steady_clock::now();
    if (!expected.matches(result)) throw std::runtime_error("result count/order digest mismatch");
    return std::chrono::duration<double>(t1-t0).count()*1000;
}
static double median(std::vector<double> xs) {
    std::sort(xs.begin(),xs.end());
    return (xs[(xs.size()-1)/2] + xs[xs.size()/2])/2;
}
int main(int argc,char** argv) {
    try {
        const int mib=argc>1 ? std::stoi(argv[1]):24;
        const int reps=argc>2 ? std::stoi(argv[2]):7;
        if (mib<1 || mib>128 || reps<3 || reps>30 || ur_scan_abi_version()!=1)
            throw std::runtime_error("use 1..128 MiB / 3..30 repetitions, ABI v1");
        const auto bank=make_bank();
        std::puts("workload,MiB,repetitions,scalar_median_ms,native_median_ms,native_MiB_per_sec,speedup_vs_scalar,hits,digest");
        for (const char* kind: {"uniform","mostly-zero","dense-prefix"}) {
            const auto data=make_image(size_t(mib)*1024*1024,bank,kind);
            const auto expected=scalar(data,bank);
            if (!expected.matches(native(data,bank))) throw std::runtime_error("warmup mismatch");
            std::vector<double> ref, fast;
            for (int i=0;i<reps;++i) {
                if (i%2==0) ref.push_back(timed(scalar,data,bank,expected));
                fast.push_back(timed(native,data,bank,expected));
                if (i%2!=0) ref.push_back(timed(scalar,data,bank,expected));
            }
            const double a=median(ref), b=median(fast);
            std::printf("%s,%d,%d,%.3f,%.3f,%.1f,%.3f,%llu,%016llx\n",
                        kind,mib,reps,a,b,1000*mib/b,a/b,
                        static_cast<unsigned long long>(expected.count),
                        static_cast<unsigned long long>(expected.sum));
        }
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr,"FAIL: %s\n",e.what()); return 1;
    }
}
