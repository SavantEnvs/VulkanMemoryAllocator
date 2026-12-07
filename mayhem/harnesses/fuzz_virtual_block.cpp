// Fuzzes the VmaVirtualBlock API (pure CPU, no Vulkan calls): a fuzzer-chosen sequence of
// vmaVirtualAllocate / vmaVirtualFree / queries over a TLSF or linear block, then statistics,
// the JSON stats dump, clear and destroy.
//
// VMA_ASSERT stays enabled (it is assert()); the harness only obeys the contract VMA asserts:
//  - UPPER_ADDRESS only on a linear block (vk_mem_alloc.h: "can be used only with linear algorithm"),
//  - a linear block used as a double stack is never turned into a ring buffer ("Trying to use pool
//    with linear algorithm as double stack, while it is already being used as ring buffer"): in that
//    mode lower allocations are freed in LIFO order so the 1st vector never gets a free prefix
//    to wrap around into,
//  - sizes are > 0 and alignments are powers of two, only live handles are freed.
#define VMA_STATIC_VULKAN_FUNCTIONS 0
#define VMA_DYNAMIC_VULKAN_FUNCTIONS 0
#define VMA_IMPLEMENTATION
#include "vk_mem_alloc.h"

#include <vector>
#include "fuzz_input.h"

namespace {
struct Live {
    VmaVirtualAllocation a;
    bool upper;
};
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzInput in(data, size);
    const uint8_t mode = in.u8() % 3;  // 0 TLSF, 1 linear (ring buffer), 2 linear (double stack)
    const uint8_t sz = in.u8();
    VmaVirtualBlockCreateInfo ci = {};
    ci.size = ((VkDeviceSize)(sz & 0x3f) + 1) << (6 + (sz >> 6) * 4);  // 64 B .. 64 MiB
    if (mode != 0) ci.flags |= VMA_VIRTUAL_BLOCK_CREATE_LINEAR_ALGORITHM_BIT;

    VmaVirtualBlock block;
    if (vmaCreateVirtualBlock(&ci, &block) != VK_SUCCESS) return 0;

    std::vector<Live> live;
    unsigned userTag = 0;
    while (!in.empty() && live.size() < 4096) {
        const uint8_t op = in.u8();
        switch (op % 6) {
        case 0: case 1: case 2: {  // allocate
            const uint8_t f = in.u8();
            VmaVirtualAllocationCreateInfo ai = {};
            ai.size = (VkDeviceSize)in.u16() + 1;
            ai.size <<= (f & 3) * 6;  // up to ~1 TiB: exercises "too large" paths
            ai.alignment = (f & 0x10) ? (VkDeviceSize)1 << ((f >> 5) & 7) * 2 : 0;
            static const VmaVirtualAllocationCreateFlags strategies[4] = {
                0, VMA_VIRTUAL_ALLOCATION_CREATE_STRATEGY_MIN_MEMORY_BIT,
                VMA_VIRTUAL_ALLOCATION_CREATE_STRATEGY_MIN_TIME_BIT,
                VMA_VIRTUAL_ALLOCATION_CREATE_STRATEGY_MIN_OFFSET_BIT};
            ai.flags = strategies[(f >> 2) & 3];
            const bool upper = mode == 2 && (op & 0x80);
            if (upper) ai.flags |= VMA_VIRTUAL_ALLOCATION_CREATE_UPPER_ADDRESS_BIT;
            ai.pUserData = (void*)(uintptr_t)(++userTag);
            VmaVirtualAllocation a;
            VkDeviceSize offset;
            if (vmaVirtualAllocate(block, &ai, &a, &offset) == VK_SUCCESS) live.push_back({a, upper});
            break;
        }
        case 3: case 4: {  // free
            if (live.empty()) break;
            size_t k = in.u16() % live.size();
            if (mode == 2 && !live[k].upper) {
                // LIFO for lower-stack allocations: free the most recent live lower one.
                for (size_t j = live.size(); j-- > 0;)
                    if (!live[j].upper) { k = j; break; }
            }
            vmaVirtualFree(block, live[k].a);
            live.erase(live.begin() + k);
            break;
        }
        case 5: {  // queries
            const uint8_t q = in.u8();
            if (!live.empty()) {
                const size_t k = q % live.size();
                VmaVirtualAllocationInfo info;
                vmaGetVirtualAllocationInfo(block, live[k].a, &info);
                vmaSetVirtualAllocationUserData(block, live[k].a, (void*)(uintptr_t)q);
            }
            VmaStatistics st;
            vmaGetVirtualBlockStatistics(block, &st);
            VmaDetailedStatistics dst;
            vmaCalculateVirtualBlockStatistics(block, &dst);
            (void)vmaIsVirtualBlockEmpty(block);
            break;
        }
        }
    }

    for (VkBool32 detailed = 0; detailed <= 1; ++detailed) {
        char* s = nullptr;
        vmaBuildVirtualBlockStatsString(block, &s, detailed);
        vmaFreeVirtualBlockStatsString(block, s);
    }
    vmaClearVirtualBlock(block);
    vmaDestroyVirtualBlock(block);
    return 0;
}
