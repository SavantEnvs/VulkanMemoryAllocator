// Known-answer functional test of VMA's CPU-only allocator core (VmaVirtualBlock): exact offsets
// chosen by the TLSF and linear algorithms, out-of-memory results, statistics and the JSON dump.
// Upstream's own tests (src/Tests.cpp) need a real Vulkan device, so this exercises the same
// metadata code through the public virtual-block API. Prints "PASS <name>" / "FAIL <name>" per
// check and "SELFTEST DONE" at the end; mayhem/test.sh counts them.
#define VMA_STATIC_VULKAN_FUNCTIONS 0
#define VMA_DYNAMIC_VULKAN_FUNCTIONS 0
#define VMA_IMPLEMENTATION
#include "vk_mem_alloc.h"

#include <cstdio>
#include <cstring>
#include <string>

static int g_failed = 0;
static void check(bool ok, const char* name) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++g_failed;
}

static VmaVirtualBlock make(VkDeviceSize size, bool linear) {
    VmaVirtualBlockCreateInfo ci = {};
    ci.size = size;
    if (linear) ci.flags = VMA_VIRTUAL_BLOCK_CREATE_LINEAR_ALGORITHM_BIT;
    VmaVirtualBlock b = VK_NULL_HANDLE;
    if (vmaCreateVirtualBlock(&ci, &b) != VK_SUCCESS) return VK_NULL_HANDLE;
    return b;
}

static VkResult alloc(VmaVirtualBlock b, VkDeviceSize size, VkDeviceSize align, VmaVirtualAllocationCreateFlags flags,
                      VmaVirtualAllocation* a, VkDeviceSize* off) {
    VmaVirtualAllocationCreateInfo ai = {};
    ai.size = size;
    ai.alignment = align;
    ai.flags = flags;
    return vmaVirtualAllocate(b, &ai, a, off);
}

int main() {
    // Linear: lower stack, alignment, upper stack, out of memory, LIFO free.
    {
        VmaVirtualBlock b = make(1024, true);
        check(b != VK_NULL_HANDLE, "linear_create");
        VmaVirtualAllocation a1, a2, a3, a4;
        VkDeviceSize o1 = 99, o2 = 99, o3 = 99, o4 = 99;
        check(alloc(b, 100, 0, 0, &a1, &o1) == VK_SUCCESS && o1 == 0, "linear_first_at_0");
        check(alloc(b, 100, 64, 0, &a2, &o2) == VK_SUCCESS && o2 == 128, "linear_aligned_at_128");
        check(alloc(b, 100, 0, VMA_VIRTUAL_ALLOCATION_CREATE_UPPER_ADDRESS_BIT, &a3, &o3) == VK_SUCCESS && o3 == 924,
              "linear_upper_at_924");
        check(alloc(b, 800, 0, 0, &a4, &o4) == VK_ERROR_OUT_OF_DEVICE_MEMORY, "linear_out_of_memory");
        check(alloc(b, 5000, 0, 0, &a4, &o4) == VK_ERROR_OUT_OF_DEVICE_MEMORY, "linear_larger_than_block");
        VmaStatistics st;
        vmaGetVirtualBlockStatistics(b, &st);
        check(st.allocationBytes == 300 && st.blockBytes == 1024 && st.blockCount == 1, "linear_statistics");
        VmaDetailedStatistics ds;
        vmaCalculateVirtualBlockStatistics(b, &ds);
        // (Linear metadata does not count virtual allocations made without pUserData, so only block totals.)
        check(ds.statistics.blockBytes == 1024 && ds.statistics.blockCount == 1,
              "linear_detailed_statistics");
        VmaVirtualAllocationInfo info;
        vmaGetVirtualAllocationInfo(b, a2, &info);
        check(info.offset == 128 && info.size == 100, "linear_allocation_info");
        vmaVirtualFree(b, a2);
        check(alloc(b, 600, 0, 0, &a4, &o4) == VK_SUCCESS && o4 == 100, "linear_reuse_after_lifo_free");
        vmaClearVirtualBlock(b);
        check(vmaIsVirtualBlockEmpty(b) == VK_TRUE, "linear_clear_empties");
        vmaDestroyVirtualBlock(b);
    }
    // Linear ring buffer: free from the front, then wrap around.
    {
        VmaVirtualBlock b = make(1000, true);
        VmaVirtualAllocation a[3], w;
        VkDeviceSize o[3], ow = 0;
        for (int i = 0; i < 3; ++i) alloc(b, 300, 0, 0, &a[i], &o[i]);
        check(o[0] == 0 && o[1] == 300 && o[2] == 600, "ring_sequential_offsets");
        vmaVirtualFree(b, a[0]);
        check(alloc(b, 250, 0, 0, &w, &ow) == VK_SUCCESS && ow == 0, "ring_wraps_to_0");
        VmaVirtualAllocation x;
        VkDeviceSize ox;
        check(alloc(b, 100, 0, 0, &x, &ox) == VK_ERROR_OUT_OF_DEVICE_MEMORY, "ring_full_between");
        vmaClearVirtualBlock(b);
        vmaDestroyVirtualBlock(b);
    }
    // TLSF: first allocation at 0, holes are reused, statistics, JSON dump.
    {
        VmaVirtualBlock b = make(1 << 20, false);
        VmaVirtualAllocation a1, a2, a3;
        VkDeviceSize o1 = 99, o2 = 99, o3 = 99;
        check(alloc(b, 4096, 0, 0, &a1, &o1) == VK_SUCCESS && o1 == 0, "tlsf_first_at_0");
        check(alloc(b, 4096, 0, 0, &a2, &o2) == VK_SUCCESS && o2 == 4096, "tlsf_second_adjacent");
        vmaVirtualFree(b, a1);
        check(alloc(b, 4096, 0, VMA_VIRTUAL_ALLOCATION_CREATE_STRATEGY_MIN_OFFSET_BIT, &a3, &o3) == VK_SUCCESS && o3 == 0,
              "tlsf_reuses_freed_hole");
        check(alloc(b, (2 << 20), 0, 0, &a1, &o1) == VK_ERROR_OUT_OF_DEVICE_MEMORY, "tlsf_larger_than_block");
        VmaDetailedStatistics ds;
        vmaCalculateVirtualBlockStatistics(b, &ds);
        check(ds.statistics.allocationCount == 2 && ds.statistics.allocationBytes == 8192 &&
                  ds.allocationSizeMin == 4096 && ds.allocationSizeMax == 4096 && ds.unusedRangeCount == 1,
              "tlsf_detailed_statistics");
        char* s = nullptr;
        vmaBuildVirtualBlockStatsString(b, &s, VK_TRUE);
        const std::string json = s ? s : "";
        vmaFreeVirtualBlockStatsString(b, s);
        check(json.find("\"BlockBytes\": 1048576") != std::string::npos &&
                  json.find("\"AllocationBytes\": 8192") != std::string::npos,
              "tlsf_json_stats");
        vmaVirtualFree(b, a2);
        vmaVirtualFree(b, a3);
        check(vmaIsVirtualBlockEmpty(b) == VK_TRUE, "tlsf_empty_after_free");
        vmaDestroyVirtualBlock(b);
    }
    printf("SELFTEST DONE failed=%d\n", g_failed);
    return g_failed ? 1 : 0;
}
