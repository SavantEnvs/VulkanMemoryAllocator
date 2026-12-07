// Fuzzes a real VmaAllocator over mocked VmaVulkanFunctions (no GPU): a fuzzer-chosen sequence of
// vmaAllocateMemory / vmaCreateBuffer / vmaFreeMemory / map + copy + flush ops on the default pools
// and on one custom pool (TLSF or linear), then defragmentation (FAST/BALANCED/FULL/EXTENSIVE with
// fuzzed limits and per-move IGNORE/DESTROY/COPY), statistics, the JSON stats dump and teardown.
//
// The mock: 2 heaps / 2 memory types (device-local, and host-visible non-coherent with
// nonCoherentAtomSize 64); vkAllocateMemory returns a calloc'd buffer as the VkDeviceMemory handle so
// vkMapMemory hands back real memory.
//
// VMA_ASSERT stays enabled (assert()); the harness only obeys the contract VMA asserts:
//  - UPPER_ADDRESS only on a linear pool with maxBlockCount 1, and a double-stack linear pool frees its
//    lower allocations in LIFO order so it never becomes a ring buffer (see fuzz_virtual_block.cpp),
//  - no DEDICATED_MEMORY_BIT on a custom pool (pools have an explicit block size),
//  - map/copy only on allocations created with a HOST_ACCESS flag in the host-visible type,
//    and offsets/sizes of flush/copy within the allocation,
//  - a move marked DESTROY frees its source allocation, so it is dropped from the live list.
#define VMA_STATIC_VULKAN_FUNCTIONS 0
#define VMA_DYNAMIC_VULKAN_FUNCTIONS 0
#define VMA_VULKAN_VERSION 1000000
#define VMA_IMPLEMENTATION
#include "vk_mem_alloc.h"

#include <cstdlib>
#include <cstring>
#include <vector>
#include "fuzz_input.h"

namespace {

constexpr VkDeviceSize kHeap0 = 32ull << 20;
constexpr VkDeviceSize kHeap1 = 16ull << 20;
uint64_t g_nextHandle = 1;
uint32_t g_reqSizeMul = 1;  // per-input: scales the buffer memory requirement

void VKAPI_CALL GetProps(VkPhysicalDevice, VkPhysicalDeviceProperties* p) {
    memset(p, 0, sizeof *p);
    p->apiVersion = VK_API_VERSION_1_0;
    p->limits.bufferImageGranularity = 1024;
    p->limits.nonCoherentAtomSize = 64;
    p->limits.maxMemoryAllocationCount = 4096;
}
void VKAPI_CALL GetMemProps(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties* p) {
    memset(p, 0, sizeof *p);
    p->memoryHeapCount = 2;
    p->memoryHeaps[0].size = kHeap0;
    p->memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
    p->memoryHeaps[1].size = kHeap1;
    p->memoryTypeCount = 2;
    p->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    p->memoryTypes[0].heapIndex = 0;
    p->memoryTypes[1].propertyFlags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    p->memoryTypes[1].heapIndex = 1;
}
VkResult VKAPI_CALL AllocMem(VkDevice, const VkMemoryAllocateInfo* i, const VkAllocationCallbacks*, VkDeviceMemory* m) {
    const VkDeviceSize heap = i->memoryTypeIndex == 0 ? kHeap0 : kHeap1;
    if (i->allocationSize == 0 || i->allocationSize > heap) return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    void* p = calloc(1, (size_t)i->allocationSize);
    if (!p) return VK_ERROR_OUT_OF_HOST_MEMORY;
    *m = (VkDeviceMemory)p;
    return VK_SUCCESS;
}
void VKAPI_CALL FreeMem(VkDevice, VkDeviceMemory m, const VkAllocationCallbacks*) { free((void*)m); }
VkResult VKAPI_CALL MapMem(VkDevice, VkDeviceMemory m, VkDeviceSize off, VkDeviceSize, VkMemoryMapFlags, void** pp) {
    *pp = (char*)(void*)m + off;
    return VK_SUCCESS;
}
void VKAPI_CALL UnmapMem(VkDevice, VkDeviceMemory) {}
VkResult VKAPI_CALL FlushRanges(VkDevice, uint32_t, const VkMappedMemoryRange*) { return VK_SUCCESS; }
VkResult VKAPI_CALL BindB(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize) { return VK_SUCCESS; }
VkResult VKAPI_CALL BindI(VkDevice, VkImage, VkDeviceMemory, VkDeviceSize) { return VK_SUCCESS; }
// Buffers/images carry their requested size in a small heap record behind the handle.
struct FakeObj { VkDeviceSize size; };
void VKAPI_CALL BReq(VkDevice, VkBuffer b, VkMemoryRequirements* r) {
    r->size = ((FakeObj*)(void*)b)->size * g_reqSizeMul;
    r->alignment = 256;
    r->memoryTypeBits = 3;
}
void VKAPI_CALL IReq(VkDevice, VkImage im, VkMemoryRequirements* r) {
    r->size = ((FakeObj*)(void*)im)->size;
    r->alignment = 4096;
    r->memoryTypeBits = 1;
}
VkResult VKAPI_CALL CreateB(VkDevice, const VkBufferCreateInfo* ci, const VkAllocationCallbacks*, VkBuffer* b) {
    *b = (VkBuffer)(void*)new FakeObj{ci->size};
    return VK_SUCCESS;
}
void VKAPI_CALL DestroyB(VkDevice, VkBuffer b, const VkAllocationCallbacks*) { delete (FakeObj*)(void*)b; }
VkResult VKAPI_CALL CreateI(VkDevice, const VkImageCreateInfo* ci, const VkAllocationCallbacks*, VkImage* im) {
    *im = (VkImage)(void*)new FakeObj{(VkDeviceSize)ci->extent.width * ci->extent.height * 4};
    return VK_SUCCESS;
}
void VKAPI_CALL DestroyI(VkDevice, VkImage im, const VkAllocationCallbacks*) { delete (FakeObj*)(void*)im; }
void VKAPI_CALL CmdCopy(VkCommandBuffer, VkBuffer, VkBuffer, uint32_t, const VkBufferCopy*) {}

enum Kind { kMemory, kBuffer, kImage };
struct Live {
    VmaAllocation a;
    Kind kind;
    VkBuffer buffer;
    VkImage image;
    bool hostAccess;
    bool inPool;
    bool upper;
};

void Release(VmaAllocator A, const Live& l) {
    switch (l.kind) {
    case kMemory: vmaFreeMemory(A, l.a); break;
    case kBuffer: vmaDestroyBuffer(A, l.buffer, l.a); break;
    case kImage: vmaDestroyImage(A, l.image, l.a); break;
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzInput in(data, size);
    g_reqSizeMul = 1;

    VmaVulkanFunctions f = {};
    f.vkGetPhysicalDeviceProperties = GetProps;
    f.vkGetPhysicalDeviceMemoryProperties = GetMemProps;
    f.vkAllocateMemory = AllocMem;
    f.vkFreeMemory = FreeMem;
    f.vkMapMemory = MapMem;
    f.vkUnmapMemory = UnmapMem;
    f.vkFlushMappedMemoryRanges = FlushRanges;
    f.vkInvalidateMappedMemoryRanges = FlushRanges;
    f.vkBindBufferMemory = BindB;
    f.vkBindImageMemory = BindI;
    f.vkGetBufferMemoryRequirements = BReq;
    f.vkGetImageMemoryRequirements = IReq;
    f.vkCreateBuffer = CreateB;
    f.vkDestroyBuffer = DestroyB;
    f.vkCreateImage = CreateI;
    f.vkDestroyImage = DestroyI;
    f.vkCmdCopyBuffer = CmdCopy;

    const uint8_t cfg = in.u8();
    const uint8_t poolCfg = in.u8();
    VmaAllocatorCreateInfo aci = {};
    aci.physicalDevice = (VkPhysicalDevice)(uintptr_t)0x1000;
    aci.device = (VkDevice)(uintptr_t)0x2000;
    aci.instance = (VkInstance)(uintptr_t)0x3000;
    aci.pVulkanFunctions = &f;
    aci.vulkanApiVersion = VK_API_VERSION_1_0;
    aci.preferredLargeHeapBlockSize = (VkDeviceSize)64 << 10 << (cfg & 3);  // 64 KiB .. 512 KiB
    VkDeviceSize heapLimits[2] = {VK_WHOLE_SIZE, (VkDeviceSize)1 << 20};
    if (cfg & 4) aci.pHeapSizeLimit = heapLimits;

    VmaAllocator A;
    if (vmaCreateAllocator(&aci, &A) != VK_SUCCESS) return 0;

    // Custom pool: TLSF or linear (ring buffer) or linear double stack (maxBlockCount 1).
    const uint8_t poolMode = poolCfg % 3;
    VmaPoolCreateInfo pci = {};
    pci.memoryTypeIndex = (poolCfg >> 2) & 1;
    pci.blockSize = (VkDeviceSize)4 << 10 << ((poolCfg >> 3) & 3);  // 4 KiB .. 32 KiB
    pci.minBlockCount = (poolCfg >> 5) & 1;
    pci.maxBlockCount = poolMode == 2 ? 1 : ((poolCfg >> 6) & 3);
    if (poolMode != 0) pci.flags |= VMA_POOL_CREATE_LINEAR_ALGORITHM_BIT;
    VmaPool P = VK_NULL_HANDLE;
    if (vmaCreatePool(A, &pci, &P) != VK_SUCCESS) P = VK_NULL_HANDLE;
    if (P) vmaSetPoolName(A, P, "fuzz pool");

    std::vector<Live> live;
    std::vector<uint8_t> scratch(4096);
    uint32_t frame = 0;
    while (!in.empty() && live.size() < 1024) {
        const uint8_t op = in.u8();
        switch (op % 8) {
        case 0: case 1: case 2: {  // vmaAllocateMemory
            const uint8_t fl = in.u8();
            VkMemoryRequirements req = {};
            req.size = ((VkDeviceSize)in.u16() + 1) << ((fl & 3) * 4);
            req.alignment = (VkDeviceSize)1 << ((fl >> 2) & 7) * 2;
            req.memoryTypeBits = ((fl >> 5) & 3) ? ((fl >> 5) & 3) : 3;
            VmaAllocationCreateInfo ai = {};
            const bool inPool = P && (op & 0x08);
            bool upper = false;
            if (inPool) {
                ai.pool = P;
                upper = poolMode == 2 && (op & 0x10);
                if (upper) ai.flags |= VMA_ALLOCATION_CREATE_UPPER_ADDRESS_BIT;
            } else if (op & 0x10) {
                ai.flags |= VMA_ALLOCATION_CREATE_DEDICATED_MEMORY_BIT;
            }
            static const VmaAllocationCreateFlags strategies[4] = {
                0, VMA_ALLOCATION_CREATE_STRATEGY_MIN_MEMORY_BIT,
                VMA_ALLOCATION_CREATE_STRATEGY_MIN_TIME_BIT,
                VMA_ALLOCATION_CREATE_STRATEGY_MIN_OFFSET_BIT};
            ai.flags |= strategies[(op >> 5) & 3];
            if (fl & 0x80) ai.flags |= VMA_ALLOCATION_CREATE_HOST_ACCESS_RANDOM_BIT | VMA_ALLOCATION_CREATE_MAPPED_BIT;
            // DEDICATED + NEVER_ALLOCATE is asserted ("makes no sense"), so only one of them.
            if ((op & 0x80) && !inPool && !(op & 0x10)) ai.flags |= VMA_ALLOCATION_CREATE_NEVER_ALLOCATE_BIT;
            ai.requiredFlags = (fl & 0x80) ? VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT : 0;
            VmaAllocation a;
            VmaAllocationInfo info;
            if (vmaAllocateMemory(A, &req, &ai, &a, &info) == VK_SUCCESS)
                live.push_back({a, kMemory, VK_NULL_HANDLE, VK_NULL_HANDLE,
                                (fl & 0x80) && info.memoryType == 1, inPool, upper});
            break;
        }
        case 3: {  // vmaCreateBuffer / vmaCreateImage with VMA_MEMORY_USAGE_AUTO
            const uint8_t fl = in.u8();
            const uint16_t s = in.u16();
            VmaAllocationCreateInfo ai = {};
            ai.usage = (fl & 1) ? VMA_MEMORY_USAGE_AUTO_PREFER_HOST : VMA_MEMORY_USAGE_AUTO;
            if (fl & 2) ai.flags |= VMA_ALLOCATION_CREATE_HOST_ACCESS_SEQUENTIAL_WRITE_BIT;
            if (fl & 4) ai.flags |= VMA_ALLOCATION_CREATE_DEDICATED_MEMORY_BIT;
            if (fl & 8) ai.flags |= VMA_ALLOCATION_CREATE_CAN_ALIAS_BIT;
            VmaAllocationInfo info;
            if (fl & 0x10) {
                VkImageCreateInfo ici = {VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};
                ici.imageType = VK_IMAGE_TYPE_2D;
                ici.format = VK_FORMAT_R8G8B8A8_UNORM;
                ici.extent = {(uint32_t)(s & 0xff) + 1, (uint32_t)(s >> 8) + 1, 1};
                ici.mipLevels = ici.arrayLayers = 1;
                ici.samples = VK_SAMPLE_COUNT_1_BIT;
                ici.tiling = (fl & 0x20) ? VK_IMAGE_TILING_LINEAR : VK_IMAGE_TILING_OPTIMAL;
                ici.usage = VK_IMAGE_USAGE_SAMPLED_BIT;
                VkImage im;
                VmaAllocation a;
                ai.flags &= ~VMA_ALLOCATION_CREATE_HOST_ACCESS_SEQUENTIAL_WRITE_BIT;
                if (vmaCreateImage(A, &ici, &ai, &im, &a, &info) == VK_SUCCESS)
                    live.push_back({a, kImage, VK_NULL_HANDLE, im, false, false, false});
            } else {
                g_reqSizeMul = (fl & 0x20) ? 2 : 1;
                VkBufferCreateInfo bci = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
                bci.size = (VkDeviceSize)s + 1;
                bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT;
                VkBuffer b;
                VmaAllocation a;
                if (vmaCreateBuffer(A, &bci, &ai, &b, &a, &info) == VK_SUCCESS)
                    live.push_back({a, kBuffer, b, VK_NULL_HANDLE,
                                    (fl & 2) && info.memoryType == 1, false, false});
                g_reqSizeMul = 1;
            }
            break;
        }
        case 4: case 5: {  // free
            if (live.empty()) break;
            size_t k = in.u16() % live.size();
            if (poolMode == 2 && live[k].inPool && !live[k].upper) {
                for (size_t j = live.size(); j-- > 0;)  // LIFO for the lower stack
                    if (live[j].inPool && !live[j].upper) { k = j; break; }
            }
            Release(A, live[k]);
            live.erase(live.begin() + k);
            break;
        }
        case 6: {  // map / copy / flush / invalidate on a host-accessible allocation
            const uint8_t q = in.u8();
            const uint16_t o = in.u16();
            if (live.empty()) break;
            const Live& l = live[q % live.size()];
            if (!l.hostAccess) break;
            VmaAllocationInfo info;
            vmaGetAllocationInfo(A, l.a, &info);
            const VkDeviceSize off = o % info.size;
            const VkDeviceSize len = (info.size - off) < scratch.size() ? (info.size - off) : scratch.size();
            switch ((q >> 5) & 3) {
            case 0: {
                void* p = nullptr;
                if (vmaMapMemory(A, l.a, &p) == VK_SUCCESS) {
                    memset((char*)p + off, q, (size_t)len);
                    vmaUnmapMemory(A, l.a);
                }
                break;
            }
            case 1: vmaCopyMemoryToAllocation(A, scratch.data(), l.a, off, len); break;
            case 2: vmaCopyAllocationToMemory(A, l.a, off, scratch.data(), len); break;
            case 3:
                vmaFlushAllocation(A, l.a, off, (o & 1) ? VK_WHOLE_SIZE : len);
                vmaInvalidateAllocation(A, l.a, off, (o & 1) ? VK_WHOLE_SIZE : len);
                break;
            }
            break;
        }
        case 7: {  // queries
            vmaSetCurrentFrameIndex(A, ++frame);
            VmaBudget budgets[VK_MAX_MEMORY_HEAPS];
            vmaGetHeapBudgets(A, budgets);
            VmaTotalStatistics ts;
            vmaCalculateStatistics(A, &ts);
            if (P) {
                VmaStatistics ps;
                vmaGetPoolStatistics(A, P, &ps);
                VmaDetailedStatistics pds;
                vmaCalculatePoolStatistics(A, P, &pds);
                (void)vmaCheckPoolCorruption(A, P);
            }
            if (!live.empty()) {
                VmaAllocationInfo2 info2;
                vmaGetAllocationInfo2(A, live[op % live.size()].a, &info2);
            }
            break;
        }
        }
    }

    // Defragmentation of the default pools or the custom pool (refused for linear pools).
    const uint8_t df = in.u8();
    if (df & 1) {
        static const VmaDefragmentationFlags algos[5] = {
            0, VMA_DEFRAGMENTATION_FLAG_ALGORITHM_FAST_BIT, VMA_DEFRAGMENTATION_FLAG_ALGORITHM_BALANCED_BIT,
            VMA_DEFRAGMENTATION_FLAG_ALGORITHM_FULL_BIT, VMA_DEFRAGMENTATION_FLAG_ALGORITHM_EXTENSIVE_BIT};
        VmaDefragmentationInfo di = {};
        di.flags = algos[(df >> 1) % 5];
        di.pool = (df & 0x10) ? P : VK_NULL_HANDLE;
        di.maxAllocationsPerPass = in.u8();
        di.maxBytesPerPass = (VkDeviceSize)in.u16() << 4;
        VmaDefragmentationContext ctx;
        if (vmaBeginDefragmentation(A, &di, &ctx) == VK_SUCCESS) {
            for (int pass = 0; pass < 64; ++pass) {
                VmaDefragmentationPassMoveInfo mi = {};
                if (vmaBeginDefragmentationPass(A, ctx, &mi) != VK_INCOMPLETE) break;
                for (uint32_t m = 0; m < mi.moveCount; ++m) {
                    VmaDefragmentationMove& mv = mi.pMoves[m];
                    const uint8_t choice = in.u8() % 4;
                    if (choice == 1) {
                        mv.operation = VMA_DEFRAGMENTATION_MOVE_OPERATION_IGNORE;
                    } else if (choice == 2) {
                        // DESTROY frees the source allocation (and its resource handle is ours to drop).
                        for (size_t k = 0; k < live.size(); ++k) {
                            if (live[k].a == mv.srcAllocation) {
                                if (live[k].kind == kBuffer) DestroyB(nullptr, live[k].buffer, nullptr);
                                if (live[k].kind == kImage) DestroyI(nullptr, live[k].image, nullptr);
                                live.erase(live.begin() + k);
                                mv.operation = VMA_DEFRAGMENTATION_MOVE_OPERATION_DESTROY;
                                break;
                            }
                        }
                    } else {
                        // COPY: move the bytes like an application would, via mapped memory.
                        VmaAllocationInfo src, dst;
                        vmaGetAllocationInfo(A, mv.srcAllocation, &src);
                        vmaGetAllocationInfo(A, mv.dstTmpAllocation, &dst);
                        if (src.deviceMemory && dst.deviceMemory && src.size == dst.size)
                            memmove((char*)(void*)dst.deviceMemory + dst.offset,
                                    (char*)(void*)src.deviceMemory + src.offset, (size_t)src.size);
                    }
                }
                if (vmaEndDefragmentationPass(A, ctx, &mi) != VK_INCOMPLETE) break;
            }
            VmaDefragmentationStats stats;
            vmaEndDefragmentation(A, ctx, &stats);
        }
    }

    for (VkBool32 detailed = 0; detailed <= 1; ++detailed) {
        char* s = nullptr;
        vmaBuildStatsString(A, &s, detailed);
        vmaFreeStatsString(A, s);
    }
    for (const Live& l : live) Release(A, l);
    if (P) vmaDestroyPool(A, P);
    vmaDestroyAllocator(A);
    return 0;
}
