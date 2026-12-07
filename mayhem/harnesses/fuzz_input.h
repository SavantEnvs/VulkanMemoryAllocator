// Small byte reader shared by the VMA harnesses: returns 0 once the input is exhausted.
#pragma once
#include <cstddef>
#include <cstdint>

struct FuzzInput {
    const uint8_t* d;
    size_t n;
    size_t pos = 0;
    FuzzInput(const uint8_t* data, size_t size) : d(data), n(size) {}
    bool empty() const { return pos >= n; }
    uint8_t u8() { return pos < n ? d[pos++] : 0; }
    uint16_t u16() { return (uint16_t)(u8() | (u8() << 8)); }
    uint32_t u32() { return (uint32_t)u16() | ((uint32_t)u16() << 16); }
};
