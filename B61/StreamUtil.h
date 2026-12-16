#pragma once

#include <cstdint>
#include <cstddef>


namespace B61
{

	inline uint16_t Load16(const uint8_t *p) { return uint16_t((p[0] << 8) | p[1]); }
	inline uint32_t Load32(const uint8_t *p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }

	// PSI / SI のセクションの CRC32 (MPEG-2)。CRC を含めて計算すると正しいセクションでは 0 になる
	uint32_t CalcCRC32(const uint8_t *pData, size_t Size);

}
