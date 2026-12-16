#include "stdafx.h"
#include "StreamUtil.h"


namespace B61
{

namespace
{

struct CRC32Table
{
	uint32_t Table[256];

	CRC32Table()
	{
		for (uint32_t i = 0; i < 256; i++) {
			uint32_t c = i << 24;
			for (int j = 0; j < 8; j++)
				c = (c & 0x80000000) ? (c << 1) ^ 0x04C11DB7 : (c << 1);
			Table[i] = c;
		}
	}
};

}


uint32_t CalcCRC32(const uint8_t *pData, size_t Size)
{
	static const CRC32Table CRCTable;

	uint32_t CRC = 0xFFFFFFFF;
	for (size_t i = 0; i < Size; i++)
		CRC = (CRC << 8) ^ CRCTable.Table[(CRC >> 24) ^ pData[i]];

	return CRC;
}

}
