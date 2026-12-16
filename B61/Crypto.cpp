#include "stdafx.h"
#include "Crypto.h"
#include <cstring>
#include <intrin.h>
#include <wmmintrin.h>
#include <emmintrin.h>


namespace B61
{

namespace
{

const uint8_t SBox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

inline uint32_t Load32(const uint8_t *p)
{
	return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

inline void Store32(uint8_t *p, uint32_t v)
{
	p[0] = uint8_t(v >> 24);
	p[1] = uint8_t(v >> 16);
	p[2] = uint8_t(v >> 8);
	p[3] = uint8_t(v);
}

inline uint32_t SubWord(uint32_t w)
{
	return (uint32_t(SBox[w >> 24]) << 24) | (uint32_t(SBox[(w >> 16) & 0xFF]) << 16)
		| (uint32_t(SBox[(w >> 8) & 0xFF]) << 8) | SBox[w & 0xFF];
}

inline uint8_t XTime(uint8_t x)
{
	return uint8_t((x << 1) ^ ((x & 0x80) ? 0x1B : 0x00));
}

inline void IncrementCounter(uint8_t c[16])
{
	for (int i = 15; i >= 0; i--) {
		if (++c[i] != 0)
			break;
	}
}

inline __m128i KeyAssist(__m128i t1, __m128i t2)
{
	t2 = _mm_shuffle_epi32(t2, 0xFF);
	t1 = _mm_xor_si128(t1, _mm_slli_si128(t1, 4));
	t1 = _mm_xor_si128(t1, _mm_slli_si128(t1, 4));
	t1 = _mm_xor_si128(t1, _mm_slli_si128(t1, 4));
	return _mm_xor_si128(t1, t2);
}

}


bool CAes128::IsAESNIAvailable()
{
	int Info[4] = {};
	__cpuid(Info, 1);
	return (Info[2] & (1 << 25)) != 0;
}


CAes128::CAes128()
	: m_RoundKey()
	, m_RoundKeyNI()
	, m_fAESNI(IsAESNIAvailable())
{
}


void CAes128::EnableAESNI(bool fEnable)
{
	m_fAESNI = fEnable && IsAESNIAvailable();
}


void CAes128::SetKey(const uint8_t Key[16])
{
	static const uint32_t RCon[10] = {
		0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
		0x20000000, 0x40000000, 0x80000000, 0x1B000000, 0x36000000
	};

	for (int i = 0; i < 4; i++)
		m_RoundKey[i] = Load32(Key + 4 * i);
	for (int i = 4; i < 44; i++) {
		uint32_t t = m_RoundKey[i - 1];
		if ((i & 3) == 0)
			t = SubWord((t << 8) | (t >> 24)) ^ RCon[i / 4 - 1];
		m_RoundKey[i] = m_RoundKey[i - 4] ^ t;
	}

	if (IsAESNIAvailable()) {
		__m128i k[11];
		k[0] = _mm_loadu_si128(reinterpret_cast<const __m128i *>(Key));
		k[1] = KeyAssist(k[0], _mm_aeskeygenassist_si128(k[0], 0x01));
		k[2] = KeyAssist(k[1], _mm_aeskeygenassist_si128(k[1], 0x02));
		k[3] = KeyAssist(k[2], _mm_aeskeygenassist_si128(k[2], 0x04));
		k[4] = KeyAssist(k[3], _mm_aeskeygenassist_si128(k[3], 0x08));
		k[5] = KeyAssist(k[4], _mm_aeskeygenassist_si128(k[4], 0x10));
		k[6] = KeyAssist(k[5], _mm_aeskeygenassist_si128(k[5], 0x20));
		k[7] = KeyAssist(k[6], _mm_aeskeygenassist_si128(k[6], 0x40));
		k[8] = KeyAssist(k[7], _mm_aeskeygenassist_si128(k[7], 0x80));
		k[9] = KeyAssist(k[8], _mm_aeskeygenassist_si128(k[8], 0x1B));
		k[10] = KeyAssist(k[9], _mm_aeskeygenassist_si128(k[9], 0x36));
		for (int i = 0; i < 11; i++)
			_mm_store_si128(reinterpret_cast<__m128i *>(m_RoundKeyNI[i]), k[i]);
	}
}


void CAes128::EncryptBlock(const uint8_t In[16], uint8_t Out[16]) const
{
	uint8_t s[16], t[16];

	for (int i = 0; i < 4; i++)
		Store32(s + 4 * i, Load32(In + 4 * i) ^ m_RoundKey[i]);

	for (int Round = 1; Round <= 10; Round++) {
		// SubBytes + ShiftRows
		for (int c = 0; c < 4; c++) {
			for (int r = 0; r < 4; r++)
				t[4 * c + r] = SBox[s[4 * ((c + r) & 3) + r]];
		}
		if (Round != 10) {
			// MixColumns
			for (int c = 0; c < 4; c++) {
				const uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
				const uint8_t x = a0 ^ a1 ^ a2 ^ a3;
				s[4 * c + 0] = a0 ^ x ^ XTime(a0 ^ a1);
				s[4 * c + 1] = a1 ^ x ^ XTime(a1 ^ a2);
				s[4 * c + 2] = a2 ^ x ^ XTime(a2 ^ a3);
				s[4 * c + 3] = a3 ^ x ^ XTime(a3 ^ a0);
			}
		} else {
			std::memcpy(s, t, 16);
		}
		for (int i = 0; i < 4; i++)
			Store32(s + 4 * i, Load32(s + 4 * i) ^ m_RoundKey[4 * Round + i]);
	}

	std::memcpy(Out, s, 16);
}


void CAes128::ProcessCTR(uint8_t *pData, size_t Size, uint8_t Counter[16]) const
{
	if (m_fAESNI) {
		ProcessCTR_AESNI(pData, Size, Counter);
		return;
	}

	for (size_t Pos = 0; Pos < Size; Pos += 16) {
		uint8_t KeyStream[16];
		EncryptBlock(Counter, KeyStream);
		IncrementCounter(Counter);
		const size_t n = Size - Pos < 16 ? Size - Pos : 16;
		for (size_t i = 0; i < n; i++)
			pData[Pos + i] ^= KeyStream[i];
	}
}


void CAes128::ProcessCTR_AESNI(uint8_t *pData, size_t Size, uint8_t Counter[16]) const
{
	__m128i k[11];
	for (int i = 0; i < 11; i++)
		k[i] = _mm_load_si128(reinterpret_cast<const __m128i *>(m_RoundKeyNI[i]));

	auto Encrypt = [&k](__m128i b) {
		b = _mm_xor_si128(b, k[0]);
		for (int i = 1; i < 10; i++)
			b = _mm_aesenc_si128(b, k[i]);
		return _mm_aesenclast_si128(b, k[10]);
	};

	size_t Pos = 0;

	while (Pos + 64 <= Size) {
		__m128i c[4];
		for (int i = 0; i < 4; i++) {
			c[i] = _mm_loadu_si128(reinterpret_cast<const __m128i *>(Counter));
			IncrementCounter(Counter);
		}
		__m128i *d = reinterpret_cast<__m128i *>(pData + Pos);
		for (int i = 0; i < 4; i++)
			_mm_storeu_si128(d + i, _mm_xor_si128(_mm_loadu_si128(d + i), Encrypt(c[i])));
		Pos += 64;
	}

	while (Pos < Size) {
		alignas(16) uint8_t KeyStream[16];
		_mm_store_si128(
			reinterpret_cast<__m128i *>(KeyStream),
			Encrypt(_mm_loadu_si128(reinterpret_cast<const __m128i *>(Counter))));
		IncrementCounter(Counter);
		const size_t n = Size - Pos < 16 ? Size - Pos : 16;
		for (size_t i = 0; i < n; i++)
			pData[Pos + i] ^= KeyStream[i];
		Pos += n;
	}
}




namespace
{

const uint32_t SHA256K[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

inline uint32_t RotR(uint32_t x, int n)
{
	return (x >> n) | (x << (32 - n));
}

void SHA256Block(uint32_t h[8], const uint8_t Block[64])
{
	uint32_t w[64];

	for (int i = 0; i < 16; i++)
		w[i] = Load32(Block + 4 * i);
	for (int i = 16; i < 64; i++) {
		const uint32_t s0 = RotR(w[i - 15], 7) ^ RotR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		const uint32_t s1 = RotR(w[i - 2], 17) ^ RotR(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
	for (int i = 0; i < 64; i++) {
		const uint32_t t1 = hh + (RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25)) + ((e & f) ^ (~e & g)) + SHA256K[i] + w[i];
		const uint32_t t2 = (RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
		hh = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	h[4] += e;
	h[5] += f;
	h[6] += g;
	h[7] += hh;
}

inline uint32_t RotL(uint32_t x, int n)
{
	return (x << n) | (x >> (32 - n));
}

// MULTI2 のラウンド関数 π1 - π4
inline void Pi1(uint32_t &L, uint32_t &R)
{
	R ^= L;
}

inline void Pi2(uint32_t &L, uint32_t R, uint32_t K1)
{
	const uint32_t x = R + K1;
	const uint32_t y = RotL(x, 1) + x - 1;
	L ^= RotL(y, 4) ^ y;
}

inline void Pi3(uint32_t L, uint32_t &R, uint32_t K2, uint32_t K3)
{
	const uint32_t x = L + K2;
	const uint32_t y = RotL(x, 2) + x + 1;
	const uint32_t z = RotL(y, 8) ^ y;
	const uint32_t a = z + K3;
	const uint32_t b = RotL(a, 1) - a;
	R ^= RotL(b, 16) ^ (b | L);
}

inline void Pi4(uint32_t &L, uint32_t R, uint32_t K4)
{
	const uint32_t x = R + K4;
	L ^= RotL(x, 2) + x + 1;
}

constexpr int MULTI2_ROUND = 4;

}




CMulti2::CMulti2()
	: m_SystemKey()
	, m_CBCInitialL(0)
	, m_CBCInitialR(0)
	, m_WorkKey()
{
}


void CMulti2::SetSystemKey(const uint8_t SystemKey[32])
{
	for (int i = 0; i < 8; i++)
		m_SystemKey[i] = Load32(SystemKey + 4 * i);
}


void CMulti2::SetCBCInitialValue(const uint8_t Value[8])
{
	m_CBCInitialL = Load32(Value);
	m_CBCInitialR = Load32(Value + 4);
}


// データ鍵 (スクランブル鍵) とシステム鍵からワーク鍵を作る
void CMulti2::SetScrambleKey(const uint8_t Key[8])
{
	const uint32_t *k = m_SystemKey;
	uint32_t L = Load32(Key), R = Load32(Key + 4);

	Pi1(L, R);
	Pi2(L, R, k[0]);
	m_WorkKey[0] = L;
	Pi3(L, R, k[1], k[2]);
	m_WorkKey[1] = R;
	Pi4(L, R, k[3]);
	m_WorkKey[2] = L;
	Pi1(L, R);
	m_WorkKey[3] = R;
	Pi2(L, R, k[4]);
	m_WorkKey[4] = L;
	Pi3(L, R, k[5], k[6]);
	m_WorkKey[5] = R;
	Pi4(L, R, k[7]);
	m_WorkKey[6] = L;
	Pi1(L, R);
	m_WorkKey[7] = R;
}


void CMulti2::EncryptBlock(uint32_t &L, uint32_t &R) const
{
	const uint32_t *k = m_WorkKey;

	for (int i = 0; i < MULTI2_ROUND; i++) {
		Pi1(L, R);
		Pi2(L, R, k[0]);
		Pi3(L, R, k[1], k[2]);
		Pi4(L, R, k[3]);
		Pi1(L, R);
		Pi2(L, R, k[4]);
		Pi3(L, R, k[5], k[6]);
		Pi4(L, R, k[7]);
	}
}


void CMulti2::DecryptBlock(uint32_t &L, uint32_t &R) const
{
	const uint32_t *k = m_WorkKey;

	for (int i = 0; i < MULTI2_ROUND; i++) {
		Pi4(L, R, k[7]);
		Pi3(L, R, k[5], k[6]);
		Pi2(L, R, k[4]);
		Pi1(L, R);
		Pi4(L, R, k[3]);
		Pi3(L, R, k[1], k[2]);
		Pi2(L, R, k[0]);
		Pi1(L, R);
	}
}


void CMulti2::Decrypt(uint8_t *pData, size_t Size) const
{
	uint32_t CBCL = m_CBCInitialL, CBCR = m_CBCInitialR;

	for (; Size >= 8; pData += 8, Size -= 8) {
		const uint32_t SrcL = Load32(pData), SrcR = Load32(pData + 4);
		uint32_t L = SrcL, R = SrcR;
		DecryptBlock(L, R);
		Store32(pData, L ^ CBCL);
		Store32(pData + 4, R ^ CBCR);
		CBCL = SrcL;
		CBCR = SrcR;
	}

	if (Size > 0) {
		EncryptBlock(CBCL, CBCR);
		uint8_t Pad[8];
		Store32(Pad, CBCL);
		Store32(Pad + 4, CBCR);
		for (size_t i = 0; i < Size; i++)
			pData[i] ^= Pad[i];
	}
}


void SHA256(const void *pData, size_t Size, uint8_t Hash[32])
{
	const uint8_t *p = static_cast<const uint8_t *>(pData);
	uint32_t h[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
	};
	size_t Pos = 0;

	for (; Pos + 64 <= Size; Pos += 64)
		SHA256Block(h, p + Pos);

	uint8_t Tail[128] = {};
	const size_t Remain = Size - Pos;
	std::memcpy(Tail, p + Pos, Remain);
	Tail[Remain] = 0x80;
	const size_t TailSize = Remain + 1 + 8 <= 64 ? 64 : 128;
	const uint64_t Bits = uint64_t(Size) * 8;
	for (int i = 0; i < 8; i++)
		Tail[TailSize - 1 - i] = uint8_t(Bits >> (8 * i));
	SHA256Block(h, Tail);
	if (TailSize == 128)
		SHA256Block(h, Tail + 64);

	for (int i = 0; i < 8; i++)
		Store32(Hash + 4 * i, h[i]);
}

}
