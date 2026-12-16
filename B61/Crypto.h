#pragma once

#include <cstdint>
#include <cstddef>


namespace B61
{

	class CAes128
	{
	public:
		static bool IsAESNIAvailable();

		CAes128();

		void EnableAESNI(bool fEnable);
		bool IsAESNIEnabled() const { return m_fAESNI; }
		void SetKey(const uint8_t Key[16]);
		// Counter はビッグエンディアンの 128 ビット整数として進める
		void ProcessCTR(uint8_t *pData, size_t Size, uint8_t Counter[16]) const;

	private:
		void EncryptBlock(const uint8_t In[16], uint8_t Out[16]) const;
		void ProcessCTR_AESNI(uint8_t *pData, size_t Size, uint8_t Counter[16]) const;

		uint32_t m_RoundKey[44];
		alignas(16) uint8_t m_RoundKeyNI[11][16];
		bool m_fAESNI;
	};

	// MULTI2 (ラウンド数 4) の CBC+OFB による復号 (ARIB STD-B25 第1部、TS の 2K 放送)
	class CMulti2
	{
	public:
		CMulti2();

		void SetSystemKey(const uint8_t SystemKey[32]);
		void SetCBCInitialValue(const uint8_t Value[8]);
		void SetScrambleKey(const uint8_t Key[8]);
		// 8 バイト単位のブロックは CBC、末尾の端数は直前の暗号文ブロックを暗号化した値との XOR (OFB)
		void Decrypt(uint8_t *pData, size_t Size) const;

	private:
		void EncryptBlock(uint32_t &L, uint32_t &R) const;
		void DecryptBlock(uint32_t &L, uint32_t &R) const;

		uint32_t m_SystemKey[8];
		uint32_t m_CBCInitialL;
		uint32_t m_CBCInitialR;
		uint32_t m_WorkKey[8];
	};

	void SHA256(const void *pData, size_t Size, uint8_t Hash[32]);

}
