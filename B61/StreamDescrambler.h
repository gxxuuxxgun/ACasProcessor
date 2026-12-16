#pragma once

#include "TlvDescrambler.h"
#include "TsDescrambler.h"
#include <vector>
#include <atomic>


namespace B61
{

	// 任意の区切りで入力されるストリームを TS か TLV に同期させ、パケット単位でスクランブルを解除する。
	// 完結していない末尾のパケットは次の入力まで保持し、TS と TLV 以外のバイト列はそのまま出力する。
	class CStreamDescrambler
	{
	public:
		static constexpr uint16_t ECM_ID_INVALID = 0xFFFF;

		CStreamDescrambler(CAcasKeyManager &KeyManager);

		void Reset();
		// 出力は次の Process() か Reset() の呼び出しまで有効
		void Process(const uint8_t *pData, size_t Size, const uint8_t **ppOutData, size_t *pOutSize);

		void EnableDescramble(bool fEnable);
		bool IsDescrambleEnabled() const { return m_fDescramble; }
		void SetTargetServiceID(uint16_t ServiceID);
		uint16_t GetTargetServiceID() const { return m_TargetServiceID; }
		void EnableAESNI(bool fEnable) { m_Tlv.EnableAESNI(fEnable); }
		bool IsAESNIEnabled() const { return m_Tlv.IsAESNIEnabled(); }
		// 最後に同期した形式での ECM の ID (TLV は packet_id、TS は PID)
		uint16_t GetEcmIDByServiceID(uint16_t ServiceID) const;

		uint64_t GetInputPacketCount() const;
		uint64_t GetScramblePacketCount() const;
		void ResetScramblePacketCount();
		uint64_t GetDescrambledPacketCount() const;

	private:
		enum class SyncState {
			None,
			TLV,
			TS,
		};

		CTlvDescrambler m_Tlv;
		CTsDescrambler m_Ts;

		std::vector<uint8_t> m_Buffer;
		std::vector<uint8_t> m_Carry;
		SyncState m_SyncState;
		std::atomic<bool> m_fLastSyncTS;
		std::atomic<bool> m_fDescramble;
		std::atomic<uint16_t> m_TargetServiceID;
	};

}
