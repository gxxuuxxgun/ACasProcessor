#pragma once

#include "AcasCard.h"
#include "Crypto.h"
#include <unordered_map>


namespace B61
{

	// TLV パケットに含まれる MMTP パケットのスクランブルをその場で解除する。
	class CTlvDescrambler
	{
	public:
		static constexpr uint16_t PACKET_ID_INVALID = 0xFFFF;

		CTlvDescrambler(CAcasKeyManager &KeyManager);

		void Reset();
		// pData は完結した TLV パケット (ヘッダを含む)
		void ProcessPacket(uint8_t *pData, size_t Size);

		void EnableDescramble(bool fEnable) { m_fDescramble = fEnable; }
		void SetTargetServiceID(uint16_t ServiceID) { m_TargetServiceID = ServiceID; }
		void EnableAESNI(bool fEnable);
		bool IsAESNIEnabled() const { return m_Aes.IsAESNIEnabled(); }
		uint16_t GetEcmPacketIDByServiceID(uint16_t ServiceID) const;

		uint64_t GetInputPacketCount() const { return m_InputPacketCount; }
		uint64_t GetScramblePacketCount() const { return m_ScramblePacketCount; }
		void ResetScramblePacketCount() { m_ScramblePacketCount = 0; }
		uint64_t GetDescrambledPacketCount() const { return m_DescrambledPacketCount; }

	private:
		struct AssetInfo {
			uint16_t ServiceID;
			uint16_t EcmPacketID;
		};

		struct SignalingState {
			uint32_t LastSequenceNumber = 0;
			bool fHasSequenceNumber = false;
			bool fFragmentOpen = false;
			std::vector<uint8_t> FragmentBuffer;
		};

		struct ServiceInfo {
			uint16_t EcmPacketID = PACKET_ID_INVALID;
			std::vector<uint16_t> EcmPacketIDList;
		};

		void ProcessMMTP(uint8_t *pData, size_t Size, uint8_t *pIPv6Header);
		void ProcessSignaling(uint16_t PacketID, const uint8_t *pData, size_t Size, bool fContinuous);
		void ProcessMessage(uint16_t PacketID, const uint8_t *pData, size_t Size);
		void ProcessMPT(const uint8_t *pData, size_t Size);
		void ProcessSection(uint16_t PacketID, const uint8_t *pData, size_t Size);
		bool IsTargetEcm(uint16_t EcmPacketID) const;

		CAcasKeyManager &m_KeyManager;
		CAes128 m_Aes;
		uint8_t m_CurrentKey[16];
		bool m_fKeyValid;

		std::unordered_map<uint16_t, AssetInfo> m_AssetMap;
		std::unordered_map<uint16_t, SignalingState> m_SignalingMap;
		uint16_t m_LastEcmPacketID;

		mutable std::mutex m_ServiceLock;
		std::map<uint16_t, ServiceInfo> m_ServiceMap;

		std::atomic<bool> m_fDescramble;
		std::atomic<uint16_t> m_TargetServiceID;
		std::atomic<uint64_t> m_InputPacketCount;
		std::atomic<uint64_t> m_ScramblePacketCount;
		std::atomic<uint64_t> m_DescrambledPacketCount;
	};

}
