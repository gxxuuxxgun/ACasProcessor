#pragma once

#include "AcasCard.h"
#include "Crypto.h"
#include <map>
#include <vector>
#include <mutex>
#include <atomic>


namespace B61
{

	// TS (BS/広帯域CS/地上の 2K 放送) のスクランブルを 188 バイトのパケット単位でその場で解除する。
	// PAT と PMT の CA 記述子から ES ごとの ECM の PID を求め、ECM をカードに送って得た鍵で MULTI2 の復号を行う。
	class CTsDescrambler
	{
	public:
		static constexpr uint16_t PID_INVALID = 0xFFFF;
		static constexpr size_t PACKET_SIZE = 188;

		CTsDescrambler(CAcasKeyManager &KeyManager);

		void Reset();
		void ProcessPacket(uint8_t *pPacket);

		void EnableDescramble(bool fEnable) { m_fDescramble = fEnable; }
		void SetTargetServiceID(uint16_t ServiceID) { m_TargetServiceID = ServiceID; }
		uint16_t GetEcmPIDByServiceID(uint16_t ServiceID) const;

		uint64_t GetInputPacketCount() const { return m_InputPacketCount; }
		uint64_t GetScramblePacketCount() const { return m_ScramblePacketCount; }
		void ResetScramblePacketCount() { m_ScramblePacketCount = 0; }
		uint64_t GetDescrambledPacketCount() const { return m_DescrambledPacketCount; }

	private:
		// PSI のセクションを TS パケットのペイロードから組み立てる
		class CSectionAssembler
		{
		public:
			void Reset();
			template<typename THandler> void Input(const uint8_t *pPacket, THandler Handler);

		private:
			bool Append(const uint8_t *pData, size_t Size, size_t *pUsed);

			std::vector<uint8_t> m_Section;
			bool m_fStarted = false;
			int m_LastContinuityCounter = -1;
		};

		enum class PIDType : uint8_t {
			None,
			PAT,
			PMT,
			ECM,
		};

		struct ESInfo {
			uint16_t EcmPID = PID_INVALID;
			std::vector<uint16_t> ServiceList;
		};

		struct ProgramInfo {
			uint16_t PMTPID = PID_INVALID;
			std::vector<uint8_t> LastPMT;
			uint16_t EcmPID = PID_INVALID;
			std::vector<std::pair<uint16_t, uint16_t>> ESList;	// ES の PID と ECM の PID
		};

		// ECM の PID ごとの MULTI2 の状態
		struct KeyState {
			bool fValid[2] = {};
			uint8_t Key[2][8] = {};
			CMulti2 Multi2[2];
		};

		void OnPAT(const uint8_t *pSection, size_t Size);
		void OnPMT(uint16_t PID, const uint8_t *pSection, size_t Size);
		void OnECM(uint16_t PID, const uint8_t *pSection, size_t Size);
		void UpdatePIDMap();
		void DescramblePacket(uint8_t *pPacket, bool fOdd);
		bool IsTargetEcm(uint16_t EcmPID) const;
		bool UpdateCasInfo();

		CAcasKeyManager &m_KeyManager;

		PIDType m_PIDType[0x2000];
		std::map<uint16_t, CSectionAssembler> m_SectionMap;
		std::vector<uint8_t> m_LastPAT;
		std::map<uint16_t, ProgramInfo> m_ProgramMap;
		std::map<uint16_t, ESInfo> m_ESMap;
		std::map<uint16_t, KeyState> m_KeyStateMap;
		CAcasKeyManager::TSCasInfo m_CasInfo;

		// サービスごとの ECM の PID (他のスレッドから参照される)
		mutable std::mutex m_ServiceLock;
		std::map<uint16_t, std::vector<uint16_t>> m_ServiceEcmMap;

		std::atomic<bool> m_fDescramble;
		std::atomic<uint16_t> m_TargetServiceID;
		std::atomic<uint64_t> m_InputPacketCount;
		std::atomic<uint64_t> m_ScramblePacketCount;
		std::atomic<uint64_t> m_DescrambledPacketCount;
	};

}
