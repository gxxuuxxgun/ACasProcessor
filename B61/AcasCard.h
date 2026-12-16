#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <deque>
#include <memory>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <atomic>


namespace B61
{

	class CCardReader
	{
	public:
		enum class ReaderType {
			SmartCard,
			BonCasLink,
		};

		static std::unique_ptr<CCardReader> CreateCardReader(ReaderType Type);

		virtual ~CCardReader() = default;

		virtual ReaderType GetReaderType() const = 0;
		virtual bool IsAvailable() = 0;
		virtual bool CheckAvailability(bool *pAvailable, std::wstring *pMessage) = 0;
		virtual int GetReaderCount() const = 0;
		virtual bool GetReaderName(int Index, std::wstring *pName) const = 0;
		virtual bool IsReaderAvailable(LPCWSTR pszName) = 0;
		virtual bool Open(LPCWSTR pszName) = 0;
		virtual void Close() = 0;
		virtual bool IsOpen() const = 0;
		virtual bool Reconnect() = 0;
		// 応答は SW1 SW2 を含む
		virtual bool Transmit(const uint8_t *pCommand, size_t CommandSize, std::vector<uint8_t> *pResponse) = 0;
		virtual bool BeginTransaction() { return true; }
		virtual void EndTransaction() {}

		const std::wstring & GetOpenedName() const { return m_OpenedName; }
		const std::wstring & GetLastErrorText() const { return m_ErrorText; }
		const std::wstring & GetLastErrorSystemMessage() const { return m_ErrorSystemMessage; }

	protected:
		void SetError(LPCWSTR pszText, LPCWSTR pszSystemMessage = nullptr);
		void ClearError();

		std::wstring m_OpenedName;
		std::wstring m_ErrorText;
		std::wstring m_ErrorSystemMessage;
	};


	// A-CAS カードで ECM から復号鍵を得る。
	// カードとの通信は専用スレッドで行い、ストリームの処理スレッドを止めない。
	// TLV (高度BS) は ARIB STD-B61 のコマンド、TS (BS/広帯域CS/地上の 2K) は
	// ARIB TR-B39 第1部 第5編 付属7 の共用受信機のコマンドを使う。
	class CAcasKeyManager
	{
	public:
		enum class EcmType {
			TLV,
			TS,
		};

		class CEventHandler
		{
		public:
			// EcmID は TLV では packet_id、TS では PID
			virtual void OnEcmSucceeded(EcmType Type, uint16_t EcmID) = 0;
			virtual void OnEcmError(EcmType Type, uint16_t EcmID, LPCWSTR pszText, bool fRefused) = 0;
		};

		struct Statistics {
			uint32_t EcmCount;
			uint32_t EcmSuccessCount;
			uint32_t EcmFailureCount;
		};

		// TS の復号に使う情報 (BS/広帯域CS/地上用の初期設定条件コマンドの応答)
		struct TSCasInfo {
			uint16_t CASystemID;
			uint8_t SystemKey[32];
			uint8_t CBCInitialValue[8];
		};

		CAcasKeyManager();
		~CAcasKeyManager();

		void Shutdown();
		void SetEventHandler(CEventHandler *pHandler);
		bool OpenCard(CCardReader::ReaderType Type, LPCWSTR pszName);
		void CloseCard();
		bool IsCardOpen() const;
		bool GetReaderType(CCardReader::ReaderType *pType) const;
		std::wstring GetReaderName() const;
		const std::wstring & GetLastErrorText() const { return m_ErrorText; }
		const std::wstring & GetLastErrorSystemMessage() const { return m_ErrorSystemMessage; }
		bool SendCommand(const void *pSendData, DWORD SendSize, void *pRecvData, DWORD *pRecvSize);

		// カードが TS (2K) の復号に対応していなければ false
		bool GetTSCasInfo(TSCasInfo *pInfo) const;

		void Reset();
		// pData は ECM セクションの本体 (セクションヘッダと CRC を除く)
		void OnECM(EcmType Type, uint16_t EcmID, const uint8_t *pData, size_t Size);
		// 鍵は TLV では 16 バイト、TS では先頭の 8 バイト。
		// パリティが前回と異なり、その ECM がカードで処理中なら WaitTime まで待つ
		bool GetKey(EcmType Type, uint16_t EcmID, bool fOdd, uint8_t Key[16], DWORD WaitTime);
		Statistics GetStatistics() const;

	private:
		struct EcmResult {
			bool fSucceeded = false;
			bool fRefused = false;
			uint8_t OddKey[16] = {};
			uint8_t EvenKey[16] = {};
			std::wstring ErrorText;
		};

		struct KeySlot {
			bool fValid = false;
			bool fBusy = false;
			int LastResult = -1;
			int LastParity = -1;
			uint8_t OddKey[16] = {};
			uint8_t EvenKey[16] = {};
			std::vector<uint8_t> LastECM;
		};

		static uint32_t MakeSlotID(EcmType Type, uint16_t EcmID) { return (uint32_t(Type) << 16) | EcmID; }

		void WorkerThread();
		bool Authenticate(uint8_t SessionKey[32], std::wstring *pError);
		bool InitializeTS(std::wstring *pError);
		void ProcessECM(EcmType Type, const std::vector<uint8_t> &ECM, EcmResult *pResult);
		bool ProcessAcasECM(const std::vector<uint8_t> &ECM, EcmResult *pResult);
		bool ProcessTSECM(const std::vector<uint8_t> &ECM, EcmResult *pResult);
		// 視聴できなければ pResult にエラーを設定して false を返す
		static bool CheckEcmReturnCode(const std::vector<uint8_t> &Response, EcmResult *pResult);
		bool TransmitCommand(const std::vector<uint8_t> &Command, std::vector<uint8_t> *pResponse, std::wstring *pError);

		mutable std::mutex m_Lock;
		std::condition_variable m_Condition;
		std::thread m_Thread;
		bool m_fQuit;
		std::deque<std::pair<uint32_t, std::vector<uint8_t>>> m_Queue;
		std::map<uint32_t, KeySlot> m_KeySlots;
		uint32_t m_Generation;
		CEventHandler *m_pEventHandler;

		mutable std::mutex m_CardLock;
		std::unique_ptr<CCardReader> m_CardReader;
		std::wstring m_ErrorText;
		std::wstring m_ErrorSystemMessage;
		std::atomic<bool> m_fCardOpened;
		std::atomic<bool> m_fTSAvailable;
		// m_Lock で保護する (ストリームの処理スレッドがカードとの通信を待たないように)
		TSCasInfo m_TSCasInfo;

		std::atomic<uint32_t> m_EcmCount;
		std::atomic<uint32_t> m_EcmSuccessCount;
		std::atomic<uint32_t> m_EcmFailureCount;
	};

}
