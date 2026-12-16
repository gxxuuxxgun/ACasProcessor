#include "stdafx.h"
#include <cstring>
#include <cstdio>
#include "TVCAS.h"
#include "TVCASTLV.h"
#include "B61.h"
#include "AcasCard.h"
#include "StreamDescrambler.h"

#pragma comment(lib, "ws2_32.lib")


#define LTEXT_(text) L##text
#define LTEXT(text) LTEXT_(text)


namespace
{

using B61::CCardReader;
using B61::CAcasKeyManager;
using B61::CStreamDescrambler;


class CCasDevice
	: public TVCAS::ICasDevice
	, protected TVCAS::Helper::CBaseImpl
{
public:
	CCasDevice(const TVCAS::CasDeviceInfo &DeviceInfo, std::unique_ptr<CCardReader> &&CardReader);

// IBase
	TVCAS_DECLARE_BASE
	LPCWSTR GetName() const override { return m_Name; }

// ICasDevice
	bool GetDeviceInfo(TVCAS::CasDeviceInfo *pInfo) const override;
	int GetCardCount() const override;
	bool GetCardName(int Index, LPWSTR pszName, int MaxName) const override;
	bool IsCardAvailable(LPCWSTR pszName) override;

private:
	~CCasDevice() = default;

	TVCAS::CasDeviceInfo m_CasDeviceInfo;
	std::unique_ptr<CCardReader> m_CardReader;
	WCHAR m_Name[9 + TVCAS::MAX_DEVICE_NAME];
};


CCasDevice::CCasDevice(const TVCAS::CasDeviceInfo &DeviceInfo, std::unique_ptr<CCardReader> &&CardReader)
	: m_CasDeviceInfo(DeviceInfo)
	, m_CardReader(std::move(CardReader))
{
	::swprintf_s(m_Name, L"CasDevice%s", DeviceInfo.Name);
}


bool CCasDevice::GetDeviceInfo(TVCAS::CasDeviceInfo *pInfo) const
{
	if (pInfo == nullptr)
		return false;

	*pInfo = m_CasDeviceInfo;

	return true;
}


int CCasDevice::GetCardCount() const
{
	return m_CardReader->GetReaderCount();
}


bool CCasDevice::GetCardName(int Index, LPWSTR pszName, int MaxName) const
{
	std::wstring Name;

	if (!m_CardReader->GetReaderName(Index, &Name))
		return false;

	if (pszName != nullptr && MaxName > 0)
		::lstrcpynW(pszName, Name.c_str(), MaxName);

	return true;
}


bool CCasDevice::IsCardAvailable(LPCWSTR pszName)
{
	if (pszName == nullptr)
		return false;

	return m_CardReader->IsReaderAvailable(pszName);
}




class CCasManagerB61
	: public TVCAS::ICasManager
	, protected TVCAS::Helper::CBaseImpl
	, protected CAcasKeyManager::CEventHandler
{
public:
	CCasManagerB61();

// IBase
	TVCAS_DECLARE_BASE
	LPCWSTR GetName() const override { return L"CasManagerB61"; }

// ICasManager
	bool Initialize(TVCAS::ICasClient *pClient) override;
	bool Reset() override;

	bool EnableDescramble(bool Enable) override;
	bool IsDescrambleEnabled() const override;
	bool EnableContract(bool Enable) override;
	bool IsContractEnabled() const override;

	int GetCasDeviceCount() const override;
	bool GetCasDeviceInfo(int Device, TVCAS::CasDeviceInfo *pInfo) const override;
	TVCAS::ICasDevice * OpenCasDevice(int Device) override;
	bool IsCasDeviceAvailable(int Device) override;
	bool CheckCasDeviceAvailability(int Device, bool *pAvailable, LPWSTR pszMessage, int MaxLength) override;
	int GetDefaultCasDevice() override;
	int GetCasDeviceByID(DWORD DeviceID) const override;
	int GetCasDeviceByName(LPCWSTR pszName) const override;

	bool OpenCasCard(int Device, LPCWSTR pszName) override;
	bool CloseCasCard() override;
	bool IsCasCardOpen() const override;
	int GetCasDevice() const override;
	int GetCasCardName(LPWSTR pszName, int MaxName) const override;
	bool GetCasCardInfo(TVCAS::CasCardInfo *pInfo) const override;
	bool SendCasCommand(const void *pSendData, DWORD SendSize, void *pRecvData, DWORD *pRecvSize) override;

	bool ProcessStream(const void *pSrcData, const DWORD SrcSize, void **ppDstData, DWORD *pDstSize) override;
	bool ProcessPacket(void *pData, DWORD PacketSize) override;

	ULONGLONG GetInputPacketCount() const override;
	ULONGLONG GetScramblePacketCount() const override;
	void ResetScramblePacketCount() override;

	bool SetDescrambleServiceID(WORD ServiceID) override;
	WORD GetDescrambleServiceID() const override;
	bool SetDescrambleServices(const WORD *pServiceIDList, int ServiceCount) override;
	bool GetDescrambleServices(WORD *pServiceIDList, int *pServiceCount) const override;
	WORD GetEcmPIDByServiceID(WORD ServiceID) const override;

	TVCAS::ContractStatus GetContractStatus(WORD NetworkID, WORD ServiceID, const SYSTEMTIME *pTime) override;
	TVCAS::ContractStatus GetContractPeriod(WORD NetworkID, WORD ServiceID, SYSTEMTIME *pTime) override;
	bool HasContractInfo(WORD NetworkID, WORD ServiceID) const override;

	int GetInstructionName(int Instruction, LPWSTR pszName, int MaxName) const override;
	UINT GetAvailableInstructions() const override;
	bool SetInstruction(int Instruction) override;
	int GetInstruction() const override;
	bool DescrambleBenchmarkTest(int Instruction, DWORD Round, DWORD *pTime) override;

private:
	enum {
		DEVICE_SMARTCARD,
		DEVICE_BONCASLINK,
		NUM_DEVICES
	};

	enum {
		INSTRUCTION_NORMAL,
		INSTRUCTION_AESNI
	};

	struct ReaderDeviceInfo {
		CCardReader::ReaderType Type;
		TVCAS::CasDeviceInfo Info;
	};

	static const ReaderDeviceInfo m_CasDeviceList[NUM_DEVICES];

	~CCasManagerB61();

// IBase
	bool GetPropertyImpl(LPCWSTR pszName, void *pProperty, SIZE_T *pSize) const override;

// CAcasKeyManager::CEventHandler
	void OnEcmSucceeded(CAcasKeyManager::EcmType Type, uint16_t EcmID) override;
	void OnEcmError(CAcasKeyManager::EcmType Type, uint16_t EcmID, LPCWSTR pszText, bool fRefused) override;

	void OnError(LPCWSTR pszText, LPCWSTR pszAdvise, LPCWSTR pszSystemMessage);
	void OutLog(TVCAS::LogType Type, LPCWSTR pszMessage);

	TVCAS::ICasClient *m_pClient;
	CAcasKeyManager m_KeyManager;
	CStreamDescrambler m_Descrambler;
	std::mutex m_StreamLock;
	bool m_fPacketWarned;
};


const CCasManagerB61::ReaderDeviceInfo CCasManagerB61::m_CasDeviceList[NUM_DEVICES] = {
	{CCardReader::ReaderType::SmartCard,  {1, 0, L"SmartCard",  L"スマートカードリーダー"}},
	{CCardReader::ReaderType::BonCasLink, {2, 0, L"BonCasLink", L"BonCasLink"}},
};


CCasManagerB61::CCasManagerB61()
	: m_pClient(nullptr)
	, m_Descrambler(m_KeyManager)
	, m_fPacketWarned(false)
{
	m_KeyManager.SetEventHandler(this);
}


CCasManagerB61::~CCasManagerB61()
{
	m_KeyManager.Shutdown();
	m_KeyManager.SetEventHandler(nullptr);

	if (m_pClient != nullptr)
		m_pClient->Release();
}


bool CCasManagerB61::Initialize(TVCAS::ICasClient *pClient)
{
	if (pClient == nullptr)
		return false;

	if (m_pClient != nullptr)
		m_pClient->Release();
	m_pClient = pClient;
	m_pClient->Refer();

	return Reset();
}


bool CCasManagerB61::Reset()
{
	std::lock_guard<std::mutex> Lock(m_StreamLock);

	m_Descrambler.Reset();
	m_KeyManager.Reset();

	return true;
}


bool CCasManagerB61::EnableDescramble(bool Enable)
{
	m_Descrambler.EnableDescramble(Enable);

	return true;
}


bool CCasManagerB61::IsDescrambleEnabled() const
{
	return m_Descrambler.IsDescrambleEnabled();
}


bool CCasManagerB61::EnableContract(bool Enable)
{
	return false;
}


bool CCasManagerB61::IsContractEnabled() const
{
	return false;
}


int CCasManagerB61::GetCasDeviceCount() const
{
	return NUM_DEVICES;
}


bool CCasManagerB61::GetCasDeviceInfo(int Device, TVCAS::CasDeviceInfo *pInfo) const
{
	if (Device < 0 || Device >= NUM_DEVICES || pInfo == nullptr)
		return false;

	*pInfo = m_CasDeviceList[Device].Info;

	return true;
}


TVCAS::ICasDevice * CCasManagerB61::OpenCasDevice(int Device)
{
	if (Device < 0 || Device >= NUM_DEVICES)
		return nullptr;

	std::unique_ptr<CCardReader> Reader = CCardReader::CreateCardReader(m_CasDeviceList[Device].Type);
	if (!Reader)
		return nullptr;

	return new CCasDevice(m_CasDeviceList[Device].Info, std::move(Reader));
}


bool CCasManagerB61::IsCasDeviceAvailable(int Device)
{
	if (Device < 0 || Device >= NUM_DEVICES)
		return false;

	std::unique_ptr<CCardReader> Reader = CCardReader::CreateCardReader(m_CasDeviceList[Device].Type);

	return Reader && Reader->IsAvailable();
}


bool CCasManagerB61::CheckCasDeviceAvailability(int Device, bool *pAvailable, LPWSTR pszMessage, int MaxLength)
{
	if (Device < 0 || Device >= NUM_DEVICES || pAvailable == nullptr)
		return false;

	std::unique_ptr<CCardReader> Reader = CCardReader::CreateCardReader(m_CasDeviceList[Device].Type);
	if (!Reader)
		return false;

	std::wstring Message;
	if (!Reader->CheckAvailability(pAvailable, &Message))
		return false;

	if (pszMessage != nullptr && MaxLength > 0)
		::lstrcpynW(pszMessage, Message.c_str(), MaxLength);

	return true;
}


int CCasManagerB61::GetDefaultCasDevice()
{
	if (IsCasDeviceAvailable(DEVICE_SMARTCARD))
		return DEVICE_SMARTCARD;

	return DEVICE_BONCASLINK;
}


int CCasManagerB61::GetCasDeviceByID(DWORD DeviceID) const
{
	for (int i = 0; i < NUM_DEVICES; i++) {
		if (m_CasDeviceList[i].Info.DeviceID == DeviceID)
			return i;
	}

	return -1;
}


int CCasManagerB61::GetCasDeviceByName(LPCWSTR pszName) const
{
	if (pszName == nullptr)
		return -1;

	for (int i = 0; i < NUM_DEVICES; i++) {
		if (::lstrcmpiW(m_CasDeviceList[i].Info.Name, pszName) == 0)
			return i;
	}

	return -1;
}


bool CCasManagerB61::OpenCasCard(int Device, LPCWSTR pszName)
{
	if (Device < 0 || Device >= NUM_DEVICES)
		return false;

	if (!m_KeyManager.OpenCard(m_CasDeviceList[Device].Type, pszName)) {
		OnError(
			m_KeyManager.GetLastErrorText().c_str(), nullptr,
			m_KeyManager.GetLastErrorSystemMessage().c_str());
		return false;
	}

	CAcasKeyManager::TSCasInfo TSInfo;
	if (m_KeyManager.GetTSCasInfo(&TSInfo)) {
		WCHAR szText[80];
		::swprintf_s(szText, L"カードは TS (2K) の復号にも使えます。(CA_system_id 0x%04X)", TSInfo.CASystemID);
		OutLog(TVCAS::LOG_INFO, szText);
	} else {
		OutLog(TVCAS::LOG_INFO, L"カードは TS (2K) の復号に対応していません。");
	}

	return true;
}


bool CCasManagerB61::CloseCasCard()
{
	m_KeyManager.CloseCard();

	return true;
}


bool CCasManagerB61::IsCasCardOpen() const
{
	return m_KeyManager.IsCardOpen();
}


int CCasManagerB61::GetCasDevice() const
{
	CCardReader::ReaderType Type;

	if (!m_KeyManager.GetReaderType(&Type))
		return -1;

	for (int i = 0; i < NUM_DEVICES; i++) {
		if (m_CasDeviceList[i].Type == Type)
			return i;
	}

	return -1;
}


int CCasManagerB61::GetCasCardName(LPWSTR pszName, int MaxName) const
{
	const std::wstring Name = m_KeyManager.GetReaderName();

	if (pszName != nullptr && MaxName > 0)
		::lstrcpynW(pszName, Name.c_str(), MaxName);

	return static_cast<int>(Name.length());
}


bool CCasManagerB61::GetCasCardInfo(TVCAS::CasCardInfo *pInfo) const
{
	return false;
}


bool CCasManagerB61::SendCasCommand(const void *pSendData, DWORD SendSize, void *pRecvData, DWORD *pRecvSize)
{
	return m_KeyManager.SendCommand(pSendData, SendSize, pRecvData, pRecvSize);
}


bool CCasManagerB61::ProcessStream(const void *pSrcData, const DWORD SrcSize, void **ppDstData, DWORD *pDstSize)
{
	if (pSrcData == nullptr || ppDstData == nullptr || pDstSize == nullptr)
		return false;

	std::lock_guard<std::mutex> Lock(m_StreamLock);

	const uint8_t *pOutData;
	size_t OutSize;
	m_Descrambler.Process(static_cast<const uint8_t *>(pSrcData), SrcSize, &pOutData, &OutSize);

	*ppDstData = const_cast<uint8_t *>(pOutData);
	*pDstSize = static_cast<DWORD>(OutSize);

	return true;
}


bool CCasManagerB61::ProcessPacket(void *pData, DWORD PacketSize)
{
	if (!m_fPacketWarned) {
		m_fPacketWarned = true;
		OutLog(TVCAS::LOG_ERROR, L"B61.tvcas はパケット単位の処理には対応していません。ACasProcessor から使用してください。");
	}

	return false;
}


ULONGLONG CCasManagerB61::GetInputPacketCount() const
{
	return m_Descrambler.GetInputPacketCount();
}


ULONGLONG CCasManagerB61::GetScramblePacketCount() const
{
	return m_Descrambler.GetScramblePacketCount();
}


void CCasManagerB61::ResetScramblePacketCount()
{
	m_Descrambler.ResetScramblePacketCount();
}


bool CCasManagerB61::SetDescrambleServiceID(WORD ServiceID)
{
	m_Descrambler.SetTargetServiceID(ServiceID);

	return true;
}


WORD CCasManagerB61::GetDescrambleServiceID() const
{
	return m_Descrambler.GetTargetServiceID();
}


bool CCasManagerB61::SetDescrambleServices(const WORD *pServiceIDList, int ServiceCount)
{
	return false;
}


bool CCasManagerB61::GetDescrambleServices(WORD *pServiceIDList, int *pServiceCount) const
{
	return false;
}


WORD CCasManagerB61::GetEcmPIDByServiceID(WORD ServiceID) const
{
	return m_Descrambler.GetEcmIDByServiceID(ServiceID);
}


TVCAS::ContractStatus CCasManagerB61::GetContractStatus(WORD NetworkID, WORD ServiceID, const SYSTEMTIME *pTime)
{
	return TVCAS::CONTRACT_UNKNOWN;
}


TVCAS::ContractStatus CCasManagerB61::GetContractPeriod(WORD NetworkID, WORD ServiceID, SYSTEMTIME *pTime)
{
	return TVCAS::CONTRACT_UNKNOWN;
}


bool CCasManagerB61::HasContractInfo(WORD NetworkID, WORD ServiceID) const
{
	return false;
}


int CCasManagerB61::GetInstructionName(int Instruction, LPWSTR pszName, int MaxName) const
{
	LPCWSTR pszInstruction;

	switch (Instruction) {
	case INSTRUCTION_NORMAL:
		pszInstruction = L"拡張命令なし";
		break;
	case INSTRUCTION_AESNI:
		pszInstruction = L"AES-NI";
		break;
	default:
		return 0;
	}

	if (pszName != nullptr && MaxName > 0)
		::lstrcpynW(pszName, pszInstruction, MaxName);

	return ::lstrlenW(pszInstruction);
}


UINT CCasManagerB61::GetAvailableInstructions() const
{
	UINT Flags = 1U << INSTRUCTION_NORMAL;

	if (B61::CAes128::IsAESNIAvailable())
		Flags |= 1U << INSTRUCTION_AESNI;

	return Flags;
}


bool CCasManagerB61::SetInstruction(int Instruction)
{
	if (Instruction < 0)
		Instruction = B61::CAes128::IsAESNIAvailable() ? INSTRUCTION_AESNI : INSTRUCTION_NORMAL;
	if (((1U << Instruction) & GetAvailableInstructions()) == 0)
		return false;

	std::lock_guard<std::mutex> Lock(m_StreamLock);

	m_Descrambler.EnableAESNI(Instruction == INSTRUCTION_AESNI);

	return true;
}


int CCasManagerB61::GetInstruction() const
{
	return m_Descrambler.IsAESNIEnabled() ? INSTRUCTION_AESNI : INSTRUCTION_NORMAL;
}


bool CCasManagerB61::DescrambleBenchmarkTest(int Instruction, DWORD Round, DWORD *pTime)
{
	if (Round == 0 || pTime == nullptr || Instruction < 0
			|| ((1U << Instruction) & GetAvailableInstructions()) == 0)
		return false;

	// 1 回 = MMTP パケット 1 個分のペイロード
	static const size_t PAYLOAD_SIZE = 1400;

	B61::CAes128 Aes;
	Aes.EnableAESNI(Instruction == INSTRUCTION_AESNI);
	uint8_t Key[16], Data[PAYLOAD_SIZE], Counter[16] = {};
	for (int i = 0; i < 16; i++)
		Key[i] = static_cast<uint8_t>(i * 17 + 3);
	for (size_t i = 0; i < PAYLOAD_SIZE; i++)
		Data[i] = static_cast<uint8_t>(i);
	Aes.SetKey(Key);

	const ULONGLONG StartTime = ::GetTickCount64();
	for (DWORD i = 0; i < Round; i++) {
		Counter[5] = static_cast<uint8_t>(i);
		Aes.ProcessCTR(Data, PAYLOAD_SIZE, Counter);
	}
	*pTime = static_cast<DWORD>(::GetTickCount64() - StartTime);

	return true;
}


bool CCasManagerB61::GetPropertyImpl(LPCWSTR pszName, void *pProperty, SIZE_T *pSize) const
{
	if (pszName == nullptr || pSize == nullptr)
		return false;

	ULONGLONG Value;
	const CAcasKeyManager::Statistics Stats = m_KeyManager.GetStatistics();

	if (::lstrcmpiW(pszName, L"DescrambledPacketCount") == 0)
		Value = m_Descrambler.GetDescrambledPacketCount();
	else if (::lstrcmpiW(pszName, L"EcmCount") == 0)
		Value = Stats.EcmCount;
	else if (::lstrcmpiW(pszName, L"EcmSuccessCount") == 0)
		Value = Stats.EcmSuccessCount;
	else if (::lstrcmpiW(pszName, L"EcmFailureCount") == 0)
		Value = Stats.EcmFailureCount;
	else
		return false;

	if (pProperty == nullptr) {
		*pSize = sizeof(ULONGLONG);
		return true;
	}
	if (*pSize < sizeof(ULONGLONG))
		return false;

	std::memcpy(pProperty, &Value, sizeof(ULONGLONG));
	*pSize = sizeof(ULONGLONG);

	return true;
}


void CCasManagerB61::OnEcmSucceeded(CAcasKeyManager::EcmType Type, uint16_t EcmID)
{
	WCHAR szText[64];
	::swprintf_s(
		szText,
		Type == CAcasKeyManager::EcmType::TS ?
			L"ECM (PID 0x%04X) から鍵を取得しました。" :
			L"ECM (packet_id 0x%04X) から鍵を取得しました。",
		EcmID);
	OutLog(TVCAS::LOG_INFO, szText);
}


void CCasManagerB61::OnEcmError(CAcasKeyManager::EcmType Type, uint16_t EcmID, LPCWSTR pszText, bool fRefused)
{
	if (m_pClient != nullptr) {
		TVCAS::EcmErrorInfo Info;

		Info.pszText = pszText;
		Info.EcmPID = EcmID;
		m_pClient->OnEvent(fRefused ? TVCAS::EVENT_ECM_REFUSED : TVCAS::EVENT_ECM_ERROR, &Info);
	}
}


void CCasManagerB61::OnError(LPCWSTR pszText, LPCWSTR pszAdvise, LPCWSTR pszSystemMessage)
{
	if (m_pClient != nullptr) {
		TVCAS::ErrorInfo Info;

		Info.Code = 0;
		Info.pszText = pszText;
		Info.pszAdvise = (pszAdvise != nullptr && pszAdvise[0] != L'\0') ? pszAdvise : nullptr;
		Info.pszSystemMessage =
			(pszSystemMessage != nullptr && pszSystemMessage[0] != L'\0') ? pszSystemMessage : nullptr;
		m_pClient->OnError(&Info);
	}
}


void CCasManagerB61::OutLog(TVCAS::LogType Type, LPCWSTR pszMessage)
{
	if (m_pClient != nullptr)
		m_pClient->OutLog(Type, pszMessage);
}

}




extern "C" __declspec(dllexport) BOOL WINAPI TVCAS_GetModuleInfo(TVCAS::ModuleInfo *pInfo)
{
	if (pInfo == nullptr)
		return FALSE;

	pInfo->LibVersion = TVCAS::LIB_VERSION;
	pInfo->Flags = TVCAS::MODULE_FLAG_TLV_STREAM;
	pInfo->Name = LTEXT(TVCAS_MODULE_NAME);
	pInfo->Version = LTEXT(TVCAS_MODULE_VERSION);

	return TRUE;
}


extern "C" __declspec(dllexport) TVCAS::IBase * WINAPI TVCAS_CreateInstance(REFIID riid)
{
	if (riid == __uuidof(TVCAS::ICasManager))
		return new CCasManagerB61;

	return nullptr;
}
