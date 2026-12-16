#include "stdafx.h"
#include "AcasCard.h"
#include "Crypto.h"
#include <cstring>
#include <random>
#include <type_traits>


namespace B61
{

namespace
{

// A0 コマンドで共有するセッション鍵 Kcl の導出に使うマスター鍵
const uint8_t AcasMasterKey[32] = {
	0x4F, 0x4C, 0x7C, 0xEB, 0x34, 0xFE, 0xB0, 0xA3, 0x1E, 0x41, 0x19, 0x51, 0xE1, 0x35, 0x15, 0x12,
	0x87, 0xD3, 0x3D, 0x33, 0xD4, 0x9B, 0x4F, 0x52, 0x05, 0x77, 0xF9, 0xEF, 0xE5, 0x56, 0x1F, 0x32,
};

constexpr LPCWSTR BONCASLINK_DEFAULT_ADDRESS = L"127.0.0.1:51377";
constexpr DWORD BONCASLINK_CONNECT_TIMEOUT = 3000;
constexpr DWORD BONCASLINK_IO_TIMEOUT = 5000;

enum class EcmReturnType {
	Viewable,
	NotContracted,
	Error,
};

/*
	ECM の応答の戻り値
	ARIB STD-B61 第1編 第3部 表 6-37、ARIB TR-B39 第1部 第5編 表 5-5 (CAS 関連のエラー通知) と付属7 表 A7-11
*/
EcmReturnType GetEcmReturnType(uint16_t ReturnCode)
{
	switch (ReturnCode) {
	case 0x0800:	// 購入済み: 視聴中 (ティア)
	case 0x0600:	// 購入済み: 視聴中 (CaPPV)
	case 0x4680:	// 購入可: プレビュー中
	// ARIB STD-B25 の PPV
	case 0x0200:
	case 0x0400:
	case 0x4280:
	case 0x4480:
		return EcmReturnType::Viewable;

	case 0xA103:	// 非契約 (Kw なし)
	case 0x8901:	// 非契約: 契約外
	case 0x8701:
	case 0x8902:	// 非契約: 期限切れ
	case 0x8702:
	case 0x8903:	// 非契約: 視聴制限
	case 0x8703:
	case 0x8700:	// 購入可: プレビュー外
	case 0x8608:	// 購入不可
		return EcmReturnType::NotContracted;
	}

	return EcmReturnType::Error;
}


std::wstring GetSystemErrorMessage(DWORD Code)
{
	WCHAR szMessage[256];
	const DWORD Length = ::FormatMessageW(
		FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
		Code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), szMessage, _countof(szMessage), nullptr);
	if (Length == 0) {
		::swprintf_s(szMessage, L"エラーコード 0x%08X", Code);
		return szMessage;
	}
	std::wstring Message(szMessage, Length);
	while (!Message.empty() && (Message.back() == L'\r' || Message.back() == L'\n'))
		Message.pop_back();
	return Message;
}




// winscard.dll は動的に読み込む。TVTest のフォルダに置かれた代替の winscard.dll
// (BonCasLink のプロキシ等) はトランザクションと再接続の関数を持たないことがあるため、それらは任意とする
class CSmartCardReader : public CCardReader
{
public:
	CSmartCardReader();
	~CSmartCardReader();

	ReaderType GetReaderType() const override { return ReaderType::SmartCard; }
	bool IsAvailable() override;
	bool CheckAvailability(bool *pAvailable, std::wstring *pMessage) override;
	int GetReaderCount() const override;
	bool GetReaderName(int Index, std::wstring *pName) const override;
	bool IsReaderAvailable(LPCWSTR pszName) override;
	bool Open(LPCWSTR pszName) override;
	void Close() override;
	bool IsOpen() const override { return m_hCard != 0; }
	bool Reconnect() override;
	bool Transmit(const uint8_t *pCommand, size_t CommandSize, std::vector<uint8_t> *pResponse) override;
	bool BeginTransaction() override;
	void EndTransaction() override;

private:
	bool Connect(LPCWSTR pszName);

	HMODULE m_hLib;
	decltype(&::SCardEstablishContext) m_pEstablishContext;
	decltype(&::SCardReleaseContext) m_pReleaseContext;
	decltype(&::SCardIsValidContext) m_pIsValidContext;
	decltype(&::SCardListReadersW) m_pListReaders;
	decltype(&::SCardGetStatusChangeW) m_pGetStatusChange;
	decltype(&::SCardConnectW) m_pConnect;
	decltype(&::SCardDisconnect) m_pDisconnect;
	decltype(&::SCardTransmit) m_pTransmit;
	decltype(&::SCardReconnect) m_pReconnect;
	decltype(&::SCardBeginTransaction) m_pBeginTransaction;
	decltype(&::SCardEndTransaction) m_pEndTransaction;

	SCARDCONTEXT m_Context;
	bool m_fContextEstablished;
	SCARDHANDLE m_hCard;
	bool m_fTransaction;
	std::vector<std::wstring> m_ReaderList;
};


CSmartCardReader::CSmartCardReader()
	: m_hLib(::LoadLibraryW(L"winscard.dll"))
	, m_pEstablishContext(nullptr)
	, m_pReleaseContext(nullptr)
	, m_pIsValidContext(nullptr)
	, m_pListReaders(nullptr)
	, m_pGetStatusChange(nullptr)
	, m_pConnect(nullptr)
	, m_pDisconnect(nullptr)
	, m_pTransmit(nullptr)
	, m_pReconnect(nullptr)
	, m_pBeginTransaction(nullptr)
	, m_pEndTransaction(nullptr)
	, m_Context(0)
	, m_fContextEstablished(false)
	, m_hCard(0)
	, m_fTransaction(false)
{
	if (m_hLib == nullptr)
		return;

	auto GetFunc = [this](auto &pFunc, LPCSTR pszName) {
		pFunc = reinterpret_cast<std::remove_reference_t<decltype(pFunc)>>(::GetProcAddress(m_hLib, pszName));
		return pFunc != nullptr;
	};

	if (!GetFunc(m_pEstablishContext, "SCardEstablishContext")
			|| !GetFunc(m_pReleaseContext, "SCardReleaseContext")
			|| !GetFunc(m_pListReaders, "SCardListReadersW")
			|| !GetFunc(m_pConnect, "SCardConnectW")
			|| !GetFunc(m_pDisconnect, "SCardDisconnect")
			|| !GetFunc(m_pTransmit, "SCardTransmit"))
		return;
	GetFunc(m_pIsValidContext, "SCardIsValidContext");
	GetFunc(m_pGetStatusChange, "SCardGetStatusChangeW");
	GetFunc(m_pReconnect, "SCardReconnect");
	GetFunc(m_pBeginTransaction, "SCardBeginTransaction");
	GetFunc(m_pEndTransaction, "SCardEndTransaction");

	if (m_pEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, &m_Context) != SCARD_S_SUCCESS)
		return;
	m_fContextEstablished = true;

	DWORD Length = 0;
	if (m_pListReaders(m_Context, nullptr, nullptr, &Length) == SCARD_S_SUCCESS && Length > 0) {
		std::vector<WCHAR> Buffer(Length);
		if (m_pListReaders(m_Context, nullptr, Buffer.data(), &Length) == SCARD_S_SUCCESS) {
			Buffer.push_back(L'\0');
			Buffer.push_back(L'\0');
			for (LPCWSTR p = Buffer.data(); *p != L'\0'; p += ::lstrlenW(p) + 1)
				m_ReaderList.emplace_back(p);
		}
	}
}


CSmartCardReader::~CSmartCardReader()
{
	Close();

	if (m_fContextEstablished)
		m_pReleaseContext(m_Context);
	if (m_hLib != nullptr)
		::FreeLibrary(m_hLib);
}


bool CSmartCardReader::IsAvailable()
{
	return m_fContextEstablished
		&& (m_pIsValidContext == nullptr || m_pIsValidContext(m_Context) == SCARD_S_SUCCESS)
		&& !m_ReaderList.empty();
}


bool CSmartCardReader::CheckAvailability(bool *pAvailable, std::wstring *pMessage)
{
	*pAvailable = false;

	if (m_hLib == nullptr)
		*pMessage = L"winscard.dll を読み込めません。";
	else if (m_pEstablishContext == nullptr)
		*pMessage = L"winscard.dll から必要な関数を取得できません。";
	else if (!m_fContextEstablished)
		*pMessage = L"Smart Card サービスに接続できません。";
	else if (m_ReaderList.empty())
		*pMessage = L"カードリーダーが見つかりません。";
	else {
		*pAvailable = true;
		*pMessage = L"Smart Card サービスは有効です。";
	}

	return true;
}


int CSmartCardReader::GetReaderCount() const
{
	return static_cast<int>(m_ReaderList.size());
}


bool CSmartCardReader::GetReaderName(int Index, std::wstring *pName) const
{
	if (Index < 0 || static_cast<size_t>(Index) >= m_ReaderList.size())
		return false;

	*pName = m_ReaderList[Index];

	return true;
}


bool CSmartCardReader::IsReaderAvailable(LPCWSTR pszName)
{
	if (!m_fContextEstablished || pszName == nullptr)
		return false;

	if (m_pGetStatusChange == nullptr) {
		for (const std::wstring &Name : m_ReaderList) {
			if (Name == pszName)
				return true;
		}
		return false;
	}

	SCARD_READERSTATEW State = {};
	State.szReader = pszName;
	if (m_pGetStatusChange(m_Context, 0, &State, 1) != SCARD_S_SUCCESS)
		return false;

	return (State.dwEventState & SCARD_STATE_PRESENT) != 0;
}


bool CSmartCardReader::Open(LPCWSTR pszName)
{
	Close();

	if (!m_fContextEstablished) {
		std::wstring Message;
		bool fAvailable;
		CheckAvailability(&fAvailable, &Message);
		SetError(Message.c_str());
		return false;
	}
	if (pszName == nullptr || pszName[0] == L'\0') {
		SetError(L"カードリーダーが指定されていません。");
		return false;
	}

	if (!Connect(pszName))
		return false;

	m_OpenedName = pszName;
	ClearError();

	return true;
}


bool CSmartCardReader::Connect(LPCWSTR pszName)
{
	DWORD Protocol = SCARD_PROTOCOL_UNDEFINED;
	const LONG Result = m_pConnect(
		m_Context, pszName, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T1, &m_hCard, &Protocol);
	if (Result != SCARD_S_SUCCESS) {
		m_hCard = 0;
		SetError(L"カードリーダーに接続できません。", GetSystemErrorMessage(Result).c_str());
		return false;
	}
	if (Protocol != SCARD_PROTOCOL_T1) {
		m_pDisconnect(m_hCard, SCARD_LEAVE_CARD);
		m_hCard = 0;
		SetError(L"カードのプロトコルが T=1 ではありません。");
		return false;
	}

	return true;
}


void CSmartCardReader::Close()
{
	if (m_hCard != 0) {
		EndTransaction();
		m_pDisconnect(m_hCard, SCARD_LEAVE_CARD);
		m_hCard = 0;
	}
	m_OpenedName.clear();
}


bool CSmartCardReader::Reconnect()
{
	if (m_hCard == 0)
		return false;

	EndTransaction();

	if (m_pReconnect != nullptr) {
		DWORD Protocol = SCARD_PROTOCOL_UNDEFINED;
		const LONG Result = m_pReconnect(
			m_hCard, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T1, SCARD_LEAVE_CARD, &Protocol);
		if (Result == SCARD_S_SUCCESS)
			return true;
	}

	m_pDisconnect(m_hCard, SCARD_LEAVE_CARD);
	m_hCard = 0;

	return Connect(m_OpenedName.c_str());
}


bool CSmartCardReader::Transmit(const uint8_t *pCommand, size_t CommandSize, std::vector<uint8_t> *pResponse)
{
	if (m_hCard == 0) {
		SetError(L"カードリーダーが開かれていません。");
		return false;
	}

	static const SCARD_IO_REQUEST PciT1 = {SCARD_PROTOCOL_T1, sizeof(SCARD_IO_REQUEST)};
	BYTE Buffer[258];
	DWORD Size = sizeof(Buffer);
	const LONG Result = m_pTransmit(
		m_hCard, &PciT1, pCommand, static_cast<DWORD>(CommandSize), nullptr, Buffer, &Size);
	if (Result != SCARD_S_SUCCESS) {
		SetError(L"カードとの通信でエラーが発生しました。", GetSystemErrorMessage(Result).c_str());
		return false;
	}

	pResponse->assign(Buffer, Buffer + Size);

	return true;
}


// A0 と ECM のコマンドの間に他のアプリケーションのコマンドが入らないようにする
bool CSmartCardReader::BeginTransaction()
{
	if (m_hCard == 0)
		return false;
	if (m_pBeginTransaction == nullptr || m_pEndTransaction == nullptr)
		return true;

	const LONG Result = m_pBeginTransaction(m_hCard);
	if (Result != SCARD_S_SUCCESS) {
		SetError(L"カードを占有できません。", GetSystemErrorMessage(Result).c_str());
		return false;
	}
	m_fTransaction = true;

	return true;
}


void CSmartCardReader::EndTransaction()
{
	if (m_fTransaction) {
		m_pEndTransaction(m_hCard, SCARD_LEAVE_CARD);
		m_fTransaction = false;
	}
}




// BonCasLink: 要求は [長さ 1 バイト][APDU]、応答は [長さ 1 バイト][データ + SW1 SW2]
class CBonCasLinkReader : public CCardReader
{
public:
	CBonCasLinkReader();
	~CBonCasLinkReader();

	ReaderType GetReaderType() const override { return ReaderType::BonCasLink; }
	bool IsAvailable() override { return m_fWinsockInitialized; }
	bool CheckAvailability(bool *pAvailable, std::wstring *pMessage) override;
	int GetReaderCount() const override { return 1; }
	bool GetReaderName(int Index, std::wstring *pName) const override;
	bool IsReaderAvailable(LPCWSTR pszName) override;
	bool Open(LPCWSTR pszName) override;
	void Close() override;
	bool IsOpen() const override { return !m_Host.empty(); }
	bool Reconnect() override;
	bool Transmit(const uint8_t *pCommand, size_t CommandSize, std::vector<uint8_t> *pResponse) override;

private:
	static bool ParseAddress(LPCWSTR pszName, std::string *pHost, std::string *pPort);
	bool Connect();
	void Disconnect();
	bool Receive(uint8_t *pData, int Size);

	bool m_fWinsockInitialized;
	SOCKET m_Socket;
	std::string m_Host;
	std::string m_Port;
};


CBonCasLinkReader::CBonCasLinkReader()
	: m_fWinsockInitialized(false)
	, m_Socket(INVALID_SOCKET)
{
	WSADATA WSAData;
	m_fWinsockInitialized = ::WSAStartup(MAKEWORD(2, 2), &WSAData) == 0;
}


CBonCasLinkReader::~CBonCasLinkReader()
{
	Close();

	if (m_fWinsockInitialized)
		::WSACleanup();
}


bool CBonCasLinkReader::CheckAvailability(bool *pAvailable, std::wstring *pMessage)
{
	*pAvailable = m_fWinsockInitialized;
	*pMessage = m_fWinsockInitialized ? L"" : L"Winsock を初期化できません。";

	return true;
}


bool CBonCasLinkReader::GetReaderName(int Index, std::wstring *pName) const
{
	if (Index != 0)
		return false;

	*pName = BONCASLINK_DEFAULT_ADDRESS;

	return true;
}


bool CBonCasLinkReader::IsReaderAvailable(LPCWSTR pszName)
{
	std::string Host, Port;

	return ParseAddress(pszName, &Host, &Port);
}


// "ホスト"、"ホスト:ポート"、"[IPv6 アドレス]:ポート" の形式。空ならば既定のアドレス
bool CBonCasLinkReader::ParseAddress(LPCWSTR pszName, std::string *pHost, std::string *pPort)
{
	std::wstring Name =
		(pszName != nullptr && pszName[0] != L'\0') ? pszName : BONCASLINK_DEFAULT_ADDRESS;
	std::wstring Host, Port;

	if (Name[0] == L'[') {
		const size_t End = Name.find(L']');
		if (End == std::wstring::npos)
			return false;
		Host = Name.substr(1, End - 1);
		if (End + 1 < Name.length()) {
			if (Name[End + 1] != L':')
				return false;
			Port = Name.substr(End + 2);
		}
	} else {
		const size_t Colon = Name.find(L':');
		if (Colon != std::wstring::npos && Name.find(L':', Colon + 1) == std::wstring::npos) {
			Host = Name.substr(0, Colon);
			Port = Name.substr(Colon + 1);
		} else {
			Host = Name;
		}
	}
	if (Port.empty())
		Port = L"51377";
	if (Host.empty() || Port.find_first_not_of(L"0123456789") != std::wstring::npos)
		return false;

	char szHost[256], szPort[16];
	if (::WideCharToMultiByte(CP_UTF8, 0, Host.c_str(), -1, szHost, sizeof(szHost), nullptr, nullptr) == 0
			|| ::WideCharToMultiByte(CP_UTF8, 0, Port.c_str(), -1, szPort, sizeof(szPort), nullptr, nullptr) == 0)
		return false;

	*pHost = szHost;
	*pPort = szPort;

	return true;
}


bool CBonCasLinkReader::Open(LPCWSTR pszName)
{
	Close();

	if (!m_fWinsockInitialized) {
		SetError(L"Winsock を初期化できません。");
		return false;
	}
	if (!ParseAddress(pszName, &m_Host, &m_Port)) {
		SetError(L"BonCasLink のアドレスの指定が正しくありません。",
			L"\"ホスト:ポート\" の形式で指定してください。");
		return false;
	}
	if (!Connect()) {
		m_Host.clear();
		return false;
	}

	m_OpenedName =
		(pszName != nullptr && pszName[0] != L'\0') ? pszName : BONCASLINK_DEFAULT_ADDRESS;
	ClearError();

	return true;
}


void CBonCasLinkReader::Close()
{
	Disconnect();
	m_Host.clear();
	m_Port.clear();
	m_OpenedName.clear();
}


bool CBonCasLinkReader::Reconnect()
{
	if (m_Host.empty())
		return false;

	Disconnect();

	return Connect();
}


bool CBonCasLinkReader::Connect()
{
	if (m_Socket != INVALID_SOCKET)
		return true;

	addrinfo Hints = {}, *pResult = nullptr;
	Hints.ai_family = AF_UNSPEC;
	Hints.ai_socktype = SOCK_STREAM;
	Hints.ai_protocol = IPPROTO_TCP;
	const int Error = ::getaddrinfo(m_Host.c_str(), m_Port.c_str(), &Hints, &pResult);
	if (Error != 0 || pResult == nullptr) {
		SetError(L"BonCasLink サーバーのアドレスを解決できません。", GetSystemErrorMessage(Error).c_str());
		return false;
	}

	DWORD LastError = 0;
	for (addrinfo *p = pResult; p != nullptr; p = p->ai_next) {
		SOCKET Socket = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
		if (Socket == INVALID_SOCKET) {
			LastError = ::WSAGetLastError();
			continue;
		}

		u_long NonBlocking = 1;
		::ioctlsocket(Socket, FIONBIO, &NonBlocking);
		bool fConnected = ::connect(Socket, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0;
		if (!fConnected && ::WSAGetLastError() == WSAEWOULDBLOCK) {
			// 非ブロッキングの接続拒否は例外セットで通知される
			fd_set WriteSet, ExceptSet;
			FD_ZERO(&WriteSet);
			FD_ZERO(&ExceptSet);
			FD_SET(Socket, &WriteSet);
			FD_SET(Socket, &ExceptSet);
			timeval Timeout = {BONCASLINK_CONNECT_TIMEOUT / 1000, 0};
			if (::select(0, nullptr, &WriteSet, &ExceptSet, &Timeout) > 0
					&& FD_ISSET(Socket, &WriteSet) && !FD_ISSET(Socket, &ExceptSet)) {
				int SocketError = 0, Length = sizeof(SocketError);
				::getsockopt(Socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&SocketError), &Length);
				fConnected = SocketError == 0;
				LastError = SocketError;
			} else {
				int SocketError = 0, Length = sizeof(SocketError);
				::getsockopt(Socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&SocketError), &Length);
				LastError = SocketError != 0 ? SocketError : WSAETIMEDOUT;
			}
		} else if (!fConnected) {
			LastError = ::WSAGetLastError();
		}

		if (fConnected) {
			NonBlocking = 0;
			::ioctlsocket(Socket, FIONBIO, &NonBlocking);
			const DWORD Timeout = BONCASLINK_IO_TIMEOUT;
			::setsockopt(Socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&Timeout), sizeof(Timeout));
			::setsockopt(Socket, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&Timeout), sizeof(Timeout));
			const BOOL NoDelay = TRUE;
			::setsockopt(Socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&NoDelay), sizeof(NoDelay));
			m_Socket = Socket;
			break;
		}

		::closesocket(Socket);
	}

	::freeaddrinfo(pResult);

	if (m_Socket == INVALID_SOCKET) {
		SetError(L"BonCasLink サーバーに接続できません。", GetSystemErrorMessage(LastError).c_str());
		return false;
	}

	return true;
}


void CBonCasLinkReader::Disconnect()
{
	if (m_Socket != INVALID_SOCKET) {
		::shutdown(m_Socket, SD_BOTH);
		::closesocket(m_Socket);
		m_Socket = INVALID_SOCKET;
	}
}


bool CBonCasLinkReader::Receive(uint8_t *pData, int Size)
{
	while (Size > 0) {
		const int Result = ::recv(m_Socket, reinterpret_cast<char *>(pData), Size, 0);
		if (Result <= 0)
			return false;
		pData += Result;
		Size -= Result;
	}

	return true;
}


bool CBonCasLinkReader::Transmit(const uint8_t *pCommand, size_t CommandSize, std::vector<uint8_t> *pResponse)
{
	if (m_Host.empty()) {
		SetError(L"BonCasLink サーバーに接続されていません。");
		return false;
	}
	if (CommandSize == 0 || CommandSize > 255) {
		SetError(L"コマンドが長すぎます。");
		return false;
	}
	if (!Connect())
		return false;

	uint8_t Request[256];
	Request[0] = static_cast<uint8_t>(CommandSize);
	std::memcpy(Request + 1, pCommand, CommandSize);
	const int RequestSize = static_cast<int>(CommandSize + 1);
	if (::send(m_Socket, reinterpret_cast<const char *>(Request), RequestSize, 0) != RequestSize) {
		SetError(L"BonCasLink サーバーへの送信でエラーが発生しました。",
			GetSystemErrorMessage(::WSAGetLastError()).c_str());
		Disconnect();
		return false;
	}

	uint8_t Length = 0;
	if (!Receive(&Length, 1)) {
		SetError(L"BonCasLink サーバーからの受信でエラーが発生しました。",
			GetSystemErrorMessage(::WSAGetLastError()).c_str());
		Disconnect();
		return false;
	}
	if (Length < 2) {
		SetError(L"BonCasLink サーバーのカードでエラーが発生しました。");
		Disconnect();
		return false;
	}

	pResponse->resize(Length);
	if (!Receive(pResponse->data(), Length)) {
		SetError(L"BonCasLink サーバーからの受信でエラーが発生しました。",
			GetSystemErrorMessage(::WSAGetLastError()).c_str());
		Disconnect();
		return false;
	}

	return true;
}

}




std::unique_ptr<CCardReader> CCardReader::CreateCardReader(ReaderType Type)
{
	switch (Type) {
	case ReaderType::SmartCard:
		return std::make_unique<CSmartCardReader>();
	case ReaderType::BonCasLink:
		return std::make_unique<CBonCasLinkReader>();
	}

	return nullptr;
}


void CCardReader::SetError(LPCWSTR pszText, LPCWSTR pszSystemMessage)
{
	m_ErrorText = pszText != nullptr ? pszText : L"";
	m_ErrorSystemMessage = pszSystemMessage != nullptr ? pszSystemMessage : L"";
}


void CCardReader::ClearError()
{
	m_ErrorText.clear();
	m_ErrorSystemMessage.clear();
}




CAcasKeyManager::CAcasKeyManager()
	: m_fQuit(false)
	, m_Generation(0)
	, m_pEventHandler(nullptr)
	, m_fCardOpened(false)
	, m_fTSAvailable(false)
	, m_TSCasInfo()
	, m_EcmCount(0)
	, m_EcmSuccessCount(0)
	, m_EcmFailureCount(0)
{
	m_Thread = std::thread(&CAcasKeyManager::WorkerThread, this);
}


CAcasKeyManager::~CAcasKeyManager()
{
	Shutdown();
	CloseCard();
}


void CAcasKeyManager::Shutdown()
{
	{
		std::lock_guard<std::mutex> Lock(m_Lock);
		m_fQuit = true;
	}
	m_Condition.notify_all();
	if (m_Thread.joinable())
		m_Thread.join();
}


void CAcasKeyManager::SetEventHandler(CEventHandler *pHandler)
{
	std::lock_guard<std::mutex> Lock(m_Lock);
	m_pEventHandler = pHandler;
}


bool CAcasKeyManager::OpenCard(CCardReader::ReaderType Type, LPCWSTR pszName)
{
	std::lock_guard<std::mutex> CardLock(m_CardLock);

	m_fCardOpened = false;
	m_fTSAvailable = false;
	if (m_CardReader) {
		m_CardReader->Close();
		m_CardReader.reset();
	}

	std::unique_ptr<CCardReader> Reader = CCardReader::CreateCardReader(Type);
	if (!Reader) {
		m_ErrorText = L"カードリーダーを作成できません。";
		m_ErrorSystemMessage.clear();
		return false;
	}

	std::vector<std::wstring> Candidates;
	if (pszName != nullptr && pszName[0] != L'\0') {
		Candidates.emplace_back(pszName);
	} else if (Type == CCardReader::ReaderType::SmartCard) {
		// 指定が無ければ A-CAS カードとして応答するリーダーを探す
		for (int i = 0; i < Reader->GetReaderCount(); i++) {
			std::wstring Name;
			if (Reader->GetReaderName(i, &Name))
				Candidates.push_back(Name);
		}
		if (Candidates.empty()) {
			m_ErrorText = L"カードリーダーが見つかりません。";
			m_ErrorSystemMessage.clear();
			return false;
		}
	} else {
		Candidates.emplace_back();
	}

	m_CardReader = std::move(Reader);

	for (const std::wstring &Name : Candidates) {
		if (!m_CardReader->Open(Name.c_str())) {
			m_ErrorText = m_CardReader->GetLastErrorText();
			m_ErrorSystemMessage = m_CardReader->GetLastErrorSystemMessage();
			continue;
		}
		uint8_t SessionKey[32];
		std::wstring Error;
		if (m_CardReader->BeginTransaction()) {
			const bool fResult = Authenticate(SessionKey, &Error);
			if (fResult) {
				// 2K に対応していないカードでも TLV の復号には使える
				std::wstring TSError;
				m_fTSAvailable = InitializeTS(&TSError);
			}
			m_CardReader->EndTransaction();
			if (fResult) {
				m_ErrorText.clear();
				m_ErrorSystemMessage.clear();
				m_fCardOpened = true;
				return true;
			}
		} else {
			Error = m_CardReader->GetLastErrorText();
		}
		m_ErrorText = L"A-CAS カードとして応答しません。";
		m_ErrorSystemMessage = Error;
		m_CardReader->Close();
	}

	m_CardReader.reset();

	return false;
}


void CAcasKeyManager::CloseCard()
{
	std::lock_guard<std::mutex> CardLock(m_CardLock);

	m_fCardOpened = false;
	m_fTSAvailable = false;
	if (m_CardReader) {
		m_CardReader->Close();
		m_CardReader.reset();
	}
}


bool CAcasKeyManager::GetTSCasInfo(TSCasInfo *pInfo) const
{
	if (!m_fTSAvailable)
		return false;

	std::lock_guard<std::mutex> Lock(m_Lock);

	*pInfo = m_TSCasInfo;

	return true;
}


bool CAcasKeyManager::IsCardOpen() const
{
	return m_fCardOpened;
}


bool CAcasKeyManager::GetReaderType(CCardReader::ReaderType *pType) const
{
	std::lock_guard<std::mutex> CardLock(m_CardLock);

	if (!m_CardReader)
		return false;

	*pType = m_CardReader->GetReaderType();

	return true;
}


std::wstring CAcasKeyManager::GetReaderName() const
{
	std::lock_guard<std::mutex> CardLock(m_CardLock);

	if (!m_CardReader)
		return std::wstring();

	return m_CardReader->GetOpenedName();
}


bool CAcasKeyManager::SendCommand(const void *pSendData, DWORD SendSize, void *pRecvData, DWORD *pRecvSize)
{
	if (pSendData == nullptr || SendSize == 0 || pRecvData == nullptr || pRecvSize == nullptr)
		return false;

	std::lock_guard<std::mutex> CardLock(m_CardLock);

	if (!m_CardReader)
		return false;

	std::vector<uint8_t> Response;
	if (!m_CardReader->Transmit(static_cast<const uint8_t *>(pSendData), SendSize, &Response))
		return false;
	if (Response.size() > *pRecvSize)
		return false;

	std::memcpy(pRecvData, Response.data(), Response.size());
	*pRecvSize = static_cast<DWORD>(Response.size());

	return true;
}


void CAcasKeyManager::Reset()
{
	std::lock_guard<std::mutex> Lock(m_Lock);

	m_Generation++;
	m_Queue.clear();
	m_KeySlots.clear();
}


void CAcasKeyManager::OnECM(EcmType Type, uint16_t EcmID, const uint8_t *pData, size_t Size)
{
	// コマンドのデータ長は 1 バイト
	if (Size < 27 || Size > 249)
		return;

	const uint32_t SlotID = MakeSlotID(Type, EcmID);

	std::lock_guard<std::mutex> Lock(m_Lock);

	KeySlot &Slot = m_KeySlots[SlotID];
	if (Slot.LastECM.size() == Size && std::memcmp(Slot.LastECM.data(), pData, Size) == 0)
		return;
	Slot.LastECM.assign(pData, pData + Size);
	Slot.fBusy = true;

	for (auto &e : m_Queue) {
		if (e.first == SlotID) {
			e.second = Slot.LastECM;
			return;
		}
	}
	m_Queue.emplace_back(SlotID, Slot.LastECM);
	m_EcmCount++;
	m_Condition.notify_all();
}


bool CAcasKeyManager::GetKey(EcmType Type, uint16_t EcmID, bool fOdd, uint8_t Key[16], DWORD WaitTime)
{
	const uint32_t SlotID = MakeSlotID(Type, EcmID);

	std::unique_lock<std::mutex> Lock(m_Lock);

	auto it = m_KeySlots.find(SlotID);
	if (it == m_KeySlots.end())
		return false;

	const int Parity = fOdd ? 1 : 0;
	if (Parity != it->second.LastParity && it->second.fBusy && WaitTime > 0) {
		// 新しいパリティの鍵を含む ECM がカードで処理中
		const uint32_t Generation = m_Generation;
		m_Condition.wait_for(
			Lock, std::chrono::milliseconds(WaitTime),
			[&]() {
				if (m_fQuit || m_Generation != Generation)
					return true;
				auto i = m_KeySlots.find(SlotID);
				return i == m_KeySlots.end() || !i->second.fBusy;
			});
		it = m_KeySlots.find(SlotID);
		if (it == m_KeySlots.end())
			return false;
	}

	KeySlot &Slot = it->second;
	if (!Slot.fValid)
		return false;

	Slot.LastParity = Parity;
	std::memcpy(Key, fOdd ? Slot.OddKey : Slot.EvenKey, 16);

	return true;
}


CAcasKeyManager::Statistics CAcasKeyManager::GetStatistics() const
{
	Statistics Stats;

	Stats.EcmCount = m_EcmCount;
	Stats.EcmSuccessCount = m_EcmSuccessCount;
	Stats.EcmFailureCount = m_EcmFailureCount;

	return Stats;
}


void CAcasKeyManager::WorkerThread()
{
	for (;;) {
		uint32_t SlotID;
		std::vector<uint8_t> ECM;
		uint32_t Generation;

		{
			std::unique_lock<std::mutex> Lock(m_Lock);
			m_Condition.wait(Lock, [this]() { return m_fQuit || !m_Queue.empty(); });
			if (m_fQuit)
				break;
			SlotID = m_Queue.front().first;
			ECM.swap(m_Queue.front().second);
			m_Queue.pop_front();
			Generation = m_Generation;
		}

		const EcmType Type = static_cast<EcmType>(SlotID >> 16);
		const uint16_t EcmID = static_cast<uint16_t>(SlotID & 0xFFFF);
		EcmResult Result;
		ProcessECM(Type, ECM, &Result);

		CEventHandler *pEventHandler = nullptr;
		bool fResultChanged = false;

		{
			std::lock_guard<std::mutex> Lock(m_Lock);

			if (Generation == m_Generation) {
				KeySlot &Slot = m_KeySlots[SlotID];
				if (Result.fSucceeded) {
					std::memcpy(Slot.OddKey, Result.OddKey, 16);
					std::memcpy(Slot.EvenKey, Result.EvenKey, 16);
					Slot.fValid = true;
				}
				const int ResultCode = Result.fSucceeded ? 1 : 0;
				fResultChanged = Slot.LastResult != ResultCode;
				Slot.LastResult = ResultCode;

				bool fPending = false;
				for (const auto &e : m_Queue) {
					if (e.first == SlotID) {
						fPending = true;
						break;
					}
				}
				if (!fPending)
					Slot.fBusy = false;
				pEventHandler = m_pEventHandler;
			}

			if (Result.fSucceeded)
				m_EcmSuccessCount++;
			else
				m_EcmFailureCount++;
		}

		m_Condition.notify_all();

		if (pEventHandler != nullptr && fResultChanged) {
			if (Result.fSucceeded)
				pEventHandler->OnEcmSucceeded(Type, EcmID);
			else
				pEventHandler->OnEcmError(Type, EcmID, Result.ErrorText.c_str(), Result.fRefused);
		}
	}
}


bool CAcasKeyManager::TransmitCommand(
	const std::vector<uint8_t> &Command, std::vector<uint8_t> *pResponse, std::wstring *pError)
{
	if (!m_CardReader->Transmit(Command.data(), Command.size(), pResponse)) {
		*pError = m_CardReader->GetLastErrorText();
		return false;
	}
	if (pResponse->size() < 2) {
		*pError = L"カードの応答が不正です。";
		return false;
	}

	const uint8_t SW1 = (*pResponse)[pResponse->size() - 2];
	const uint8_t SW2 = (*pResponse)[pResponse->size() - 1];
	if (SW1 != 0x90 || SW2 != 0x00) {
		WCHAR szText[64];
		::swprintf_s(szText, L"カードがエラーを返しました。(SW %02X%02X)", SW1, SW2);
		*pError = szText;
		return false;
	}

	pResponse->resize(pResponse->size() - 2);

	return true;
}


/*
	A0 (90 A0 00 01): データ = 00 00 00 01 00 00 8A F7 || R (乱数 8 バイト)
		応答 [6, 14) = カードの乱数 C、[14, 46) = SHA-256(Kcl || R)
		Kcl = SHA-256(マスター鍵 || R || C)
*/
bool CAcasKeyManager::Authenticate(uint8_t SessionKey[32], std::wstring *pError)
{
	std::random_device Random;
	uint8_t R[8];
	for (uint8_t &e : R)
		e = static_cast<uint8_t>(Random());

	std::vector<uint8_t> Command = {0x90, 0xA0, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x8A, 0xF7};
	Command.insert(Command.end(), R, R + 8);
	Command.push_back(0x00);

	std::vector<uint8_t> Response;
	if (!TransmitCommand(Command, &Response, pError))
		return false;
	if (Response.size() < 46) {
		*pError = L"A0 コマンドの応答が短すぎます。";
		return false;
	}

	uint8_t Buffer[48];
	std::memcpy(Buffer, AcasMasterKey, 32);
	std::memcpy(Buffer + 32, R, 8);
	std::memcpy(Buffer + 40, Response.data() + 6, 8);
	SHA256(Buffer, 48, SessionKey);

	uint8_t Check[32];
	std::memcpy(Buffer, SessionKey, 32);
	std::memcpy(Buffer + 32, R, 8);
	SHA256(Buffer, 40, Check);
	if (std::memcmp(Check, Response.data() + 14, 32) != 0) {
		*pError = L"カードの認証に失敗しました。";
		return false;
	}

	return true;
}


/*
	ARIB TR-B39 第1部 第5編 付属7 3.1: 電源投入時は初期設定条件 (INT, 90 30 00 01) と
	BS/広帯域CS/地上用の初期設定条件 (BINT, 90 30 00 02) を順に送る。
	BINT の応答 (表 A7-2) [4, 6) = 戻り値、[6, 8) = CA_system_id、[16, 48) = システム鍵、[48, 56) = CBC 初期値
*/
bool CAcasKeyManager::InitializeTS(std::wstring *pError)
{
	static const std::vector<uint8_t> IntCommand = {0x90, 0x30, 0x00, 0x01, 0x00};
	static const std::vector<uint8_t> BIntCommand = {0x90, 0x30, 0x00, 0x02, 0x00};
	std::vector<uint8_t> Response;

	if (!TransmitCommand(IntCommand, &Response, pError)
			|| !TransmitCommand(BIntCommand, &Response, pError))
		return false;
	if (Response.size() < 56) {
		*pError = L"BS/広帯域CS/地上用の初期設定条件の応答が短すぎます。";
		return false;
	}
	const uint16_t ReturnCode = uint16_t((Response[4] << 8) | Response[5]);
	if (ReturnCode != 0x2100) {
		WCHAR szText[80];
		::swprintf_s(szText, L"BS/広帯域CS/地上用の初期設定条件でエラーが返されました。(戻り値 %04X)", ReturnCode);
		*pError = szText;
		return false;
	}

	TSCasInfo Info;
	Info.CASystemID = uint16_t((Response[6] << 8) | Response[7]);
	std::memcpy(Info.SystemKey, Response.data() + 16, 32);
	std::memcpy(Info.CBCInitialValue, Response.data() + 48, 8);

	std::lock_guard<std::mutex> Lock(m_Lock);
	m_TSCasInfo = Info;

	return true;
}


void CAcasKeyManager::ProcessECM(EcmType Type, const std::vector<uint8_t> &ECM, EcmResult *pResult)
{
	std::lock_guard<std::mutex> CardLock(m_CardLock);

	if (!m_CardReader) {
		pResult->ErrorText = L"カードリーダーが開かれていません。";
		return;
	}
	if (Type == EcmType::TS && !m_fTSAvailable) {
		pResult->ErrorText = L"カードが BS/広帯域CS/地上デジタル放送の受信に対応していません。";
		return;
	}

	for (int Try = 0; Try < 2; Try++) {
		if (Try > 0) {
			// カードやサーバーがリセットされた場合に備えて 1 度だけ接続し直す
			if (!m_CardReader->Reconnect()) {
				pResult->ErrorText = m_CardReader->GetLastErrorText();
				return;
			}
		}

		if (!m_CardReader->BeginTransaction()) {
			pResult->ErrorText = m_CardReader->GetLastErrorText();
			continue;
		}

		bool fCompleted;
		if (Type == EcmType::TS) {
			// 接続し直した後は初期設定条件からやり直す
			fCompleted =
				(Try == 0 || InitializeTS(&pResult->ErrorText))
				&& ProcessTSECM(ECM, pResult);
		} else {
			fCompleted = ProcessAcasECM(ECM, pResult);
		}

		m_CardReader->EndTransaction();

		if (fCompleted)
			return;
	}
}


/*
	ECM (90 34 00 01): データ = ECM 本体
		応答 [6, 38) = Ks XOR SHA-256(Kcl || ECM[4, 27))
		Ks の前半 16 バイトが奇数鍵、後半 16 バイトが偶数鍵
	カードとのやり取りができなければ false (接続し直して再試行する)
*/
bool CAcasKeyManager::ProcessAcasECM(const std::vector<uint8_t> &ECM, EcmResult *pResult)
{
	uint8_t SessionKey[32];
	if (!Authenticate(SessionKey, &pResult->ErrorText))
		return false;

	std::vector<uint8_t> Command = {0x90, 0x34, 0x00, 0x01, static_cast<uint8_t>(ECM.size())};
	Command.insert(Command.end(), ECM.begin(), ECM.end());
	Command.push_back(0x00);
	std::vector<uint8_t> Response;
	if (!TransmitCommand(Command, &Response, &pResult->ErrorText))
		return false;

	if (Response.size() < 6) {
		pResult->ErrorText = L"ECM の応答が短すぎます。";
		return true;
	}
	if (!CheckEcmReturnCode(Response, pResult))
		return true;
	if (Response.size() < 38) {
		pResult->ErrorText = L"ECM の応答が短すぎます。";
		return true;
	}

	uint8_t Buffer[32 + 23];
	std::memcpy(Buffer, SessionKey, 32);
	std::memcpy(Buffer + 32, ECM.data() + 4, 23);
	uint8_t Key[32];
	SHA256(Buffer, sizeof(Buffer), Key);
	for (int i = 0; i < 32; i++)
		Key[i] ^= Response[6 + i];
	std::memcpy(pResult->OddKey, Key, 16);
	std::memcpy(pResult->EvenKey, Key + 16, 16);
	pResult->fSucceeded = true;

	return true;
}


/*
	BS/広帯域CS/地上用の ECM 受信 (BECM, 90 34 00 02): データ = ECM 本体 (ARIB TR-B39 第1部 第5編 付属7 2.2)
		応答 (表 A7-4) [4, 6) = 戻り値、[6, 14) = 奇数鍵、[14, 22) = 偶数鍵 (Ks は暗号化されない)
	カードとのやり取りができなければ false (接続し直して再試行する)
*/
bool CAcasKeyManager::ProcessTSECM(const std::vector<uint8_t> &ECM, EcmResult *pResult)
{
	std::vector<uint8_t> Command = {0x90, 0x34, 0x00, 0x02, static_cast<uint8_t>(ECM.size())};
	Command.insert(Command.end(), ECM.begin(), ECM.end());
	Command.push_back(0x00);
	std::vector<uint8_t> Response;
	if (!TransmitCommand(Command, &Response, &pResult->ErrorText))
		return false;

	if (Response.size() < 6) {
		pResult->ErrorText = L"ECM の応答が短すぎます。";
		return true;
	}
	if (!CheckEcmReturnCode(Response, pResult))
		return true;
	if (Response.size() < 22) {
		pResult->ErrorText = L"ECM の応答が短すぎます。";
		return true;
	}

	std::memcpy(pResult->OddKey, Response.data() + 6, 8);
	std::memcpy(pResult->EvenKey, Response.data() + 14, 8);
	pResult->fSucceeded = true;

	return true;
}


bool CAcasKeyManager::CheckEcmReturnCode(const std::vector<uint8_t> &Response, EcmResult *pResult)
{
	const uint16_t ReturnCode = uint16_t((Response[4] << 8) | Response[5]);
	const EcmReturnType Type = GetEcmReturnType(ReturnCode);
	if (Type == EcmReturnType::Viewable)
		return true;

	pResult->fRefused = Type == EcmReturnType::NotContracted;
	WCHAR szText[64];
	::swprintf_s(
		szText,
		pResult->fRefused ? L"契約されていないため視聴できません。(戻り値 %04X)" : L"ECM を処理できません。(戻り値 %04X)",
		ReturnCode);
	pResult->ErrorText = szText;

	return false;
}

}
