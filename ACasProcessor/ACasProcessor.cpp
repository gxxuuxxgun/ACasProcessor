#include <windows.h>
#include <tchar.h>
#include <shlwapi.h>
#include <vector>
#define TVTEST_PLUGIN_CLASS_IMPLEMENT
#include "TVTestPlugin.h"
#include "TVTestInterface.h"
#include "TVCAS.h"
#include "TVCASTLV.h"
#include "ACasProcessor.h"
#include "resource.h"

#pragma comment(lib, "shlwapi.lib")




class CLock
{
public:
	CLock() { ::InitializeCriticalSection(&m_CriticalSection); }
	~CLock() { ::DeleteCriticalSection(&m_CriticalSection); }
	void Lock() { ::EnterCriticalSection(&m_CriticalSection); }
	void Unlock() { ::LeaveCriticalSection(&m_CriticalSection); }

private:
	CRITICAL_SECTION m_CriticalSection;
};

class CBlockLock
{
public:
	CBlockLock(CLock &Lock) : m_Lock(Lock) { m_Lock.Lock(); }
	~CBlockLock() { m_Lock.Unlock(); }

private:
	CLock &m_Lock;
};

class CIUnknownImpl
{
public:
	CIUnknownImpl() : m_RefCount(1) {}

	ULONG AddRefImpl() {
		return ::InterlockedIncrement(&m_RefCount);
	}

	ULONG ReleaseImpl() {
		LONG Count = ::InterlockedDecrement(&m_RefCount);
		if (Count == 0)
			delete this;
		return Count;
	}

protected:
	LONG m_RefCount;

	virtual ~CIUnknownImpl() {}
};




static LPOLESTR AllocateOleString(LPCOLESTR pszSrc)
{
	size_t Size = (::lstrlenW(pszSrc) + 1) * sizeof(WCHAR);
	LPOLESTR pszDst = static_cast<LPOLESTR>(::CoTaskMemAlloc(Size));
	if (pszDst != nullptr)
		::CopyMemory(pszDst, pszSrc, Size);
	return pszDst;
}


static void StringFormatAppend(LPTSTR pszString, int Length, int *pPos, LPCTSTR pszFormat, ...)
{
	int Pos = *pPos;

	if (Pos >= Length - 1)
		return;

	va_list Args;

	va_start(Args, pszFormat);
	int Result = ::wvnsprintf(pszString + Pos, Length - Pos, pszFormat, Args);
	va_end(Args);
	if (Result <= 0)
		pszString[Pos] = '\0';
	else
		*pPos = Pos + Result;
}


static bool IsTLVModule(LPCWSTR pszFileName)
{
	HMODULE hModule = ::LoadLibraryExW(pszFileName, nullptr, 0);
	if (hModule == nullptr)
		return false;

	bool fResult = false;
	TVCAS::GetModuleInfoFunc pGetModuleInfo = TVCAS::Helper::Module::GetModuleInfo(hModule);
	TVCAS::ModuleInfo Info;
	if (pGetModuleInfo != nullptr && pGetModuleInfo(&Info))
		fResult = Info.LibVersion == TVCAS::LIB_VERSION && (Info.Flags & TVCAS::MODULE_FLAG_TLV_STREAM) != 0;

	::FreeLibrary(hModule);

	return fResult;
}




class CEnumFilterModule
	: public TVTest::Interface::IEnumFilterModule
	, protected CIUnknownImpl
{
public:
	CEnumFilterModule();

// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return AddRefImpl(); }
	STDMETHODIMP_(ULONG) Release() override { return ReleaseImpl(); }

// IEnumFilterModule
	STDMETHODIMP Next(BSTR *pName) override;

private:
	~CEnumFilterModule();

	HANDLE m_hFind;
	WIN32_FIND_DATAW m_FindData;
	WCHAR m_szDirectory[MAX_PATH];
	bool m_fFirst;
	bool m_fNext;
};


CEnumFilterModule::CEnumFilterModule()
	: m_hFind(INVALID_HANDLE_VALUE)
	, m_szDirectory()
	, m_fFirst(true)
	, m_fNext(false)
{
}


CEnumFilterModule::~CEnumFilterModule()
{
	if (m_hFind != INVALID_HANDLE_VALUE)
		::FindClose(m_hFind);
}


STDMETHODIMP CEnumFilterModule::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(IEnumFilterModule)) {
		*ppvObject = static_cast<IEnumFilterModule*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	AddRef();

	return S_OK;
}


STDMETHODIMP CEnumFilterModule::Next(BSTR *pName)
{
	if (pName == nullptr)
		return E_POINTER;

	if (m_fFirst) {
		DWORD Result = ::GetModuleFileNameW(nullptr, m_szDirectory, _countof(m_szDirectory));

		if (Result > 0 && Result < _countof(m_szDirectory)) {
			WCHAR szPath[MAX_PATH];
			::PathRemoveFileSpecW(m_szDirectory);
			if (::PathCombineW(szPath, m_szDirectory, L"*.tvcas") != nullptr)
				m_hFind = ::FindFirstFileW(szPath, &m_FindData);
		}
		m_fFirst = false;
	}

	for (;;) {
		if (m_hFind == INVALID_HANDLE_VALUE)
			return S_FALSE;

		if (m_fNext) {
			if (!::FindNextFileW(m_hFind, &m_FindData)) {
				::FindClose(m_hFind);
				m_hFind = INVALID_HANDLE_VALUE;
				return S_FALSE;
			}
		}
		m_fNext = true;

		if ((m_FindData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
			continue;

		// TS 用のモジュール (B25.tvcas 等) は一覧に出さない
		WCHAR szPath[MAX_PATH];
		if (::PathCombineW(szPath, m_szDirectory, m_FindData.cFileName) != nullptr
				&& IsTLVModule(szPath))
			break;
	}

	*pName = ::SysAllocString(m_FindData.cFileName);
	if (*pName == nullptr)
		return E_OUTOFMEMORY;

	return S_OK;
}




class CFilterDevice
	: public TVTest::Interface::IFilterDevice
	, protected CIUnknownImpl
{
public:
	CFilterDevice(TVCAS::ICasDevice *pCasDevice);

// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return AddRefImpl(); }
	STDMETHODIMP_(ULONG) Release() override { return ReleaseImpl(); }

// IFilterDevice
	STDMETHODIMP GetDeviceInfo(TVTest::Interface::FilterDeviceInfo *pInfo) override;
	STDMETHODIMP GetFilterCount(int *pCount) override;
	STDMETHODIMP GetFilterName(int Index, BSTR *pName) override;
	STDMETHODIMP IsFilterAvailable(LPCWSTR pszName, BOOL *pfAvailable) override;

private:
	~CFilterDevice();

	TVCAS::ICasDevice *m_pCasDevice;
};


CFilterDevice::CFilterDevice(TVCAS::ICasDevice *pCasDevice)
	: m_pCasDevice(pCasDevice)
{
}


CFilterDevice::~CFilterDevice()
{
	m_pCasDevice->Release();
}


STDMETHODIMP CFilterDevice::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(IFilterDevice)) {
		*ppvObject = static_cast<IFilterDevice*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	AddRef();

	return S_OK;
}


STDMETHODIMP CFilterDevice::GetDeviceInfo(TVTest::Interface::FilterDeviceInfo *pInfo)
{
	if (pInfo == nullptr)
		return E_POINTER;

	TVCAS::CasDeviceInfo DeviceInfo;

	if (!m_pCasDevice->GetDeviceInfo(&DeviceInfo)) {
		::ZeroMemory(pInfo, sizeof(TVTest::Interface::FilterDeviceInfo));
		return E_FAIL;
	}

	pInfo->DeviceID = DeviceInfo.DeviceID;
	pInfo->Flags = DeviceInfo.Flags;
	pInfo->Name = ::SysAllocString(DeviceInfo.Name);
	pInfo->Text = ::SysAllocString(DeviceInfo.Text);

	return S_OK;
}


STDMETHODIMP CFilterDevice::GetFilterCount(int *pCount)
{
	if (pCount == nullptr)
		return E_POINTER;

	*pCount = m_pCasDevice->GetCardCount();

	return S_OK;
}


STDMETHODIMP CFilterDevice::GetFilterName(int Index, BSTR *pName)
{
	if (pName == nullptr)
		return E_POINTER;

	WCHAR szName[256];

	if (!m_pCasDevice->GetCardName(Index, szName, _countof(szName))) {
		*pName = nullptr;
		return E_FAIL;
	}

	*pName = ::SysAllocString(szName);
	if (*pName == nullptr)
		return E_OUTOFMEMORY;

	return S_OK;
}


STDMETHODIMP CFilterDevice::IsFilterAvailable(LPCWSTR pszName, BOOL *pfAvailable)
{
	if (pfAvailable == nullptr)
		return E_POINTER;

	*pfAvailable = m_pCasDevice->IsCardAvailable(pszName);

	return S_OK;
}




class CFilter
	: public TVTest::Interface::IFilter
	, protected CIUnknownImpl
{
public:
	CFilter(TVCAS::ICasManager *pCasManager, int Device);

// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return AddRefImpl(); }
	STDMETHODIMP_(ULONG) Release() override { return ReleaseImpl(); }

// IFilter
	STDMETHODIMP GetDeviceID(TVTest::Interface::DeviceIDType *pDeviceID) override;
	STDMETHODIMP GetName(BSTR *pName) override;
	STDMETHODIMP SendCommand(const void *pSendData, DWORD SendSize, void *pRecvData, DWORD *pRecvSize) override;

private:
	~CFilter();

	TVCAS::ICasManager *m_pCasManager;
	int m_Device;
};


CFilter::CFilter(TVCAS::ICasManager *pCasManager, int Device)
	: m_pCasManager(pCasManager)
	, m_Device(Device)
{
	m_pCasManager->Refer();
}


CFilter::~CFilter()
{
	m_pCasManager->Release();
}


STDMETHODIMP CFilter::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(IFilter)) {
		*ppvObject = static_cast<IFilter*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	AddRef();

	return S_OK;
}


STDMETHODIMP CFilter::GetDeviceID(TVTest::Interface::DeviceIDType *pDeviceID)
{
	if (pDeviceID == nullptr)
		return E_POINTER;

	TVCAS::CasDeviceInfo DeviceInfo;

	if (!m_pCasManager->GetCasDeviceInfo(m_Device, &DeviceInfo)) {
		*pDeviceID = 0;
		return E_FAIL;
	}

	*pDeviceID = DeviceInfo.DeviceID;

	return S_OK;
}


STDMETHODIMP CFilter::GetName(BSTR *pName)
{
	if (pName == nullptr)
		return E_POINTER;

	WCHAR szName[256];

	if (m_pCasManager->GetCasCardName(szName, _countof(szName)) < 1) {
		*pName = nullptr;
		return E_FAIL;
	}

	*pName = ::SysAllocString(szName);
	if (*pName == nullptr)
		return E_OUTOFMEMORY;

	return S_OK;
}


STDMETHODIMP CFilter::SendCommand(const void *pSendData, DWORD SendSize, void *pRecvData, DWORD *pRecvSize)
{
	if (!m_pCasManager->SendCasCommand(pSendData, SendSize, pRecvData, pRecvSize))
		return E_FAIL;
	return S_OK;
}




class CFilterModuleImpl
	: public TVTest::Interface::IFilterModule
{
public:
	CFilterModuleImpl();

// IFilterModule
	STDMETHODIMP LoadModule(LPCWSTR pszName) override;
	STDMETHODIMP UnloadModule() override;
	STDMETHODIMP IsModuleLoaded() override;
	STDMETHODIMP GetModuleInfo(TVTest::Interface::FilterModuleInfo *pInfo) override;
	STDMETHODIMP GetDeviceCount(int *pCount) override;
	STDMETHODIMP GetDevice(int Device, TVTest::Interface::IFilterDevice **ppDevice) override;
	STDMETHODIMP IsDeviceAvailable(int Device, BOOL *pfAvailable) override;
	STDMETHODIMP CheckDeviceAvailability(int Device, BOOL *pfAvailable, BSTR *pMessage) override;
	STDMETHODIMP GetDefaultDevice(int *pDevice) override;
	STDMETHODIMP GetDeviceByID(TVTest::Interface::DeviceIDType DeviceID, int *pDevice) override;
	STDMETHODIMP GetDeviceByName(LPCWSTR pszName, int *pDevice) override;
	STDMETHODIMP OpenFilter(int Device, LPCWSTR pszName, TVTest::Interface::IFilter **ppFilter) override;

protected:
	HMODULE m_hModule;
	TVCAS::ICasManager *m_pCasManager;
	TVCAS::ModuleInfo m_CasModuleInfo;

	virtual ~CFilterModuleImpl();
	virtual HRESULT OnError(HRESULT hr, LPCWSTR pszText, LPCWSTR pszAdvise = nullptr, LPCWSTR pszSystemMessage = nullptr) { return E_NOTIMPL;}
};


CFilterModuleImpl::CFilterModuleImpl()
	: m_hModule(nullptr)
	, m_pCasManager(nullptr)
	, m_CasModuleInfo()
{
}


CFilterModuleImpl::~CFilterModuleImpl()
{
	UnloadModule();
}


STDMETHODIMP CFilterModuleImpl::LoadModule(LPCWSTR pszName)
{
	if (pszName == nullptr)
		return E_POINTER;

	if (m_hModule != nullptr)
		return E_UNEXPECTED;

	m_hModule = ::LoadLibraryW(pszName);
	if (m_hModule == nullptr) {
		const DWORD ErrorCode = ::GetLastError();
		HRESULT hr = HRESULT_FROM_WIN32(ErrorCode);
		WCHAR szText[MAX_PATH + 32], szAdvise[256];

		::wnsprintfW(szText, _countof(szText),
			L"CASライブラリ \"%s\" をロードできません。", pszName);

		switch (ErrorCode) {
		case ERROR_MOD_NOT_FOUND:
			::lstrcpynW(szAdvise, L"ファイルが見つかりません。", _countof(szAdvise));
			break;

		case ERROR_BAD_EXE_FORMAT:
			::lstrcpynW(szAdvise,
#ifndef _WIN64
				L"32"
#else
				L"64"
#endif
				L"ビット用のDLLではないか、ファイルが破損している可能性があります。",
				_countof(szAdvise));
			break;

		default:
			::wnsprintfW(szAdvise, _countof(szAdvise), L"エラーコード: 0x%x", ErrorCode);
		}

		OnError(hr, szText, szAdvise);

		return hr;
	}

	TVCAS::GetModuleInfoFunc pGetModuleInfo = TVCAS::Helper::Module::GetModuleInfo(m_hModule);
	if (pGetModuleInfo == nullptr
			|| !pGetModuleInfo(&m_CasModuleInfo)
			|| m_CasModuleInfo.LibVersion != TVCAS::LIB_VERSION) {
		UnloadModule();
		OnError(
			E_FAIL,
			pGetModuleInfo == nullptr ?
				L"指定されたDLLがCASライブラリではありません。" :
				L"CASライブラリのバージョンが非対応です。");
		return E_FAIL;
	}

	if ((m_CasModuleInfo.Flags & TVCAS::MODULE_FLAG_TLV_STREAM) == 0) {
		UnloadModule();
		OnError(
			E_FAIL,
			L"TLVストリームに対応したCASライブラリではありません。",
			L"B25.tvcas 等のTS用のモジュールは CasProcessor で使用してください。");
		return E_FAIL;
	}

	TVCAS::CreateInstanceFunc pCreateInstance = TVCAS::Helper::Module::CreateInstance(m_hModule);
	if (pCreateInstance == nullptr) {
		UnloadModule();
		OnError(E_FAIL, L"CASライブラリから必要な関数を取得できません。");
		return E_FAIL;
	}

	m_pCasManager = static_cast<TVCAS::ICasManager*>(pCreateInstance(__uuidof(TVCAS::ICasManager)));
	if (m_pCasManager == nullptr) {
		UnloadModule();
		OnError(E_FAIL, L"CASマネージャのインスタンスを作成できません。");
		return E_FAIL;
	}

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::UnloadModule()
{
	if (m_pCasManager != nullptr) {
		m_pCasManager->Release();
		m_pCasManager = nullptr;
	}

	if (m_hModule != nullptr) {
		::FreeLibrary(m_hModule);
		m_hModule = nullptr;
	}

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::IsModuleLoaded()
{
	return m_hModule != nullptr ? S_OK : S_FALSE;
}


STDMETHODIMP CFilterModuleImpl::GetModuleInfo(TVTest::Interface::FilterModuleInfo *pInfo)
{
	if (pInfo == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		pInfo->Name = nullptr;
		pInfo->Version = nullptr;
		return E_UNEXPECTED;
	}

	BSTR Name, Version;

	Name = ::SysAllocString(m_CasModuleInfo.Name);
	Version = ::SysAllocString(m_CasModuleInfo.Version);

	if (Name == nullptr || Version == nullptr) {
		if (Name != nullptr)
			::SysFreeString(Name);
		if (Version != nullptr)
			::SysFreeString(Version);
		return E_OUTOFMEMORY;
	}

	pInfo->Name = Name;
	pInfo->Version = Version;

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::GetDeviceCount(int *pCount)
{
	if (pCount == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pCount = 0;
		return E_UNEXPECTED;
	}

	*pCount = m_pCasManager->GetCasDeviceCount();

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::GetDevice(int Device, TVTest::Interface::IFilterDevice **ppDevice)
{
	if (ppDevice == nullptr)
		return E_POINTER;

	*ppDevice = nullptr;

	if (m_pCasManager == nullptr)
		return E_UNEXPECTED;

	TVCAS::ICasDevice *pDevice = m_pCasManager->OpenCasDevice(Device);
	if (pDevice == nullptr)
		return E_FAIL;

	*ppDevice = new CFilterDevice(pDevice);

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::IsDeviceAvailable(int Device, BOOL *pfAvailable)
{
	if (pfAvailable == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pfAvailable = FALSE;
		return E_UNEXPECTED;
	}

	*pfAvailable = m_pCasManager->IsCasDeviceAvailable(Device);

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::CheckDeviceAvailability(int Device, BOOL *pfAvailable, BSTR *pMessage)
{
	if (pMessage != nullptr)
		*pMessage = nullptr;

	if (pfAvailable == nullptr)
		return E_POINTER;

	*pfAvailable = FALSE;

	if (m_pCasManager == nullptr)
		return E_UNEXPECTED;

	bool fAvailable;
	WCHAR szMessage[256] = L"";

	if (!m_pCasManager->CheckCasDeviceAvailability(Device, &fAvailable, szMessage, _countof(szMessage)))
		return E_FAIL;

	*pfAvailable = fAvailable;
	if (pMessage != nullptr && szMessage[0] != L'\0')
		*pMessage = ::SysAllocString(szMessage);

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::GetDefaultDevice(int *pDevice)
{
	if (pDevice == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pDevice = -1;
		return E_UNEXPECTED;
	}

	*pDevice = m_pCasManager->GetDefaultCasDevice();

	return S_OK;
}


STDMETHODIMP CFilterModuleImpl::GetDeviceByID(TVTest::Interface::DeviceIDType DeviceID, int *pDevice)
{
	if (pDevice == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pDevice = -1;
		return E_UNEXPECTED;
	}

	int Device = m_pCasManager->GetCasDeviceByID(DeviceID);
	*pDevice = Device;

	return Device >= 0 ? S_OK : E_INVALIDARG;
}


STDMETHODIMP CFilterModuleImpl::GetDeviceByName(LPCWSTR pszName, int *pDevice)
{
	if (pDevice == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pDevice = -1;
		return E_UNEXPECTED;
	}

	int Device = m_pCasManager->GetCasDeviceByName(pszName);
	*pDevice = Device;

	return Device >= 0 ? S_OK : E_INVALIDARG;
}


STDMETHODIMP CFilterModuleImpl::OpenFilter(int Device, LPCWSTR pszName, TVTest::Interface::IFilter **ppFilter)
{
	return E_NOTIMPL;
}




class CFilterModule
	: public CFilterModuleImpl
	, protected CIUnknownImpl
{
public:
// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return AddRefImpl(); }
	STDMETHODIMP_(ULONG) Release() override { return ReleaseImpl(); }
};


STDMETHODIMP CFilterModule::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(IFilterModule)) {
		*ppvObject = static_cast<IFilterModule*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	AddRef();

	return S_OK;
}




// ProcessStream() の出力を渡すパケット
class COutputPacket
	: public TVTest::Interface::ITSPacket
{
public:
	COutputPacket() : m_pData(nullptr), m_Size(0), m_fModified(FALSE) {}

	void SetData(BYTE *pData, ULONG Size) { m_pData = pData; m_Size = Size; m_fModified = FALSE; }

// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return 1; }
	STDMETHODIMP_(ULONG) Release() override { return 1; }

// ITSPacket
	STDMETHODIMP GetData(BYTE **ppData) override;
	STDMETHODIMP GetSize(ULONG *pSize) override;
	STDMETHODIMP SetModified(BOOL fModified) override;
	STDMETHODIMP GetModified() override;

private:
	BYTE *m_pData;
	ULONG m_Size;
	BOOL m_fModified;
};


STDMETHODIMP COutputPacket::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(ITSPacket)) {
		*ppvObject = static_cast<ITSPacket*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	return S_OK;
}


STDMETHODIMP COutputPacket::GetData(BYTE **ppData)
{
	if (ppData == nullptr)
		return E_POINTER;

	*ppData = m_pData;

	return S_OK;
}


STDMETHODIMP COutputPacket::GetSize(ULONG *pSize)
{
	if (pSize == nullptr)
		return E_POINTER;

	*pSize = m_Size;

	return S_OK;
}


STDMETHODIMP COutputPacket::SetModified(BOOL fModified)
{
	m_fModified = fModified;

	return S_OK;
}


STDMETHODIMP COutputPacket::GetModified()
{
	return m_fModified ? S_OK : S_FALSE;
}




class __declspec(uuid("C7DE38F7-EA07-43E4-9A83-8A9295DCE827")) CPropertyPage
	: public IPropertyPage
	, protected CIUnknownImpl
{
public:
	CPropertyPage();

// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return AddRefImpl(); }
	STDMETHODIMP_(ULONG) Release() override { return ReleaseImpl(); }

// IPropertyPage
	STDMETHODIMP SetPageSite(IPropertyPageSite *pPageSite) override;
	STDMETHODIMP Activate(HWND hWndParent, LPCRECT pRect, BOOL bModal) override;
	STDMETHODIMP Deactivate() override;
	STDMETHODIMP GetPageInfo(PROPPAGEINFO *pPageInfo) override;
	STDMETHODIMP SetObjects(ULONG cObjects, IUnknown **ppUnk) override;
	STDMETHODIMP Show(UINT nCmdShow) override;
	STDMETHODIMP Move(LPCRECT pRect) override;
	STDMETHODIMP IsPageDirty() override;
	STDMETHODIMP Apply() override;
	STDMETHODIMP Help(LPCOLESTR pszHelpDir) override { return E_NOTIMPL; }
	STDMETHODIMP TranslateAccelerator(MSG *pMsg) override;

private:
	static const LPCTSTR DLG_PROP_NAME;
	static const UINT WM_APP_UPDATECONTROLS = WM_APP;

	IPropertyPageSite *m_pPageSite;
	IACasProcessor *m_pACasProcessor;
	HWND m_hwnd;
	HWND m_hwndParking;
	bool m_fDirty;

	~CPropertyPage();
	bool LoadPage(HWND hwndParent);
	HWND GetParkingWindow();
	void MakeDirty();
	void UpdateControls();
	void BenchmarkTest();
	static INT_PTR CALLBACK DlgProc(HWND hDlg, UINT uMsg, WPARAM wParam, LPARAM lParam);
	static CPropertyPage *GetThis(HWND hDlg) {
		return static_cast<CPropertyPage*>(::GetProp(hDlg, DLG_PROP_NAME));
	}
};


const LPCTSTR CPropertyPage::DLG_PROP_NAME = TEXT("5686FE22-891B-4938-98CF-9E044ED1EEA1");


CPropertyPage::CPropertyPage()
	: m_pPageSite(nullptr)
	, m_pACasProcessor(nullptr)
	, m_hwnd(nullptr)
	, m_hwndParking(nullptr)
	, m_fDirty(false)
{
}


CPropertyPage::~CPropertyPage()
{
	if (m_hwnd != nullptr)
		::DestroyWindow(m_hwnd);
	if (m_hwndParking != nullptr)
		::DestroyWindow(m_hwndParking);
	if (m_pPageSite != nullptr)
		m_pPageSite->Release();
	if (m_pACasProcessor != nullptr)
		m_pACasProcessor->Release();
}


STDMETHODIMP CPropertyPage::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(IPropertyPage)) {
		*ppvObject = static_cast<IPropertyPage*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	AddRef();

	return S_OK;
}


STDMETHODIMP CPropertyPage::SetPageSite(IPropertyPageSite *pPageSite)
{
	if (m_pPageSite != nullptr)
		m_pPageSite->Release();
	m_pPageSite = pPageSite;
	if (m_pPageSite != nullptr)
		m_pPageSite->AddRef();

	return S_OK;
}


STDMETHODIMP CPropertyPage::Activate(HWND hWndParent, LPCRECT pRect, BOOL bModal)
{
	if (pRect == nullptr)
		return E_POINTER;

	if (!LoadPage(hWndParent))
		return E_FAIL;

	Move(pRect);

	return S_OK;
}


STDMETHODIMP CPropertyPage::Deactivate()
{
	if (m_hwnd == nullptr)
		return E_UNEXPECTED;

	::DestroyWindow(m_hwnd);
	m_hwnd = nullptr;

	return S_OK;
}


STDMETHODIMP CPropertyPage::GetPageInfo(PROPPAGEINFO *pPageInfo)
{
	if (pPageInfo == nullptr)
		return E_POINTER;

	if (!LoadPage(GetParkingWindow()))
		return E_FAIL;

	RECT rc;
	::GetWindowRect(m_hwnd, &rc);

	pPageInfo->cb = sizeof(PROPPAGEINFO);
	pPageInfo->pszTitle = AllocateOleString(OLESTR("ACasProcessor"));
	pPageInfo->size.cx = rc.right - rc.left;
	pPageInfo->size.cy = rc.bottom - rc.top;
	pPageInfo->pszDocString = nullptr;
	pPageInfo->pszHelpFile = nullptr;
	pPageInfo->dwHelpContext = 0;

	return S_OK;
}


STDMETHODIMP CPropertyPage::SetObjects(ULONG cObjects, IUnknown **ppUnk)
{
	if (cObjects > 0 && ppUnk == nullptr)
		return E_POINTER;

	if (m_pACasProcessor != nullptr) {
		m_pACasProcessor->Release();
		m_pACasProcessor = nullptr;
	}

	for (ULONG i = 0; i < cObjects; i++) {
		IACasProcessor *pACasProcessor;
		if (SUCCEEDED(ppUnk[i]->QueryInterface(IID_PPV_ARGS(&pACasProcessor)))) {
			m_pACasProcessor = pACasProcessor;
			break;
		}
	}

	if (m_hwnd != nullptr)
		::SendMessage(m_hwnd, WM_APP_UPDATECONTROLS, 0, 0);

	return S_OK;
}


STDMETHODIMP CPropertyPage::Show(UINT nCmdShow)
{
	if (m_hwnd == nullptr)
		return E_UNEXPECTED;

	::ShowWindow(m_hwnd, nCmdShow);

	return S_OK;
}


STDMETHODIMP CPropertyPage::Move(LPCRECT pRect)
{
	if (pRect == nullptr)
		return E_POINTER;
	if (m_hwnd == nullptr)
		return E_UNEXPECTED;

	::MoveWindow(m_hwnd, pRect->left, pRect->top,
				 pRect->right - pRect->left, pRect->bottom - pRect->top, TRUE);

	return S_OK;
}


STDMETHODIMP CPropertyPage::IsPageDirty()
{
	return m_fDirty ? S_OK : S_FALSE;
}


STDMETHODIMP CPropertyPage::Apply()
{
	if (m_hwnd == nullptr)
		return E_UNEXPECTED;

	if (m_fDirty) {
		if (m_pACasProcessor != nullptr) {
			m_pACasProcessor->SetSpecificServiceDecoding(
				::IsDlgButtonChecked(m_hwnd, IDC_PROPERTIES_SPECIFICSERVICEDECODING) == BST_CHECKED);
			int Sel = (int)::SendDlgItemMessage(m_hwnd, IDC_PROPERTIES_INSTRUCTION, CB_GETCURSEL, 0, 0);
			if (Sel >= 0) {
				m_pACasProcessor->SetInstruction(
					(int)::SendDlgItemMessage(m_hwnd, IDC_PROPERTIES_INSTRUCTION, CB_GETITEMDATA, Sel, 0));
			}
		}

		m_fDirty = false;
		if (m_pPageSite != nullptr)
			m_pPageSite->OnStatusChange(PROPPAGESTATUS_DIRTY);
	}

	return S_OK;
}


STDMETHODIMP CPropertyPage::TranslateAccelerator(MSG *pMsg)
{
	if (pMsg == nullptr)
		return E_POINTER;
	if (m_hwnd == nullptr)
		return E_UNEXPECTED;

	return ::IsDialogMessage(m_hwnd, pMsg) ? S_OK : S_FALSE;
}


bool CPropertyPage::LoadPage(HWND hwndParent)
{
	if (m_hwnd == nullptr) {
		m_hwnd = ::CreateDialogParam(
			g_hinstDLL, MAKEINTRESOURCE(IDD_PROPERTIES),
			hwndParent, DlgProc, reinterpret_cast<LPARAM>(this));
		if (m_hwnd == nullptr)
			return false;
	} else {
		if (::GetParent(m_hwnd) != hwndParent)
			::SetParent(m_hwnd, hwndParent);
	}

	return true;
}


HWND CPropertyPage::GetParkingWindow()
{
	if (m_hwndParking == nullptr) {
		m_hwndParking = ::CreateWindowEx(
			0, TEXT("STATIC"), TEXT(""), WS_POPUP,
			0, 0, 0, 0, nullptr, nullptr, g_hinstDLL, nullptr);
	}

	return m_hwndParking;
}


void CPropertyPage::MakeDirty()
{
	m_fDirty = true;
	if (m_pPageSite != nullptr)
		m_pPageSite->OnStatusChange(PROPPAGESTATUS_DIRTY | PROPPAGESTATUS_VALIDATE);
}


void CPropertyPage::UpdateControls()
{
	if (m_hwnd == nullptr || m_pACasProcessor == nullptr)
		return;

	BOOL fEnable = FALSE;
	m_pACasProcessor->GetSpecificServiceDecoding(&fEnable);
	::CheckDlgButton(m_hwnd, IDC_PROPERTIES_SPECIFICSERVICEDECODING,
					 fEnable ? BST_CHECKED : BST_UNCHECKED);

	bool fEnableInstructionSettings = false;
	UINT AvailableInstructions;
	if (SUCCEEDED(m_pACasProcessor->GetAvailableInstructions(&AvailableInstructions))) {
		int Instruction;
		m_pACasProcessor->GetInstruction(&Instruction);
		int Sel = -1;
		for (int i = 0; AvailableInstructions >> i != 0; i++) {
			if (((AvailableInstructions >> i) & 1) != 0) {
				BSTR Name;
				if (SUCCEEDED(m_pACasProcessor->GetInstructionName(i, &Name))) {
					int Index = (int)::SendDlgItemMessage(m_hwnd, IDC_PROPERTIES_INSTRUCTION,
														  CB_ADDSTRING, 0, (LPARAM)Name);
					::SysFreeString(Name);
					::SendDlgItemMessage(m_hwnd, IDC_PROPERTIES_INSTRUCTION,
										 CB_SETITEMDATA, Index, i);
					if (i == Instruction)
						Sel = Index;
				}
			}
		}
		::SendDlgItemMessage(m_hwnd, IDC_PROPERTIES_INSTRUCTION, CB_SETCURSEL, Sel, 0);
		fEnableInstructionSettings = true;
	}
	::EnableWindow(::GetDlgItem(m_hwnd, IDC_PROPERTIES_INSTRUCTION_LABEL),
				   fEnableInstructionSettings);
	::EnableWindow(::GetDlgItem(m_hwnd, IDC_PROPERTIES_INSTRUCTION),
				   fEnableInstructionSettings);
	::EnableWindow(::GetDlgItem(m_hwnd, IDC_PROPERTIES_BENCHMARKTEST),
				   fEnableInstructionSettings);
	::SetDlgItemText(m_hwnd, IDC_PROPERTIES_INSTRUCTION_NOTE,
		fEnableInstructionSettings ?
			TEXT("") :
			TEXT("※この設定はモジュールが読み込まれている時のみ行えます。"));

	BSTR bstr;
	if (SUCCEEDED(m_pACasProcessor->GetCardReaderName(&bstr))) {
		::SetDlgItemTextW(m_hwnd, IDC_PROPERTIES_CARDREADERNAME, bstr);
		::SysFreeString(bstr);
	}

	ACasProcessorStatistics Stats;
	if (SUCCEEDED(m_pACasProcessor->GetStatistics(&Stats))) {
		TCHAR szText[256];
		::wnsprintf(szText, _countof(szText),
					TEXT("処理 %I64u / 成功 %I64u / 失敗 %I64u"),
					Stats.EcmCount, Stats.EcmSuccessCount, Stats.EcmFailureCount);
		::SetDlgItemText(m_hwnd, IDC_PROPERTIES_ECMSTATUS, szText);
		::wnsprintf(szText, _countof(szText),
					TEXT("入力 %I64u / 復号 %I64u / 復号できず %I64u"),
					Stats.InputPacketCount, Stats.DescrambledPacketCount, Stats.ScramblePacketCount);
		::SetDlgItemText(m_hwnd, IDC_PROPERTIES_PACKETSTATUS, szText);
	}
}


void CPropertyPage::BenchmarkTest()
{
	if (m_pACasProcessor == nullptr)
		return;

	UINT AvailableInstructions;
	if (FAILED(m_pACasProcessor->GetAvailableInstructions(&AvailableInstructions))
		|| AvailableInstructions == 0)
		return;

	HCURSOR hcurOld = ::SetCursor(LoadCursor(NULL, IDC_WAIT));

	static const DWORD BENCHMARK_ROUND = 20000;
	DWORD BenchmarkCount = 0, MaxTime = 0;
	DWORD Times[32];
	::ZeroMemory(Times, sizeof(Times));

	do {
		for (int i = 0; AvailableInstructions >> i != 0; i++) {
			if (((AvailableInstructions >> i) & 1) != 0) {
				DWORD Time;
				if (SUCCEEDED(m_pACasProcessor->BenchmarkTest(i, BENCHMARK_ROUND, &Time))) {
					Times[i] += Time;
					if (Times[i] > MaxTime)
						MaxTime = Times[i];
				}
			}
		}
		BenchmarkCount += BENCHMARK_ROUND;
	} while (MaxTime < 1500);

	::SetCursor(hcurOld);

	TCHAR szText[1024];
	int Pos = 0;

	TCHAR szCPU[256];
	DWORD Type = REG_SZ, Size = sizeof(szCPU);
	if (::SHGetValue(HKEY_LOCAL_MACHINE,
					 TEXT("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"),
					 TEXT("ProcessorNameString"),
					 &Type, szCPU, &Size) == ERROR_SUCCESS
		&& Type == REG_SZ)
		StringFormatAppend(szText, _countof(szText), &Pos, TEXT("%s\n"), szCPU);

	StringFormatAppend(szText, _countof(szText), &Pos,
					   TEXT("%u 回の実行に掛かった時間\n\n"), BenchmarkCount);

	DWORD NormalTime = Times[0];
	DWORD MinTime = 0xFFFFFFFF;
	int Fastest = 0;

	for (int i = 0; AvailableInstructions >> i != 0; i++) {
		if (((AvailableInstructions >> i) & 1) != 0) {
			const DWORD Time = Times[i];
			BSTR Name;

			m_pACasProcessor->GetInstructionName(i, &Name);
			StringFormatAppend(szText, _countof(szText), &Pos,
							   TEXT("%s : %u ms (%d パケット/秒)"),
				Name, Time, Time > 0 ? ::MulDiv(BenchmarkCount, 1000, Time) : 0);
			::SysFreeString(Name);
			if (i > 0 && NormalTime > 0 && Time > 0) {
				int Percentage;
				if (NormalTime >= Time)
					Percentage = (int)(NormalTime * 100 / Time) - 100;
				else
					Percentage = -(int)((Time * 100 / NormalTime) - 100);
				StringFormatAppend(szText, _countof(szText), &Pos,
								   TEXT(" (高速化される割合 %d %%)"), Percentage);
			}
			StringFormatAppend(szText, _countof(szText), &Pos, TEXT("\n"));

			if (Time < MinTime) {
				MinTime = Time;
				Fastest = i;
			}
		}
	}

	BSTR Name;
	m_pACasProcessor->GetInstructionName(Fastest, &Name);
	StringFormatAppend(szText, _countof(szText), &Pos,
					   TEXT("\n%s にすることをお勧めします。"), Name);
	::SysFreeString(Name);

	::MessageBox(m_hwnd,
				 szText, TEXT("ベンチマークテスト結果"),
				 MB_OK | MB_ICONINFORMATION);
}


INT_PTR CALLBACK CPropertyPage::DlgProc(HWND hDlg, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
	switch (uMsg) {
	case WM_INITDIALOG:
		{
			CPropertyPage *pThis = reinterpret_cast<CPropertyPage*>(lParam);

			pThis->m_hwnd = hDlg;
			::SetProp(hDlg, DLG_PROP_NAME, pThis);
			::SendMessage(hDlg, WM_APP_UPDATECONTROLS, 0, 0);
		}
		return TRUE;

	case WM_COMMAND:
		switch (LOWORD(wParam)) {
		case IDC_PROPERTIES_SPECIFICSERVICEDECODING:
			{
				CPropertyPage *pThis = GetThis(hDlg);

				if (pThis != nullptr)
					pThis->MakeDirty();
			}
			return TRUE;

		case IDC_PROPERTIES_INSTRUCTION:
			if (HIWORD(wParam) == CBN_SELCHANGE) {
				CPropertyPage *pThis = GetThis(hDlg);

				if (pThis != nullptr)
					pThis->MakeDirty();
			}
			return TRUE;

		case IDC_PROPERTIES_BENCHMARKTEST:
			if (::MessageBox(hDlg,
					TEXT("ベンチマークテストを開始します。\n")
					TEXT("終了するまで操作は行わないようにしてください。\n")
					TEXT("結果はばらつきがありますので、数回実行してください。"),
					TEXT("ベンチマークテスト"),
					MB_OKCANCEL | MB_ICONINFORMATION) == IDOK) {
				CPropertyPage *pThis = GetThis(hDlg);

				if (pThis != nullptr)
					pThis->BenchmarkTest();
			}
			return TRUE;
		}
		return TRUE;

	case WM_APP_UPDATECONTROLS:
		{
			CPropertyPage *pThis = GetThis(hDlg);

			::SendDlgItemMessage(hDlg, IDC_PROPERTIES_INSTRUCTION, CB_RESETCONTENT, 0, 0);
			::SetDlgItemText(hDlg, IDC_PROPERTIES_CARDREADERNAME, TEXT(""));
			::SetDlgItemText(hDlg, IDC_PROPERTIES_ECMSTATUS, TEXT(""));
			::SetDlgItemText(hDlg, IDC_PROPERTIES_PACKETSTATUS, TEXT(""));

			if (pThis != nullptr)
				pThis->UpdateControls();
		}
		return TRUE;

	case WM_DESTROY:
		{
			CPropertyPage *pThis = GetThis(hDlg);

			if (pThis != nullptr) {
				pThis->m_hwnd = nullptr;
				::RemoveProp(hDlg, DLG_PROP_NAME);
			}
		}
		return TRUE;
	}

	return FALSE;
}




class CACasProcessor
	: public CFilterModuleImpl
	, public TVTest::Interface::ITSProcessor
	, public TVTest::Interface::IFilterManager
	, public IPersistPropertyBag
	, public ISpecifyPropertyPages2
	, public IACasProcessor
	, protected CIUnknownImpl
{
public:
	CACasProcessor();

// IUnknown
	STDMETHODIMP QueryInterface(REFIID riid, void **ppvObject) override;
	STDMETHODIMP_(ULONG) AddRef() override { return AddRefImpl(); }
	STDMETHODIMP_(ULONG) Release() override { return ReleaseImpl(); }

// ITSProcessor
	STDMETHODIMP GetGuid(GUID *pGuid) override;
	STDMETHODIMP GetName(BSTR *pName) override;
	STDMETHODIMP Initialize(TVTest::Interface::IStreamingClient *pClient) override;
	STDMETHODIMP Finalize() override;
	STDMETHODIMP StartStreaming(TVTest::Interface::ITSOutput *pOutput) override;
	STDMETHODIMP StopStreaming() override;
	STDMETHODIMP InputPacket(TVTest::Interface::ITSPacket *pPacket) override;
	STDMETHODIMP Reset() override;
	STDMETHODIMP SetEnableProcessing(BOOL fEnable) override;
	STDMETHODIMP GetEnableProcessing(BOOL *pfEnable) override;
	STDMETHODIMP SetActiveServiceID(WORD ServiceID) override;
	STDMETHODIMP GetActiveServiceID(WORD *pServiceID) override;

// IFilterModule
	STDMETHODIMP LoadModule(LPCWSTR pszName) override;
	STDMETHODIMP UnloadModule() override;
	STDMETHODIMP OpenFilter(int Device, LPCWSTR pszName, TVTest::Interface::IFilter **ppFilter) override;

// IFilterManager
	STDMETHODIMP EnumModules(TVTest::Interface::IEnumFilterModule **ppEnumModule) override;
	STDMETHODIMP CreateModule(TVTest::Interface::IFilterModule **ppModule) override;

// IPersistPropertyBag
	STDMETHODIMP GetClassID(CLSID *pClassID) override;
	STDMETHODIMP InitNew() override;
	STDMETHODIMP Load(IPropertyBag *pPropBag, IErrorLog *pErrorLog) override;
	STDMETHODIMP Save(IPropertyBag *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) override;

// ISpecifyPropertyPages
	STDMETHODIMP GetPages(CAUUID *pPages) override;

// ISpecifyPropertyPages2
	STDMETHODIMP CreatePage(const GUID &guid, IPropertyPage **ppPage) override;

// IACasProcessor
	STDMETHODIMP SetSpecificServiceDecoding(BOOL fSpecificService) override;
	STDMETHODIMP GetSpecificServiceDecoding(BOOL *pfSpecificService) override;
	STDMETHODIMP GetCardReaderName(BSTR *pName) override;
	STDMETHODIMP GetInstructionName(int Instruction, BSTR *pName) override;
	STDMETHODIMP GetAvailableInstructions(UINT *pAvailableInstructions) override;
	STDMETHODIMP SetInstruction(int Instruction) override;
	STDMETHODIMP GetInstruction(int *pInstruction) override;
	STDMETHODIMP BenchmarkTest(int Instruction, DWORD Round, DWORD *pTime) override;
	STDMETHODIMP GetStatistics(ACasProcessorStatistics *pStatistics) override;

private:
	class CCasClient
		: public TVCAS::ICasClient
		, protected TVCAS::Helper::CBaseImpl
	{
	public:
		CCasClient(CACasProcessor *pACasProcessor);

	// TVCAS::IBase
		TVCAS_DECLARE_BASE
		LPCWSTR GetName() const override { return L"ACasProcessor"; }

	// TVCAS::ICasClient
		LRESULT OnEvent(UINT Event, void *pParam) override;
		LRESULT OnError(const TVCAS::ErrorInfo *pInfo) override;
		void OutLog(TVCAS::LogType Type, LPCWSTR pszMessage) override;

	protected:
		~CCasClient();

		CACasProcessor *m_pACasProcessor;
	};

	static const GUID m_ProcessorGuid;
	static const bool m_fSpecificServiceDecodingDefault = true;

	TVTest::Interface::IStreamingClient *m_pClient;
	TVTest::Interface::ITSOutput *m_pOutput;
	CLock m_Lock;
	bool m_fFilterOpened;
	WORD m_ActiveServiceID;
	bool m_fEnableProcessing;
	bool m_fDirty;
	bool m_fSpecificServiceDecoding;
	int m_Instruction;
	std::vector<BYTE> m_OutputBuffer;
	COutputPacket m_OutputPacket;

	~CACasProcessor();
	HRESULT OnError(HRESULT hr, LPCWSTR pszText, LPCWSTR pszAdvise = nullptr, LPCWSTR pszSystemMessage = nullptr) override;
	void OutLog(TVTest::Interface::LogType Type, LPCWSTR pszFormat, ...);
	void OnCasEvent(UINT Event, void *pParam);
	ULONGLONG GetCasProperty(LPCWSTR pszName) const;
};


// {78757670-07F9-4286-951E-53683DF49632}
const GUID CACasProcessor::m_ProcessorGuid = {
	0x78757670, 0x07f9, 0x4286, { 0x95, 0x1e, 0x53, 0x68, 0x3d, 0xf4, 0x96, 0x32 }
};


CACasProcessor::CACasProcessor()
	: m_pClient(nullptr)
	, m_pOutput(nullptr)
	, m_fFilterOpened(false)
	, m_ActiveServiceID(0)
	, m_fEnableProcessing(true)
	, m_fDirty(false)
	, m_fSpecificServiceDecoding(m_fSpecificServiceDecodingDefault)
	, m_Instruction(-1)
{
}


CACasProcessor::~CACasProcessor()
{
	Finalize();
	UnloadModule();
}


STDMETHODIMP CACasProcessor::QueryInterface(REFIID riid, void **ppvObject)
{
	if (ppvObject == nullptr)
		return E_POINTER;

	if (riid == IID_IUnknown || riid == __uuidof(ITSProcessor)) {
		*ppvObject = static_cast<ITSProcessor*>(this);
	} else if (riid == __uuidof(IFilterManager)) {
		*ppvObject = static_cast<IFilterManager*>(this);
	} else if (riid == __uuidof(IFilterModule)) {
		*ppvObject = static_cast<IFilterModule*>(this);
	} else if (riid == __uuidof(IPersistPropertyBag)) {
		*ppvObject = static_cast<IPersistPropertyBag*>(this);
	} else if (riid == __uuidof(ISpecifyPropertyPages)) {
		*ppvObject = static_cast<ISpecifyPropertyPages*>(this);
	} else if (riid == __uuidof(ISpecifyPropertyPages2)) {
		*ppvObject = static_cast<ISpecifyPropertyPages2*>(this);
	} else if (riid == __uuidof(IACasProcessor)) {
		*ppvObject = static_cast<IACasProcessor*>(this);
	} else {
		*ppvObject = nullptr;
		return E_NOINTERFACE;
	}

	AddRef();

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetGuid(GUID *pGuid)
{
	if (pGuid == nullptr)
		return E_POINTER;

	*pGuid = m_ProcessorGuid;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetName(BSTR *pName)
{
	if (pName == nullptr)
		return E_POINTER;

	*pName = ::SysAllocString(L"ACasProcessor");

	if (*pName == nullptr)
		return E_OUTOFMEMORY;

	return S_OK;
}


STDMETHODIMP CACasProcessor::Initialize(TVTest::Interface::IStreamingClient *pClient)
{
	if (pClient == nullptr)
		return E_POINTER;

	if (m_pClient != nullptr)
		return E_UNEXPECTED;

	m_pClient = pClient;
	m_pClient->AddRef();

	return S_OK;
}


STDMETHODIMP CACasProcessor::Finalize()
{
	StopStreaming();

	if (m_pClient != nullptr) {
		m_pClient->Release();
		m_pClient = nullptr;
	}

	return S_OK;
}


STDMETHODIMP CACasProcessor::StartStreaming(TVTest::Interface::ITSOutput *pOutput)
{
	m_pOutput = pOutput;

	if (m_pOutput != nullptr)
		m_pOutput->AddRef();

	return S_OK;
}


STDMETHODIMP CACasProcessor::StopStreaming()
{
	if (m_pOutput != nullptr) {
		m_pOutput->Release();
		m_pOutput = nullptr;
	}

	return S_OK;
}


// SOURCE 位置に接続するので、入力はチューナーからのサイズ不定のストリーム
STDMETHODIMP CACasProcessor::InputPacket(TVTest::Interface::ITSPacket *pPacket)
{
	if (pPacket == nullptr)
		return E_POINTER;

	bool fProcessed = false;

	{
		CBlockLock Lock(m_Lock);

		if (m_pCasManager != nullptr) {
			BYTE *pData;
			ULONG Size;
			if (SUCCEEDED(pPacket->GetData(&pData)) && SUCCEEDED(pPacket->GetSize(&Size))) {
				void *pOutData;
				DWORD OutSize;
				if (m_pCasManager->ProcessStream(pData, Size, &pOutData, &OutSize)) {
					// モジュールの出力バッファは読み込み解除で無効になるため、ロックを外す前に複製する
					const BYTE *p = static_cast<const BYTE*>(pOutData);
					m_OutputBuffer.assign(p, p + OutSize);
					fProcessed = true;
				}
			}
		}
	}

	if (m_pOutput != nullptr) {
		if (fProcessed) {
			if (!m_OutputBuffer.empty()) {
				m_OutputPacket.SetData(m_OutputBuffer.data(), static_cast<ULONG>(m_OutputBuffer.size()));
				m_pOutput->OutputPacket(&m_OutputPacket);
			}
		} else {
			m_pOutput->OutputPacket(pPacket);
		}
	}

	return S_OK;
}


STDMETHODIMP CACasProcessor::Reset()
{
	CBlockLock Lock(m_Lock);

	if (m_pCasManager != nullptr)
		m_pCasManager->Reset();

	return S_OK;
}


STDMETHODIMP CACasProcessor::SetEnableProcessing(BOOL fEnable)
{
	m_fEnableProcessing = fEnable != FALSE;

	if (m_pCasManager != nullptr)
		m_pCasManager->EnableDescramble(m_fEnableProcessing);

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetEnableProcessing(BOOL *pfEnable)
{
	if (pfEnable == nullptr)
		return E_POINTER;

	*pfEnable = m_fEnableProcessing;

	return S_OK;
}


STDMETHODIMP CACasProcessor::SetActiveServiceID(WORD ServiceID)
{
	if (m_pCasManager != nullptr && m_fSpecificServiceDecoding)
		m_pCasManager->SetDescrambleServiceID(ServiceID);

	m_ActiveServiceID = ServiceID;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetActiveServiceID(WORD *pServiceID)
{
	if (pServiceID == nullptr)
		return E_POINTER;

	*pServiceID = m_ActiveServiceID;

	return S_OK;
}


STDMETHODIMP CACasProcessor::LoadModule(LPCWSTR pszName)
{
	CBlockLock Lock(m_Lock);

	HRESULT hr = CFilterModuleImpl::LoadModule(pszName);
	if (FAILED(hr))
		return hr;

	CCasClient *pCasClient = new CCasClient(this);
	bool fResult = m_pCasManager->Initialize(pCasClient);
	pCasClient->Release();
	if (!fResult) {
		UnloadModule();
		OnError(E_FAIL, L"CASマネージャの初期化ができません。");
		return E_FAIL;
	}

	m_pCasManager->EnableDescramble(m_fEnableProcessing);
	m_pCasManager->SetDescrambleServiceID(m_fSpecificServiceDecoding ? m_ActiveServiceID : 0);
	if (m_Instruction >= 0) {
		if (((1U << m_Instruction) & m_pCasManager->GetAvailableInstructions()) != 0)
			m_pCasManager->SetInstruction(m_Instruction);
	} else {
		m_pCasManager->SetInstruction(-1);
		m_Instruction = m_pCasManager->GetInstruction();
	}

	return S_OK;
}


STDMETHODIMP CACasProcessor::UnloadModule()
{
	CBlockLock Lock(m_Lock);

	CFilterModuleImpl::UnloadModule();

	m_fFilterOpened = false;

	return S_OK;
}


STDMETHODIMP CACasProcessor::OpenFilter(int Device, LPCWSTR pszName, TVTest::Interface::IFilter **ppFilter)
{
	if (ppFilter == nullptr)
		return E_POINTER;

	*ppFilter = nullptr;

	CBlockLock Lock(m_Lock);

	if (m_pCasManager == nullptr)
		return E_UNEXPECTED;

	if (!m_pCasManager->OpenCasCard(Device, (pszName != nullptr && pszName[0] != L'\0') ? pszName : nullptr))
		return E_FAIL;

	WCHAR szName[MAX_PATH];
	if (m_pCasManager->GetCasCardName(szName, _countof(szName)) > 0)
		OutLog(TVTest::Interface::LOG_INFO, L"カードリーダー \"%s\" をオープンしました。", szName);

	*ppFilter = new CFilter(m_pCasManager, Device);

	m_fFilterOpened = true;

	return S_OK;
}


STDMETHODIMP CACasProcessor::EnumModules(TVTest::Interface::IEnumFilterModule **ppEnumModule)
{
	if (ppEnumModule == nullptr)
		return E_POINTER;

	*ppEnumModule = new CEnumFilterModule;

	return S_OK;
}


STDMETHODIMP CACasProcessor::CreateModule(TVTest::Interface::IFilterModule **ppModule)
{
	if (ppModule == nullptr)
		return E_POINTER;

	*ppModule = new CFilterModule;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetClassID(CLSID *pClassID)
{
	return GetGuid(pClassID);
}


STDMETHODIMP CACasProcessor::InitNew()
{
	return S_OK;
}


STDMETHODIMP CACasProcessor::Load(IPropertyBag *pPropBag, IErrorLog *pErrorLog)
{
	if (pPropBag == nullptr)
		return E_POINTER;

	VARIANT var;

	::VariantInit(&var);

	var.vt = VT_BOOL;
	if (SUCCEEDED(pPropBag->Read(L"SpecificServiceDecoding", &var, nullptr)))
		SetSpecificServiceDecoding(var.boolVal == VARIANT_TRUE);

	var.vt = VT_I4;
	if (SUCCEEDED(pPropBag->Read(L"Instruction", &var, nullptr)))
		SetInstruction(var.lVal);

	return S_OK;
}


STDMETHODIMP CACasProcessor::Save(IPropertyBag *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties)
{
	if (pPropBag == nullptr)
		return E_POINTER;

	VARIANT var;

	::VariantInit(&var);

	if (fSaveAllProperties || m_fSpecificServiceDecoding != m_fSpecificServiceDecodingDefault) {
		var.vt = VT_BOOL;
		var.boolVal = m_fSpecificServiceDecoding ? VARIANT_TRUE : VARIANT_FALSE;
		pPropBag->Write(L"SpecificServiceDecoding", &var);
	}

	if (fSaveAllProperties || m_Instruction >= 0) {
		var.vt = VT_I4;
		var.lVal = m_Instruction;
		pPropBag->Write(L"Instruction", &var);
	}

	if (fClearDirty)
		m_fDirty = false;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetPages(CAUUID *pPages)
{
	if (pPages == nullptr)
		return E_POINTER;

	pPages->pElems = static_cast<GUID*>(::CoTaskMemAlloc(sizeof(GUID)));
	if (pPages->pElems == nullptr) {
		pPages->cElems = 0;
		return E_OUTOFMEMORY;
	}

	pPages->cElems = 1;
	pPages->pElems[0] = __uuidof(CPropertyPage);

	return S_OK;
}


STDMETHODIMP CACasProcessor::CreatePage(const GUID &guid, IPropertyPage **ppPage)
{
	if (ppPage == nullptr)
		return E_POINTER;

	if (guid == __uuidof(CPropertyPage)) {
		*ppPage = new CPropertyPage;
	} else {
		return E_INVALIDARG;
	}

	return S_OK;
}


STDMETHODIMP CACasProcessor::SetSpecificServiceDecoding(BOOL fSpecificService)
{
	bool fSpecificServiceDecoding = fSpecificService != FALSE;

	if (m_fSpecificServiceDecoding != fSpecificServiceDecoding) {
		m_fSpecificServiceDecoding = fSpecificServiceDecoding;
		m_fDirty = true;

		if (m_pCasManager != nullptr) {
			m_pCasManager->SetDescrambleServiceID(
				m_fSpecificServiceDecoding ? m_ActiveServiceID : 0);
		}
	}

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetSpecificServiceDecoding(BOOL *pfSpecificService)
{
	if (pfSpecificService == nullptr)
		return E_POINTER;

	*pfSpecificService = m_fSpecificServiceDecoding;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetCardReaderName(BSTR *pName)
{
	if (pName == nullptr)
		return E_POINTER;

	*pName = nullptr;

	if (m_pCasManager == nullptr)
		return E_UNEXPECTED;

	WCHAR szName[MAX_PATH];

	if (m_pCasManager->GetCasCardName(szName, _countof(szName)) < 1)
		return E_FAIL;

	*pName = ::SysAllocString(szName);
	if (*pName == nullptr)
		return E_OUTOFMEMORY;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetInstructionName(int Instruction, BSTR *pName)
{
	if (pName == nullptr)
		return E_POINTER;

	*pName = nullptr;

	if (m_pCasManager == nullptr)
		return E_UNEXPECTED;

	WCHAR szName[256];

	if (m_pCasManager->GetInstructionName(Instruction, szName, _countof(szName)) < 1)
		return E_FAIL;

	*pName = ::SysAllocString(szName);
	if (*pName == nullptr)
		return E_OUTOFMEMORY;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetAvailableInstructions(UINT *pAvailableInstructions)
{
	if (pAvailableInstructions == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pAvailableInstructions = 0;
		return E_UNEXPECTED;
	}

	*pAvailableInstructions = m_pCasManager->GetAvailableInstructions();

	return S_OK;
}


STDMETHODIMP CACasProcessor::SetInstruction(int Instruction)
{
	if (m_Instruction != Instruction) {
		if (m_pCasManager != nullptr) {
			if (!m_pCasManager->SetInstruction(Instruction))
				return E_FAIL;
		}

		m_Instruction = Instruction;
		m_fDirty = true;
	}

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetInstruction(int *pInstruction)
{
	if (pInstruction == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		*pInstruction = -1;
		return E_UNEXPECTED;
	}

	*pInstruction = m_pCasManager->GetInstruction();

	return S_OK;
}


STDMETHODIMP CACasProcessor::BenchmarkTest(int Instruction, DWORD Round, DWORD *pTime)
{
	if (m_pCasManager == nullptr)
		return E_UNEXPECTED;

	if (!m_pCasManager->DescrambleBenchmarkTest(Instruction, Round, pTime))
		return E_FAIL;

	return S_OK;
}


STDMETHODIMP CACasProcessor::GetStatistics(ACasProcessorStatistics *pStatistics)
{
	if (pStatistics == nullptr)
		return E_POINTER;

	if (m_pCasManager == nullptr) {
		::ZeroMemory(pStatistics, sizeof(ACasProcessorStatistics));
		return E_UNEXPECTED;
	}

	pStatistics->InputPacketCount = m_pCasManager->GetInputPacketCount();
	pStatistics->DescrambledPacketCount = GetCasProperty(L"DescrambledPacketCount");
	pStatistics->ScramblePacketCount = m_pCasManager->GetScramblePacketCount();
	pStatistics->EcmCount = GetCasProperty(L"EcmCount");
	pStatistics->EcmSuccessCount = GetCasProperty(L"EcmSuccessCount");
	pStatistics->EcmFailureCount = GetCasProperty(L"EcmFailureCount");

	return S_OK;
}


ULONGLONG CACasProcessor::GetCasProperty(LPCWSTR pszName) const
{
	ULONGLONG Value = 0;
	SIZE_T Size = sizeof(Value);

	if (m_pCasManager == nullptr || !m_pCasManager->GetProperty(pszName, &Value, &Size))
		return 0;

	return Value;
}


HRESULT CACasProcessor::OnError(HRESULT hr, LPCWSTR pszText, LPCWSTR pszAdvise, LPCWSTR pszSystemMessage)
{
	if (m_pClient == nullptr)
		return E_UNEXPECTED;

	TVTest::Interface::ErrorInfo Info;

	Info.hr = hr;
	Info.pszText = pszText;
	Info.pszAdvise = pszAdvise;
	Info.pszSystemMessage = pszSystemMessage;

	return m_pClient->OnError(&Info);
}


void CACasProcessor::OutLog(TVTest::Interface::LogType Type, LPCWSTR pszFormat, ...)
{
	if (m_pClient != nullptr) {
		va_list Args;
		WCHAR szBuffer[256];

		va_start(Args, pszFormat);
		::wvnsprintfW(szBuffer, _countof(szBuffer), pszFormat, Args);
		va_end(Args);
		m_pClient->OutLog(Type, szBuffer);
	}
}


void CACasProcessor::OnCasEvent(UINT Event, void *pParam)
{
	if (m_pClient == nullptr)
		return;

	switch (Event) {
	case TVCAS::EVENT_ECM_ERROR:
		if (m_pCasManager != nullptr) {
			const TVCAS::EcmErrorInfo *pInfo = static_cast<TVCAS::EcmErrorInfo*>(pParam);

			if (pInfo->pszText != nullptr && pInfo->pszText[0] != L'\0')
				OutLog(TVTest::Interface::LOG_ERROR, L"ECM処理でエラーが発生しました。(%s)", pInfo->pszText);
			else
				OutLog(TVTest::Interface::LOG_ERROR, L"ECM処理でエラーが発生しました。");

			if (m_ActiveServiceID == 0
					|| m_pCasManager->GetEcmPIDByServiceID(m_ActiveServiceID) == pInfo->EcmPID)
				m_pClient->Notify(TVTest::Interface::NOTIFY_ERROR, L"スクランブル解除でエラーが発生しました");
		}
		break;

	case TVCAS::EVENT_ECM_REFUSED:
		if (m_pCasManager != nullptr) {
			const TVCAS::EcmErrorInfo *pInfo = static_cast<TVCAS::EcmErrorInfo*>(pParam);

			if (pInfo->pszText != nullptr && pInfo->pszText[0] != L'\0')
				OutLog(TVTest::Interface::LOG_WARNING, L"%s", pInfo->pszText);

			if (m_ActiveServiceID == 0
					|| m_pCasManager->GetEcmPIDByServiceID(m_ActiveServiceID) == pInfo->EcmPID)
				m_pClient->Notify(TVTest::Interface::NOTIFY_WARNING, L"契約されていないため視聴できません");
		}
		break;

	case TVCAS::EVENT_CARD_READER_HUNG:
		m_pClient->Notify(TVTest::Interface::NOTIFY_ERROR, L"カードリーダーから応答がありません");
		OutLog(TVTest::Interface::LOG_ERROR, L"カードリーダーから応答がありません。");
		break;
	}
}




CACasProcessor::CCasClient::CCasClient(CACasProcessor *pACasProcessor)
	: m_pACasProcessor(pACasProcessor)
{
	m_pACasProcessor->AddRef();
}


CACasProcessor::CCasClient::~CCasClient()
{
	m_pACasProcessor->Release();
}


LRESULT CACasProcessor::CCasClient::OnEvent(UINT Event, void *pParam)
{
	m_pACasProcessor->OnCasEvent(Event, pParam);
	return 0;
}


LRESULT CACasProcessor::CCasClient::OnError(const TVCAS::ErrorInfo *pInfo)
{
	return m_pACasProcessor->OnError(E_FAIL, pInfo->pszText, pInfo->pszAdvise, pInfo->pszSystemMessage);
}


void CACasProcessor::CCasClient::OutLog(TVCAS::LogType Type, LPCWSTR pszMessage)
{
	m_pACasProcessor->OutLog((TVTest::Interface::LogType)Type, L"%s", pszMessage);
}




class CACasProcessorPlugin : public TVTest::CTVTestPlugin
{
public:
	bool GetPluginInfo(TVTest::PluginInfo *pInfo) override;
	bool Initialize() override;
	bool Finalize() override;
};


bool CACasProcessorPlugin::GetPluginInfo(TVTest::PluginInfo *pInfo)
{
	pInfo->Type           = TVTest::PLUGIN_TYPE_NORMAL;
	pInfo->Flags          = TVTest::PLUGIN_FLAG_NOUNLOAD;
	pInfo->pszPluginName  = L"A-CAS Processor";
	pInfo->pszCopyright   = L"Public Domain";
	pInfo->pszDescription = L"A-CASでTSとTLVのCAS処理を行います。";
	return true;
}


bool CACasProcessorPlugin::Initialize()
{
	TVTest::TSProcessorInfo Info;
	Info.Size            = sizeof(Info);
	Info.Flags           = TVTest::TS_PROCESSOR_FLAG_NONE;
	Info.pTSProcessor    = new CACasProcessor;
	// TLV は TS パケットに切り出す前、TS はパケットを解析する前に処理する
	Info.ConnectPosition = TVTest::TS_PROCESSOR_CONNECT_POSITION_SOURCE;
	bool fResult = m_pApp->RegisterTSProcessor(&Info);
	Info.pTSProcessor->Release();
	if (!fResult) {
		m_pApp->AddLog(L"TSプロセッサーを登録できません。");
		return false;
	}

	return true;
}


bool CACasProcessorPlugin::Finalize()
{
	return true;
}




TVTest::CTVTestPlugin *CreatePluginClass()
{
	return new CACasProcessorPlugin;
}
