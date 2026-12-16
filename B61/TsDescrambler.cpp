#include "stdafx.h"
#include "TsDescrambler.h"
#include "StreamUtil.h"
#include <cstring>
#include <algorithm>


namespace B61
{

namespace
{

constexpr uint16_t PID_PAT = 0x0000;
constexpr uint8_t TABLE_ID_PAT = 0x00;
constexpr uint8_t TABLE_ID_PMT = 0x02;
constexpr uint8_t TABLE_ID_ECM = 0x82;
constexpr uint8_t DESCRIPTOR_TAG_CA = 0x09;
constexpr uint8_t SCRAMBLING_CONTROL_EVEN = 2;
constexpr uint8_t SCRAMBLING_CONTROL_ODD = 3;
constexpr DWORD KEY_WAIT_TIME = 1000;

// 記述子ループから CA 記述子 (ISO/IEC 13818-1 2.6.16) が示す ECM の PID を得る。
// CASystemID が 0xFFFF なら最初の CA 記述子を使う
uint16_t FindEcmPID(const uint8_t *pData, size_t Size, uint16_t CASystemID)
{
	size_t Pos = 0;

	while (Pos + 2 <= Size) {
		const uint8_t Tag = pData[Pos];
		const size_t Length = pData[Pos + 1];
		if (Pos + 2 + Length > Size)
			break;
		if (Tag == DESCRIPTOR_TAG_CA && Length >= 4) {
			const uint8_t *p = pData + Pos + 2;
			if (CASystemID == 0xFFFF || Load16(p) == CASystemID)
				return Load16(p + 2) & 0x1FFF;
		}
		Pos += 2 + Length;
	}

	return CTsDescrambler::PID_INVALID;
}

// セクションの共通部分 (section_syntax_indicator、current_next_indicator、CRC) を確認する
bool IsValidLongSection(const uint8_t *pSection, size_t Size)
{
	return Size >= 8 + 4
		&& (pSection[1] & 0x80) != 0
		&& (pSection[5] & 0x01) != 0
		&& CalcCRC32(pSection, Size) == 0;
}

}




void CTsDescrambler::CSectionAssembler::Reset()
{
	m_Section.clear();
	m_fStarted = false;
	m_LastContinuityCounter = -1;
}


// セクションが揃うのに必要な分だけ追加し、使ったバイト数を返す
bool CTsDescrambler::CSectionAssembler::Append(const uint8_t *pData, size_t Size, size_t *pUsed)
{
	size_t Used = 0;

	if (m_Section.size() < 3) {
		Used = std::min(Size, 3 - m_Section.size());
		m_Section.insert(m_Section.end(), pData, pData + Used);
		if (m_Section.size() < 3) {
			*pUsed = Used;
			return false;
		}
	}

	const size_t Total = 3 + (((m_Section[1] & 0x0F) << 8) | m_Section[2]);
	const size_t Copy = std::min(Size - Used, Total - m_Section.size());
	m_Section.insert(m_Section.end(), pData + Used, pData + Used + Copy);
	*pUsed = Used + Copy;

	return m_Section.size() == Total;
}


template<typename THandler> void CTsDescrambler::CSectionAssembler::Input(const uint8_t *pPacket, THandler Handler)
{
	const bool fUnitStart = (pPacket[1] & 0x40) != 0;
	const uint8_t AdaptationFieldControl = (pPacket[3] >> 4) & 0x03;
	const int ContinuityCounter = pPacket[3] & 0x0F;

	if ((AdaptationFieldControl & 0x01) == 0)
		return;

	if (m_LastContinuityCounter >= 0 && ((m_LastContinuityCounter + 1) & 0x0F) != ContinuityCounter) {
		// 重複したパケットは無視する
		if (ContinuityCounter == m_LastContinuityCounter)
			return;
		m_Section.clear();
		m_fStarted = false;
	}
	m_LastContinuityCounter = ContinuityCounter;

	size_t Pos = 4;
	if (AdaptationFieldControl & 0x02)
		Pos += 1 + pPacket[4];
	if (Pos >= PACKET_SIZE)
		return;

	const uint8_t *p = pPacket + Pos;
	size_t Size = PACKET_SIZE - Pos;
	size_t Used;

	if (!fUnitStart) {
		if (m_fStarted && Append(p, Size, &Used)) {
			m_fStarted = false;
			Handler(m_Section.data(), m_Section.size());
		}
		return;
	}

	const size_t Pointer = p[0];
	p++;
	Size--;
	if (Pointer > Size) {
		m_Section.clear();
		m_fStarted = false;
		return;
	}

	// pointer_field までは前のセクションの続き
	if (m_fStarted && Pointer > 0 && Append(p, Pointer, &Used))
		Handler(m_Section.data(), m_Section.size());
	p += Pointer;
	Size -= Pointer;

	// 1 つのパケットに複数のセクションが入ることがある (0xFF はスタッフィング)
	while (Size > 0 && p[0] != 0xFF) {
		m_Section.clear();
		m_fStarted = true;
		if (!Append(p, Size, &Used))
			return;
		m_fStarted = false;
		Handler(m_Section.data(), m_Section.size());
		p += Used;
		Size -= Used;
	}

	m_Section.clear();
	m_fStarted = false;
}




CTsDescrambler::CTsDescrambler(CAcasKeyManager &KeyManager)
	: m_KeyManager(KeyManager)
	, m_CasInfo()
	, m_fDescramble(true)
	, m_TargetServiceID(0)
	, m_InputPacketCount(0)
	, m_ScramblePacketCount(0)
	, m_DescrambledPacketCount(0)
{
	Reset();
}


void CTsDescrambler::Reset()
{
	std::fill(std::begin(m_PIDType), std::end(m_PIDType), PIDType::None);
	m_PIDType[PID_PAT] = PIDType::PAT;
	m_SectionMap.clear();
	m_LastPAT.clear();
	m_ProgramMap.clear();
	m_ESMap.clear();
	m_KeyStateMap.clear();

	std::lock_guard<std::mutex> Lock(m_ServiceLock);
	m_ServiceEcmMap.clear();
}


void CTsDescrambler::ProcessPacket(uint8_t *pPacket)
{
	m_InputPacketCount++;

	const uint16_t PID = Load16(pPacket + 1) & 0x1FFF;
	const uint8_t ScramblingControl = pPacket[3] >> 6;

	if (ScramblingControl == SCRAMBLING_CONTROL_EVEN || ScramblingControl == SCRAMBLING_CONTROL_ODD) {
		DescramblePacket(pPacket, ScramblingControl == SCRAMBLING_CONTROL_ODD);
		return;
	}

	// transport_error_indicator
	if (pPacket[1] & 0x80)
		return;

	switch (m_PIDType[PID]) {
	case PIDType::PAT:
		m_SectionMap[PID].Input(
			pPacket, [this](const uint8_t *pSection, size_t Size) { OnPAT(pSection, Size); });
		break;

	case PIDType::PMT:
		m_SectionMap[PID].Input(
			pPacket, [this, PID](const uint8_t *pSection, size_t Size) { OnPMT(PID, pSection, Size); });
		break;

	case PIDType::ECM:
		m_SectionMap[PID].Input(
			pPacket, [this, PID](const uint8_t *pSection, size_t Size) { OnECM(PID, pSection, Size); });
		break;

	default:
		break;
	}
}


uint16_t CTsDescrambler::GetEcmPIDByServiceID(uint16_t ServiceID) const
{
	std::lock_guard<std::mutex> Lock(m_ServiceLock);

	auto it = m_ServiceEcmMap.find(ServiceID);
	if (it == m_ServiceEcmMap.end() || it->second.empty())
		return PID_INVALID;

	return it->second.front();
}


void CTsDescrambler::OnPAT(const uint8_t *pSection, size_t Size)
{
	if (pSection[0] != TABLE_ID_PAT || !IsValidLongSection(pSection, Size))
		return;
	if (m_LastPAT.size() == Size && std::memcmp(m_LastPAT.data(), pSection, Size) == 0)
		return;
	m_LastPAT.assign(pSection, pSection + Size);

	std::map<uint16_t, ProgramInfo> ProgramMap;

	for (size_t Pos = 8; Pos + 4 <= Size - 4; Pos += 4) {
		const uint16_t ProgramNumber = Load16(pSection + Pos);
		const uint16_t PMTPID = Load16(pSection + Pos + 2) & 0x1FFF;
		// program_number 0 は NIT
		if (ProgramNumber == 0)
			continue;
		auto it = m_ProgramMap.find(ProgramNumber);
		if (it != m_ProgramMap.end() && it->second.PMTPID == PMTPID)
			ProgramMap[ProgramNumber] = std::move(it->second);
		else
			ProgramMap[ProgramNumber].PMTPID = PMTPID;
	}

	m_ProgramMap.swap(ProgramMap);
	UpdatePIDMap();
}


void CTsDescrambler::OnPMT(uint16_t PID, const uint8_t *pSection, size_t Size)
{
	if (pSection[0] != TABLE_ID_PMT || Size < 12 + 4 || !IsValidLongSection(pSection, Size))
		return;

	const uint16_t ProgramNumber = Load16(pSection + 3);
	auto it = m_ProgramMap.find(ProgramNumber);
	if (it == m_ProgramMap.end() || it->second.PMTPID != PID)
		return;
	ProgramInfo &Program = it->second;
	if (Program.LastPMT.size() == Size && std::memcmp(Program.LastPMT.data(), pSection, Size) == 0)
		return;
	Program.LastPMT.assign(pSection, pSection + Size);

	const uint16_t CASystemID = UpdateCasInfo() ? m_CasInfo.CASystemID : 0xFFFF;
	const size_t End = Size - 4;
	const size_t ProgramInfoLength = Load16(pSection + 10) & 0x0FFF;
	size_t Pos = 12;
	if (Pos + ProgramInfoLength > End)
		return;

	Program.EcmPID = FindEcmPID(pSection + Pos, ProgramInfoLength, CASystemID);
	Program.ESList.clear();
	Pos += ProgramInfoLength;

	while (Pos + 5 <= End) {
		const uint16_t ESPID = Load16(pSection + Pos + 1) & 0x1FFF;
		const size_t ESInfoLength = Load16(pSection + Pos + 3) & 0x0FFF;
		Pos += 5;
		if (Pos + ESInfoLength > End)
			break;
		// ES の CA 記述子が無ければ番組の CA 記述子に従う
		uint16_t EcmPID = FindEcmPID(pSection + Pos, ESInfoLength, CASystemID);
		if (EcmPID == PID_INVALID)
			EcmPID = Program.EcmPID;
		Program.ESList.emplace_back(ESPID, EcmPID);
		Pos += ESInfoLength;
	}

	UpdatePIDMap();
}


// ECM (ARIB STD-B25 第1部、table_id 0x82)。セクションの本体をカードに送る
void CTsDescrambler::OnECM(uint16_t PID, const uint8_t *pSection, size_t Size)
{
	if (pSection[0] != TABLE_ID_ECM || !IsValidLongSection(pSection, Size))
		return;

	if (m_fDescramble && m_KeyManager.IsCardOpen() && IsTargetEcm(PID))
		m_KeyManager.OnECM(CAcasKeyManager::EcmType::TS, PID, pSection + 8, Size - 8 - 4);
}


void CTsDescrambler::UpdatePIDMap()
{
	std::fill(std::begin(m_PIDType), std::end(m_PIDType), PIDType::None);
	m_PIDType[PID_PAT] = PIDType::PAT;
	m_ESMap.clear();

	std::map<uint16_t, std::vector<uint16_t>> ServiceEcmMap;

	for (const auto &[ProgramNumber, Program] : m_ProgramMap) {
		m_PIDType[Program.PMTPID] = PIDType::PMT;

		std::vector<uint16_t> &EcmList = ServiceEcmMap[ProgramNumber];
		const auto AddEcm = [&EcmList](uint16_t EcmPID) {
			if (EcmPID != PID_INVALID && std::find(EcmList.begin(), EcmList.end(), EcmPID) == EcmList.end())
				EcmList.push_back(EcmPID);
		};

		AddEcm(Program.EcmPID);
		for (const auto &[ESPID, EcmPID] : Program.ESList) {
			ESInfo &ES = m_ESMap[ESPID];
			if (ES.EcmPID == PID_INVALID)
				ES.EcmPID = EcmPID;
			ES.ServiceList.push_back(ProgramNumber);
			AddEcm(EcmPID);
		}
	}

	for (const auto &e : ServiceEcmMap) {
		for (const uint16_t EcmPID : e.second) {
			if (m_PIDType[EcmPID] == PIDType::None)
				m_PIDType[EcmPID] = PIDType::ECM;
		}
	}

	// 使われなくなった PID のセクションの組み立て状態を捨てる
	for (auto it = m_SectionMap.begin(); it != m_SectionMap.end();) {
		if (m_PIDType[it->first] == PIDType::None)
			it = m_SectionMap.erase(it);
		else
			++it;
	}

	std::lock_guard<std::mutex> Lock(m_ServiceLock);
	m_ServiceEcmMap.swap(ServiceEcmMap);
}


void CTsDescrambler::DescramblePacket(uint8_t *pPacket, bool fOdd)
{
	if (!m_fDescramble) {
		m_ScramblePacketCount++;
		return;
	}

	const uint16_t PID = Load16(pPacket + 1) & 0x1FFF;
	auto it = m_ESMap.find(PID);
	if (it == m_ESMap.end()) {
		m_ScramblePacketCount++;
		return;
	}

	const uint16_t TargetServiceID = m_TargetServiceID;
	if (TargetServiceID != 0
			&& std::find(it->second.ServiceList.begin(), it->second.ServiceList.end(), TargetServiceID)
				== it->second.ServiceList.end()) {
		m_ScramblePacketCount++;
		return;
	}

	const uint16_t EcmPID = it->second.EcmPID;
	uint8_t Key[16];
	if (EcmPID == PID_INVALID
			|| !m_KeyManager.GetKey(CAcasKeyManager::EcmType::TS, EcmPID, fOdd, Key, KEY_WAIT_TIME)) {
		m_ScramblePacketCount++;
		return;
	}

	KeyState &State = m_KeyStateMap[EcmPID];
	const int Parity = fOdd ? 1 : 0;
	if (!State.fValid[Parity] || std::memcmp(State.Key[Parity], Key, 8) != 0) {
		if (!UpdateCasInfo()) {
			m_ScramblePacketCount++;
			return;
		}
		CMulti2 &Multi2 = State.Multi2[Parity];
		Multi2.SetSystemKey(m_CasInfo.SystemKey);
		Multi2.SetCBCInitialValue(m_CasInfo.CBCInitialValue);
		Multi2.SetScrambleKey(Key);
		std::memcpy(State.Key[Parity], Key, 8);
		State.fValid[Parity] = true;
	}

	// スクランブルの範囲はペイロード (アダプテーションフィールドを除く)
	const uint8_t AdaptationFieldControl = (pPacket[3] >> 4) & 0x03;
	size_t Pos = 4;
	if (AdaptationFieldControl & 0x02)
		Pos += 1 + pPacket[4];
	if ((AdaptationFieldControl & 0x01) && Pos < PACKET_SIZE)
		State.Multi2[Parity].Decrypt(pPacket + Pos, PACKET_SIZE - Pos);

	// 復号したら transport_scrambling_control を 00 にする
	pPacket[3] &= 0x3F;

	m_DescrambledPacketCount++;
}


bool CTsDescrambler::IsTargetEcm(uint16_t EcmPID) const
{
	const uint16_t TargetServiceID = m_TargetServiceID;
	if (TargetServiceID == 0)
		return true;

	std::lock_guard<std::mutex> Lock(m_ServiceLock);

	auto it = m_ServiceEcmMap.find(TargetServiceID);
	if (it == m_ServiceEcmMap.end())
		return true;

	return std::find(it->second.begin(), it->second.end(), EcmPID) != it->second.end();
}


// カードを開き直すと変わることがあるので、使う前に取得し直す
bool CTsDescrambler::UpdateCasInfo()
{
	return m_KeyManager.GetTSCasInfo(&m_CasInfo);
}

}
