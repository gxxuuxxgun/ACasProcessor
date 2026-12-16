#include "stdafx.h"
#include "TlvDescrambler.h"
#include "StreamUtil.h"
#include <cstring>
#include <algorithm>


namespace B61
{

namespace
{

constexpr uint8_t TLV_PACKET_TYPE_IPV6 = 0x02;
constexpr uint8_t TLV_PACKET_TYPE_COMPRESSED_IP = 0x03;
constexpr uint16_t NTP_PORT = 123;

constexpr uint8_t MMTP_PAYLOAD_TYPE_MPU = 0x00;
constexpr uint8_t MMTP_PAYLOAD_TYPE_SIGNALING = 0x02;
constexpr uint16_t MMTP_EXTENSION_TYPE_MULTI = 0x0000;
constexpr uint16_t MMTP_HDR_EXT_TYPE_SCRAMBLE = 0x0001;
constexpr uint8_t SCRAMBLING_CONTROL_EVEN = 2;
constexpr uint8_t SCRAMBLING_CONTROL_ODD = 3;
constexpr uint8_t SCRAMBLING_CONTROL_MASK = 0x18;
constexpr size_t MPU_PAYLOAD_HEADER_SIZE = 8;

constexpr uint16_t MESSAGE_ID_PA = 0x0000;
constexpr uint16_t MESSAGE_ID_M2_SECTION = 0x8000;
constexpr uint16_t MESSAGE_ID_M2_SHORT_SECTION = 0x8002;
constexpr uint8_t TABLE_ID_MPT = 0x20;
constexpr uint8_t TABLE_ID_ECM_0 = 0x82;
constexpr uint8_t TABLE_ID_ECM_1 = 0x83;
constexpr uint16_t DESCRIPTOR_TAG_ACCESS_CONTROL = 0x8004;

constexpr size_t MAX_SIGNALING_MESSAGE_SIZE = 4 * 1024 * 1024;
constexpr DWORD KEY_WAIT_TIME = 1000;


// MMT の記述子の長さフィールドのバイト数 (ARIB STD-B60 7.4)
inline size_t GetDescriptorLengthBytes(uint16_t Tag)
{
	if (Tag >= 0x4000 && Tag <= 0x6FFF)
		return 2;
	if (Tag >= 0x7000 && Tag <= 0x7FFF)
		return 4;
	if (Tag >= 0xF000)
		return 2;
	return 1;
}

// 記述子ループからアクセス制御記述子が示す ECM の packet_id を得る (ARIB STD-B60 7.4.3.4)
uint16_t FindEcmPacketID(const uint8_t *pData, size_t Size)
{
	size_t Pos = 0;

	while (Pos + 2 <= Size) {
		const uint16_t Tag = Load16(pData + Pos);
		const size_t LengthBytes = GetDescriptorLengthBytes(Tag);
		if (Pos + 2 + LengthBytes > Size)
			break;
		const uint8_t *p = pData + Pos + 2;
		const size_t Length =
			LengthBytes == 1 ? p[0] :
			LengthBytes == 2 ? Load16(p) :
			Load32(p);
		const uint8_t *pBody = p + LengthBytes;
		if (Pos + 2 + LengthBytes + Length > Size)
			break;
		// CA_system_ID (16) + MMT_general_location_info (location_type 0x00 = packet_id)
		if (Tag == DESCRIPTOR_TAG_ACCESS_CONTROL && Length >= 5 && pBody[2] == 0x00)
			return Load16(pBody + 3);
		Pos += 2 + LengthBytes + Length;
	}

	return CTlvDescrambler::PACKET_ID_INVALID;
}

// RFC 8200 8.1
void UpdateUDPChecksum(uint8_t *pIPv6Header, size_t UDPLength)
{
	uint8_t *pUDP = pIPv6Header + 40;
	if (Load16(pUDP + 6) == 0)
		return;

	uint32_t Sum = 0;
	for (int i = 8; i < 40; i += 2)
		Sum += Load16(pIPv6Header + i);
	Sum += uint32_t(UDPLength >> 16) + uint32_t(UDPLength & 0xFFFF);
	Sum += 17;

	pUDP[6] = 0;
	pUDP[7] = 0;
	size_t i = 0;
	for (; i + 1 < UDPLength; i += 2)
		Sum += Load16(pUDP + i);
	if (i < UDPLength)
		Sum += uint32_t(pUDP[i]) << 8;

	while (Sum >> 16)
		Sum = (Sum & 0xFFFF) + (Sum >> 16);
	uint16_t Checksum = static_cast<uint16_t>(~Sum);
	if (Checksum == 0)
		Checksum = 0xFFFF;
	pUDP[6] = static_cast<uint8_t>(Checksum >> 8);
	pUDP[7] = static_cast<uint8_t>(Checksum);
}

}




CTlvDescrambler::CTlvDescrambler(CAcasKeyManager &KeyManager)
	: m_KeyManager(KeyManager)
	, m_CurrentKey()
	, m_fKeyValid(false)
	, m_LastEcmPacketID(PACKET_ID_INVALID)
	, m_fDescramble(true)
	, m_TargetServiceID(0)
	, m_InputPacketCount(0)
	, m_ScramblePacketCount(0)
	, m_DescrambledPacketCount(0)
{
}


void CTlvDescrambler::Reset()
{
	m_fKeyValid = false;
	m_AssetMap.clear();
	m_SignalingMap.clear();
	m_LastEcmPacketID = PACKET_ID_INVALID;

	std::lock_guard<std::mutex> Lock(m_ServiceLock);
	m_ServiceMap.clear();
}


void CTlvDescrambler::EnableAESNI(bool fEnable)
{
	m_Aes.EnableAESNI(fEnable);
}


uint16_t CTlvDescrambler::GetEcmPacketIDByServiceID(uint16_t ServiceID) const
{
	std::lock_guard<std::mutex> Lock(m_ServiceLock);

	auto it = m_ServiceMap.find(ServiceID);
	if (it == m_ServiceMap.end())
		return PACKET_ID_INVALID;

	return it->second.EcmPacketID;
}


void CTlvDescrambler::ProcessPacket(uint8_t *pData, size_t Size)
{
	m_InputPacketCount++;

	uint8_t *p = pData + 4;
	const size_t Length = Size - 4;

	switch (pData[1]) {
	case TLV_PACKET_TYPE_IPV6:
		{
			// IPv6 ヘッダ (40) + UDP ヘッダ (8)
			if (Length < 48 || (p[0] >> 4) != 6 || p[6] != 17)
				return;
			if (Load16(p + 42) == NTP_PORT)
				return;
			const size_t UDPLength = Load16(p + 44);
			if (UDPLength < 8 || UDPLength > Length - 40)
				return;
			ProcessMMTP(p + 48, UDPLength - 8, p);
		}
		break;

	case TLV_PACKET_TYPE_COMPRESSED_IP:
		{
			// ARIB STD-B32 第3部 3.7: CID (12) + SN (4) + CID_header_type (8)
			if (Length < 3)
				return;
			size_t Offset;
			switch (p[2]) {
			case 0x60:	// IPv6 ヘッダ (payload_length を除く 38) + UDP ヘッダ (ポートのみ 4)
				Offset = 3 + 38 + 4;
				if (Length < Offset || Load16(p + 3 + 38 + 2) == NTP_PORT)
					return;
				break;
			case 0x61:
				Offset = 3;
				break;
			case 0x20:	// IPv4 ヘッダ (total_length と checksum を除く 16) + UDP ヘッダ (ポートのみ 4)
				Offset = 3 + 16 + 4;
				if (Length < Offset || Load16(p + 3 + 16 + 2) == NTP_PORT)
					return;
				break;
			case 0x21:	// IPv4 の identification
				Offset = 3 + 2;
				break;
			default:
				return;
			}
			if (Length <= Offset)
				return;
			ProcessMMTP(p + Offset, Length - Offset, nullptr);
		}
		break;
	}
}


// ARIB STD-B60 9.1 (MMTP パケット)、ARIB STD-B61 3.2.8 (スクランブル制御のヘッダ拡張)
void CTlvDescrambler::ProcessMMTP(uint8_t *pData, size_t Size, uint8_t *pIPv6Header)
{
	if (Size < 12)
		return;

	const uint8_t Flags = pData[0];
	if ((Flags >> 6) != 0)
		return;
	const bool fPacketCounter = (Flags & 0x20) != 0;
	const uint8_t FECType = (Flags >> 3) & 0x03;
	const bool fExtension = (Flags & 0x02) != 0;
	const uint8_t PayloadType = pData[1] & 0x3F;
	const uint16_t PacketID = Load16(pData + 2);
	const uint32_t SequenceNumber = Load32(pData + 8);

	if (FECType >= 2)
		return;

	size_t Pos = 12;
	if (fPacketCounter)
		Pos += 4;

	uint8_t *pScrambleFlags = nullptr;
	const uint8_t *pSICV = nullptr;

	if (fExtension) {
		if (Pos + 4 > Size)
			return;
		const uint16_t ExtensionType = Load16(pData + Pos);
		const size_t ExtensionLength = Load16(pData + Pos + 2);
		Pos += 4;
		if (Pos + ExtensionLength > Size)
			return;

		if (ExtensionType == MMTP_EXTENSION_TYPE_MULTI) {
			const size_t End = Pos + ExtensionLength;
			size_t ExtPos = Pos;

			while (ExtPos + 4 <= End) {
				const uint16_t TypeField = Load16(pData + ExtPos);
				const size_t HdrExtLength = Load16(pData + ExtPos + 2);
				ExtPos += 4;
				if (ExtPos + HdrExtLength > End)
					break;

				if ((TypeField & 0x7FFF) == MMTP_HDR_EXT_TYPE_SCRAMBLE && HdrExtLength >= 1) {
					pScrambleFlags = pData + ExtPos;
					const uint8_t ScrambleFlags = *pScrambleFlags;
					size_t InfoPos = ExtPos + 1;
					if (ScrambleFlags & 0x04)	// scrambling_subsystem_identifier
						InfoPos += 1;
					if (ScrambleFlags & 0x02)	// message_authentication_control
						InfoPos += 2;
					if ((ScrambleFlags & 0x01) && InfoPos + 16 <= ExtPos + HdrExtLength)
						pSICV = pData + InfoPos;
				}

				ExtPos += HdrExtLength;
				if (TypeField & 0x8000)
					break;
			}
		}

		Pos += ExtensionLength;
	}

	if (Pos >= Size)
		return;

	if (PayloadType == MMTP_PAYLOAD_TYPE_SIGNALING) {
		SignalingState &State = m_SignalingMap[PacketID];
		const bool fContinuous =
			!State.fHasSequenceNumber || State.LastSequenceNumber + 1 == SequenceNumber;
		State.LastSequenceNumber = SequenceNumber;
		State.fHasSequenceNumber = true;
		ProcessSignaling(PacketID, pData + Pos, Size - Pos, fContinuous);
		return;
	}

	if (PayloadType != MMTP_PAYLOAD_TYPE_MPU || pScrambleFlags == nullptr)
		return;

	const uint8_t ScramblingControl = (*pScrambleFlags >> 3) & 0x03;
	if (ScramblingControl != SCRAMBLING_CONTROL_EVEN && ScramblingControl != SCRAMBLING_CONTROL_ODD)
		return;

	if (!m_fDescramble) {
		m_ScramblePacketCount++;
		return;
	}

	uint16_t EcmPacketID = m_LastEcmPacketID;
	const uint16_t TargetServiceID = m_TargetServiceID;
	auto it = m_AssetMap.find(PacketID);
	if (it != m_AssetMap.end()) {
		if (TargetServiceID != 0 && it->second.ServiceID != TargetServiceID) {
			m_ScramblePacketCount++;
			return;
		}
		if (it->second.EcmPacketID != PACKET_ID_INVALID)
			EcmPacketID = it->second.EcmPacketID;
	} else if (TargetServiceID != 0) {
		m_ScramblePacketCount++;
		return;
	}

	uint8_t Key[16];
	if (EcmPacketID == PACKET_ID_INVALID
			|| !m_KeyManager.GetKey(CAcasKeyManager::EcmType::TLV, EcmPacketID, ScramblingControl == SCRAMBLING_CONTROL_ODD, Key, KEY_WAIT_TIME)) {
		m_ScramblePacketCount++;
		return;
	}
	if (!m_fKeyValid || std::memcmp(Key, m_CurrentKey, 16) != 0) {
		m_Aes.SetKey(Key);
		std::memcpy(m_CurrentKey, Key, 16);
		m_fKeyValid = true;
	}

	// SICV が無ければ packet_id (16) || packet_sequence_number (32) || 0 (80) (ARIB TR-B39 第4分冊 5.5.5)
	uint8_t Counter[16] = {};
	if (pSICV != nullptr) {
		std::memcpy(Counter, pSICV, 16);
	} else {
		Counter[0] = static_cast<uint8_t>(PacketID >> 8);
		Counter[1] = static_cast<uint8_t>(PacketID);
		Counter[2] = static_cast<uint8_t>(SequenceNumber >> 24);
		Counter[3] = static_cast<uint8_t>(SequenceNumber >> 16);
		Counter[4] = static_cast<uint8_t>(SequenceNumber >> 8);
		Counter[5] = static_cast<uint8_t>(SequenceNumber);
	}

	// MPU ペイロードヘッダの後ろがスクランブルの範囲
	if (Size - Pos > MPU_PAYLOAD_HEADER_SIZE)
		m_Aes.ProcessCTR(pData + Pos + MPU_PAYLOAD_HEADER_SIZE, Size - Pos - MPU_PAYLOAD_HEADER_SIZE, Counter);

	// 復号したら scrambling_control を 00 にする (ARIB TR-B39 第4分冊 5.5.3.1)
	*pScrambleFlags &= ~SCRAMBLING_CONTROL_MASK;

	if (pIPv6Header != nullptr)
		UpdateUDPChecksum(pIPv6Header, Load16(pIPv6Header + 44));

	m_DescrambledPacketCount++;
}


// ARIB STD-B60 表 7-2 (シグナリングメッセージのペイロード)
void CTlvDescrambler::ProcessSignaling(uint16_t PacketID, const uint8_t *pData, size_t Size, bool fContinuous)
{
	if (Size < 2)
		return;

	const uint8_t FragmentationIndicator = pData[0] >> 6;
	const bool fLengthExtension = (pData[0] & 0x02) != 0;
	const bool fAggregation = (pData[0] & 0x01) != 0;
	pData += 2;
	Size -= 2;

	if (FragmentationIndicator == 0) {
		if (!fAggregation) {
			ProcessMessage(PacketID, pData, Size);
			return;
		}
		const size_t LengthSize = fLengthExtension ? 4 : 2;
		size_t Pos = 0;
		while (Pos + LengthSize <= Size) {
			const size_t MessageLength = fLengthExtension ? Load32(pData + Pos) : Load16(pData + Pos);
			Pos += LengthSize;
			if (Pos + MessageLength > Size)
				break;
			ProcessMessage(PacketID, pData + Pos, MessageLength);
			Pos += MessageLength;
		}
		return;
	}

	SignalingState &State = m_SignalingMap[PacketID];

	if (FragmentationIndicator == 1) {
		State.FragmentBuffer.assign(pData, pData + Size);
		State.fFragmentOpen = true;
		return;
	}

	if (!State.fFragmentOpen || !fContinuous
			|| State.FragmentBuffer.size() + Size > MAX_SIGNALING_MESSAGE_SIZE) {
		State.fFragmentOpen = false;
		State.FragmentBuffer.clear();
		return;
	}

	State.FragmentBuffer.insert(State.FragmentBuffer.end(), pData, pData + Size);

	if (FragmentationIndicator == 3) {
		State.fFragmentOpen = false;
		std::vector<uint8_t> Message;
		Message.swap(State.FragmentBuffer);
		ProcessMessage(PacketID, Message.data(), Message.size());
	}
}


// ARIB STD-B60 7.2.3 (PA メッセージ)、7.2.6 (M2 セクションメッセージ)
void CTlvDescrambler::ProcessMessage(uint16_t PacketID, const uint8_t *pData, size_t Size)
{
	if (Size < 4)
		return;

	const uint16_t MessageID = Load16(pData);

	if (MessageID == MESSAGE_ID_PA) {
		if (Size < 8)
			return;
		const size_t End = std::min(Size, size_t(7) + Load32(pData + 3));
		size_t Pos = 7;
		const size_t NumberOfTables = pData[Pos++];
		Pos += NumberOfTables * 4;
		while (Pos + 4 <= End) {
			const size_t TableSize = 4 + Load16(pData + Pos + 2);
			if (Pos + TableSize > End)
				break;
			const uint8_t TableID = pData[Pos];
			if (TableID == TABLE_ID_MPT || (TableID >= 0x11 && TableID <= 0x1F))
				ProcessMPT(pData + Pos, TableSize);
			Pos += TableSize;
		}
	} else if (MessageID == MESSAGE_ID_M2_SECTION || MessageID == MESSAGE_ID_M2_SHORT_SECTION) {
		if (Size < 5 + 3)
			return;
		const size_t Length = std::min(size_t(Load16(pData + 3)), Size - 5);
		const uint8_t *pSection = pData + 5;
		if (Length < 3)
			return;
		const size_t SectionSize = 3 + (Load16(pSection + 1) & 0x0FFF);
		if (SectionSize > Length)
			return;
		ProcessSection(PacketID, pSection, SectionSize);
	}
}


// ARIB STD-B60 7.3.3.1 (MPT)
void CTlvDescrambler::ProcessMPT(const uint8_t *pData, size_t Size)
{
	size_t Pos = 4;
	if (Pos + 2 > Size)
		return;
	Pos++;	// reserved + MPT_mode
	const size_t PackageIDLength = pData[Pos++];
	if (Pos + PackageIDLength + 2 > Size)
		return;
	// ARIB の運用では MMT_package_id の下位 16 ビットが service_id
	const uint16_t ServiceID = PackageIDLength >= 2 ? Load16(pData + Pos + PackageIDLength - 2) : 0;
	Pos += PackageIDLength;
	const size_t DescriptorsLength = Load16(pData + Pos);
	Pos += 2;
	if (Pos + DescriptorsLength > Size)
		return;
	const uint16_t PackageEcmPacketID = FindEcmPacketID(pData + Pos, DescriptorsLength);
	Pos += DescriptorsLength;
	if (Pos >= Size)
		return;
	const int NumberOfAssets = pData[Pos++];

	ServiceInfo Service;
	Service.EcmPacketID = PackageEcmPacketID;
	if (PackageEcmPacketID != PACKET_ID_INVALID)
		Service.EcmPacketIDList.push_back(PackageEcmPacketID);

	for (int i = 0; i < NumberOfAssets; i++) {
		// identifier_type (8) + asset_id_scheme (32) + asset_id_length (8)
		if (Pos + 6 > Size)
			return;
		Pos += 5;
		const size_t AssetIDLength = pData[Pos++];
		Pos += AssetIDLength;
		// asset_type (32) + reserved / asset_clock_relation_flag (8) + location_count (8)
		if (Pos + 6 > Size)
			return;
		Pos += 5;
		const int LocationCount = pData[Pos++];
		uint16_t PacketID = PACKET_ID_INVALID;

		for (int j = 0; j < LocationCount; j++) {
			// MMT_general_location_info (ARIB STD-B60 表 7-12)
			if (Pos >= Size)
				return;
			const uint8_t LocationType = pData[Pos++];
			size_t LocationLength;
			switch (LocationType) {
			case 0x00:
				LocationLength = 2;
				if (Pos + 2 <= Size && PacketID == PACKET_ID_INVALID)
					PacketID = Load16(pData + Pos);
				break;
			case 0x01:
				LocationLength = 12;
				if (Pos + 12 <= Size && PacketID == PACKET_ID_INVALID)
					PacketID = Load16(pData + Pos + 10);
				break;
			case 0x02:
				LocationLength = 36;
				if (Pos + 36 <= Size && PacketID == PACKET_ID_INVALID)
					PacketID = Load16(pData + Pos + 34);
				break;
			case 0x03:
				LocationLength = 6;
				break;
			case 0x04:
				LocationLength = 36;
				break;
			case 0x05:
				if (Pos >= Size)
					return;
				LocationLength = 1 + pData[Pos];
				break;
			default:
				return;
			}
			Pos += LocationLength;
		}

		if (Pos + 2 > Size)
			return;
		const size_t AssetDescriptorsLength = Load16(pData + Pos);
		Pos += 2;
		if (Pos + AssetDescriptorsLength > Size)
			return;

		if (PacketID != PACKET_ID_INVALID) {
			// アセットのアクセス制御記述子はパッケージのものより優先される
			uint16_t EcmPacketID = FindEcmPacketID(pData + Pos, AssetDescriptorsLength);
			if (EcmPacketID == PACKET_ID_INVALID)
				EcmPacketID = PackageEcmPacketID;
			AssetInfo &Asset = m_AssetMap[PacketID];
			Asset.ServiceID = ServiceID;
			Asset.EcmPacketID = EcmPacketID;
			if (EcmPacketID != PACKET_ID_INVALID
					&& std::find(Service.EcmPacketIDList.begin(), Service.EcmPacketIDList.end(), EcmPacketID)
						== Service.EcmPacketIDList.end()) {
				Service.EcmPacketIDList.push_back(EcmPacketID);
				if (Service.EcmPacketID == PACKET_ID_INVALID)
					Service.EcmPacketID = EcmPacketID;
			}
		}

		Pos += AssetDescriptorsLength;
	}

	std::lock_guard<std::mutex> Lock(m_ServiceLock);
	m_ServiceMap[ServiceID] = std::move(Service);
}


void CTlvDescrambler::ProcessSection(uint16_t PacketID, const uint8_t *pData, size_t Size)
{
	const uint8_t TableID = pData[0];
	if (TableID != TABLE_ID_ECM_0 && TableID != TABLE_ID_ECM_1)
		return;
	// ヘッダ 8 バイト + CRC 32
	if (Size < 8 + 4 || (pData[1] & 0x80) == 0 || CalcCRC32(pData, Size) != 0)
		return;

	m_LastEcmPacketID = PacketID;

	if (m_fDescramble && m_KeyManager.IsCardOpen() && IsTargetEcm(PacketID))
		m_KeyManager.OnECM(CAcasKeyManager::EcmType::TLV, PacketID, pData + 8, Size - 8 - 4);
}


bool CTlvDescrambler::IsTargetEcm(uint16_t EcmPacketID) const
{
	const uint16_t TargetServiceID = m_TargetServiceID;
	if (TargetServiceID == 0)
		return true;

	std::lock_guard<std::mutex> Lock(m_ServiceLock);

	auto it = m_ServiceMap.find(TargetServiceID);
	if (it == m_ServiceMap.end())
		return true;

	return std::find(it->second.EcmPacketIDList.begin(), it->second.EcmPacketIDList.end(), EcmPacketID)
		!= it->second.EcmPacketIDList.end();
}

}
