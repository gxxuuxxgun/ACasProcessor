#include "stdafx.h"
#include "StreamDescrambler.h"
#include "StreamUtil.h"


namespace B61
{

namespace
{

constexpr uint8_t TLV_SYNC_BYTE = 0x7F;
constexpr uint8_t TS_SYNC_BYTE = 0x47;
constexpr size_t TS_PACKET_SIZE = CTsDescrambler::PACKET_SIZE;

// ARIB STD-B32 第3部 表 3-2 (TLV のパケット種別)
inline bool IsValidTLVPacketType(uint8_t Type)
{
	return (Type >= 0x01 && Type <= 0x03) || Type == 0xFE || Type == 0xFF;
}

}




CStreamDescrambler::CStreamDescrambler(CAcasKeyManager &KeyManager)
	: m_Tlv(KeyManager)
	, m_Ts(KeyManager)
	, m_SyncState(SyncState::None)
	, m_fLastSyncTS(false)
	, m_fDescramble(true)
	, m_TargetServiceID(0)
{
}


void CStreamDescrambler::Reset()
{
	m_Carry.clear();
	m_SyncState = SyncState::None;
	m_Tlv.Reset();
	m_Ts.Reset();
}


void CStreamDescrambler::Process(const uint8_t *pData, size_t Size, const uint8_t **ppOutData, size_t *pOutSize)
{
	m_Buffer.clear();
	m_Buffer.insert(m_Buffer.end(), m_Carry.begin(), m_Carry.end());
	m_Buffer.insert(m_Buffer.end(), pData, pData + Size);
	m_Carry.clear();

	uint8_t *p = m_Buffer.data();
	const size_t BufferSize = m_Buffer.size();
	size_t Pos = 0;

	while (Pos < BufferSize) {
		if (m_SyncState == SyncState::TLV) {
			if (BufferSize - Pos < 4)
				break;
			if (p[Pos] == TLV_SYNC_BYTE && IsValidTLVPacketType(p[Pos + 1])) {
				const size_t PacketSize = 4 + Load16(p + Pos + 2);
				if (Pos + PacketSize > BufferSize)
					break;
				m_Tlv.ProcessPacket(p + Pos, PacketSize);
				Pos += PacketSize;
				continue;
			}
			m_SyncState = SyncState::None;
		} else if (m_SyncState == SyncState::TS) {
			if (p[Pos] == TS_SYNC_BYTE) {
				if (Pos + TS_PACKET_SIZE > BufferSize)
					break;
				m_Ts.ProcessPacket(p + Pos);
				Pos += TS_PACKET_SIZE;
				continue;
			}
			m_SyncState = SyncState::None;
		}

		// TLV は長さが次のパケットの先頭を指す位置、TS は 188 バイト間隔で 4 個並ぶ同期バイトで同期を取り直す。
		// 判定に足りなければ次の入力を待ち、同期が取れるまでのバイト列は変更せずに出力する
		SyncState Found = SyncState::None;
		size_t i = Pos;
		for (; i < BufferSize; i++) {
			if (p[i] == TS_SYNC_BYTE) {
				if (i + TS_PACKET_SIZE * 3 >= BufferSize)
					break;
				if (p[i + TS_PACKET_SIZE] == TS_SYNC_BYTE
						&& p[i + TS_PACKET_SIZE * 2] == TS_SYNC_BYTE
						&& p[i + TS_PACKET_SIZE * 3] == TS_SYNC_BYTE) {
					Found = SyncState::TS;
					break;
				}
				continue;
			}
			if (p[i] != TLV_SYNC_BYTE)
				continue;
			if (i + 4 > BufferSize)
				break;
			if (!IsValidTLVPacketType(p[i + 1]))
				continue;
			const size_t Next = i + 4 + Load16(p + i + 2);
			if (Next + 2 > BufferSize)
				break;
			if (p[Next] == TLV_SYNC_BYTE && IsValidTLVPacketType(p[Next + 1])) {
				Found = SyncState::TLV;
				break;
			}
		}

		Pos = i;
		if (Found == SyncState::None)
			break;
		m_SyncState = Found;
		m_fLastSyncTS = Found == SyncState::TS;
	}

	if (Pos < BufferSize)
		m_Carry.assign(p + Pos, p + BufferSize);

	*ppOutData = p;
	*pOutSize = Pos;
}


void CStreamDescrambler::EnableDescramble(bool fEnable)
{
	m_fDescramble = fEnable;
	m_Tlv.EnableDescramble(fEnable);
	m_Ts.EnableDescramble(fEnable);
}


void CStreamDescrambler::SetTargetServiceID(uint16_t ServiceID)
{
	m_TargetServiceID = ServiceID;
	m_Tlv.SetTargetServiceID(ServiceID);
	m_Ts.SetTargetServiceID(ServiceID);
}


uint16_t CStreamDescrambler::GetEcmIDByServiceID(uint16_t ServiceID) const
{
	if (m_fLastSyncTS)
		return m_Ts.GetEcmPIDByServiceID(ServiceID);
	return m_Tlv.GetEcmPacketIDByServiceID(ServiceID);
}


uint64_t CStreamDescrambler::GetInputPacketCount() const
{
	return m_Tlv.GetInputPacketCount() + m_Ts.GetInputPacketCount();
}


uint64_t CStreamDescrambler::GetScramblePacketCount() const
{
	return m_Tlv.GetScramblePacketCount() + m_Ts.GetScramblePacketCount();
}


void CStreamDescrambler::ResetScramblePacketCount()
{
	m_Tlv.ResetScramblePacketCount();
	m_Ts.ResetScramblePacketCount();
}


uint64_t CStreamDescrambler::GetDescrambledPacketCount() const
{
	return m_Tlv.GetDescrambledPacketCount() + m_Ts.GetDescrambledPacketCount();
}

}
