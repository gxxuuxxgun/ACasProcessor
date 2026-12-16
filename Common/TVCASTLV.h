#ifndef TVCAS_TLV_H
#define TVCAS_TLV_H


namespace TVCAS
{

	// TVCAS::ModuleInfo::Flags
	// ICasManager::ProcessStream() でサイズ不定の TLV ストリームを処理するモジュール。
	// ICasManager::ProcessPacket() (188 バイトの TS パケット) には対応しない。
	enum : DWORD {
		MODULE_FLAG_TLV_STREAM = 0x00010000UL
	};

}


#endif
