#ifndef ACAS_PROCESSOR_H
#define ACAS_PROCESSOR_H


struct ACasProcessorStatistics
{
	ULONGLONG InputPacketCount;
	ULONGLONG DescrambledPacketCount;
	ULONGLONG ScramblePacketCount;
	ULONGLONG EcmCount;
	ULONGLONG EcmSuccessCount;
	ULONGLONG EcmFailureCount;
};

MIDL_INTERFACE("3B2BBF95-6D77-4CFB-956E-63EC8C143E44") IACasProcessor : public IUnknown
{
	STDMETHOD(SetSpecificServiceDecoding)(BOOL fSpecificService) = 0;
	STDMETHOD(GetSpecificServiceDecoding)(BOOL *pfSpecificService) = 0;
	STDMETHOD(GetCardReaderName)(BSTR *pName) = 0;
	STDMETHOD(GetInstructionName)(int Instruction, BSTR *pName) = 0;
	STDMETHOD(GetAvailableInstructions)(UINT *pAvailableInstructions) = 0;
	STDMETHOD(SetInstruction)(int Instruction) = 0;
	STDMETHOD(GetInstruction)(int *pInstruction) = 0;
	STDMETHOD(BenchmarkTest)(int Instruction, DWORD Round, DWORD *pTime) = 0;
	STDMETHOD(GetStatistics)(ACasProcessorStatistics *pStatistics) = 0;
};


#endif
