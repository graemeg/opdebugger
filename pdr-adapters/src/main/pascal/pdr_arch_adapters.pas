{
  PDR Debugger - Architecture Adapters

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  What the registers and the stack mean on each instruction set pdr knows:
  x86-64, i386, AArch64 and 32-bit ARM.  One base class does the work from a
  few facts about each architecture (pointer size, which registers hold the
  frame pointer, link register, result and arguments); the subclasses state
  those facts and add the little that differs in kind.

  Nothing here depends on the CPU pdr is built for: every adapter compiles
  everywhere, and CreateArchAdapter picks one from the debuggee's
  architecture, as the OS adapter reports it.
}
unit pdr_arch_adapters;

interface

uses
  SysUtils, pdr_ports;

type
  TArchAdapterBase = class(TObject, IArchAdapter)
  protected
    FProcessController: IProcessController;
    FArch: TCpuArch;
    FPtrSize: Int;
    { indexes into TRegisters.R; FLinkReg is -1 where calls push the return
      address instead }
    FFrameReg: Int;
    FLinkReg: Int;
    FResultReg: Int;
    FArgRegs: array of Int;
    FEntryStepLimit: Int;
    { read an FPtrSize-byte word, zero-extended }
    function ReadWordAt(AAddress: UInt64; out AValue: UInt64): Boolean;
    function Truncated(AValue: UInt64): UInt64;
    function RegLine(const AName1: String; AValue1: UInt64;
      const AName2: String; AValue2: UInt64): String;
  public
    constructor Create(AProcessController: IProcessController);
    function GetArch(): TCpuArch;
    function GetPointerSize(): Byte;
    function GetWordSize(): Byte;
    function ReadPointer(Address: UInt64; out Ptr: UInt64): Boolean;
    function GetDefaultCallingConvention(): TCallingConvention;
    function GetFramePointer(const Regs: TRegisters): UInt64;
    function GetArgument(const Regs: TRegisters; N: Int; out Value: UInt64): Boolean;
    function GetReturnAddress(const Regs: TRegisters; AtEntry: Boolean;
      out Addr: UInt64): Boolean;
    function GetCallerAtEntry(const Regs: TRegisters; AStep: Int;
      var AStackPtr: UInt64; out RetAddr: UInt64): Boolean;
    function GetEntryStepLimit(): Int;
    function PopFrame(var Regs: TRegisters; AValue: Int64;
      AHasValue: Boolean): Boolean;
    function IsCallInto(const ABefore, AAfter: TRegisters;
      out AReturnAddr, AReturnSP: UInt64): Boolean;
    function FormatRegisters(const Regs: TRegisters): TStringArray; virtual; abstract;
  end;

  { x86-64: System V arguments in RDI, RSI, RDX, RCX, R8, R9 }
  TArchX86_64Adapter = class(TArchAdapterBase)
  public
    constructor Create(AProcessController: IProcessController);
    function FormatRegisters(const Regs: TRegisters): TStringArray; override;
  end;

  { i386: cdecl, every argument on the stack }
  TArchX86Adapter = class(TArchAdapterBase)
  public
    constructor Create(AProcessController: IProcessController);
    function FormatRegisters(const Regs: TRegisters): TStringArray; override;
  end;

  { AArch64: AAPCS64 arguments in X0-X7, X29 frame pointer, X30 link }
  TArchAArch64Adapter = class(TArchAdapterBase)
  public
    constructor Create(AProcessController: IProcessController);
    function FormatRegisters(const Regs: TRegisters): TStringArray; override;
  end;

  { 32-bit ARM: AAPCS arguments in R0-R3, R11 frame pointer, R14 link }
  TArchARMAdapter = class(TArchAdapterBase)
  public
    constructor Create(AProcessController: IProcessController);
    function FormatRegisters(const Regs: TRegisters): TStringArray; override;
  end;

{ The adapter for AArch }
function CreateArchAdapter(AArch: TCpuArch;
  AProcessController: IProcessController): IArchAdapter;

implementation

function CreateArchAdapter(AArch: TCpuArch;
  AProcessController: IProcessController): IArchAdapter;
begin
  case AArch of
    caX86_64: Result := TArchX86_64Adapter.Create(AProcessController);
    caI386: Result := TArchX86Adapter.Create(AProcessController);
    caAArch64: Result := TArchAArch64Adapter.Create(AProcessController);
  else
    Result := TArchARMAdapter.Create(AProcessController);
  end;
end;

{ TArchAdapterBase }

constructor TArchAdapterBase.Create(AProcessController: IProcessController);
begin
  inherited Create();
  FProcessController := AProcessController;
  FLinkReg := -1;
end;

function TArchAdapterBase.ReadWordAt(AAddress: UInt64; out AValue: UInt64): Boolean;
begin
  AValue := 0;
  Result := FProcessController.ReadMemory(AAddress, UInt32(FPtrSize), @AValue);
end;

function TArchAdapterBase.Truncated(AValue: UInt64): UInt64;
begin
  if FPtrSize = 4 then
    Result := AValue and $FFFFFFFF
  else
    Result := AValue;
end;

function TArchAdapterBase.RegLine(const AName1: String; AValue1: UInt64;
  const AName2: String; AValue2: UInt64): String;
begin
  Result := '  ' + AName1 + ' = 0x' + IntToHex(AValue1, FPtrSize * 2);
  if AName2 <> '' then
    Result := Result + '    ' + AName2 + ' = 0x' + IntToHex(AValue2, FPtrSize * 2);
end;

function TArchAdapterBase.GetArch(): TCpuArch;
begin
  Result := FArch;
end;

function TArchAdapterBase.GetPointerSize(): Byte;
begin
  Result := Byte(FPtrSize);
end;

function TArchAdapterBase.GetWordSize(): Byte;
begin
  Result := Byte(FPtrSize);
end;

function TArchAdapterBase.ReadPointer(Address: UInt64; out Ptr: UInt64): Boolean;
begin
  Result := ReadWordAt(Address, Ptr);
  if not Result then
    WriteLn(StdErr, '[ERROR] Failed to read pointer from address $',
      IntToHex(Address, FPtrSize * 2));
end;

function TArchAdapterBase.GetDefaultCallingConvention(): TCallingConvention;
begin
  Result := ccRegister;
end;

function TArchAdapterBase.GetFramePointer(const Regs: TRegisters): UInt64;
begin
  Result := Regs.R[FFrameReg];
end;

function TArchAdapterBase.GetArgument(const Regs: TRegisters; N: Int;
  out Value: UInt64): Boolean;
var
  Slot: Int;
begin
  Value := 0;
  if N < 0 then
    Exit(False);
  if N < Length(FArgRegs) then
  begin
    Value := Regs.R[FArgRegs[N]];
    Exit(True);
  end;
  { the rest are on the stack: at the entry the first sits at SP, or just
    above the return address where the call pushed one }
  Slot := N - Length(FArgRegs);
  if FLinkReg < 0 then
    Inc(Slot);
  Result := ReadWordAt(Regs.SP + UInt64(Slot * FPtrSize), Value);
end;

function TArchAdapterBase.GetReturnAddress(const Regs: TRegisters;
  AtEntry: Boolean; out Addr: UInt64): Boolean;
begin
  Addr := 0;
  if not AtEntry then
    Result := ReadWordAt(Regs.R[FFrameReg] + UInt64(FPtrSize), Addr)
  else if FLinkReg >= 0 then
  begin
    Addr := Regs.R[FLinkReg];
    Result := True;
  end
  else
    Result := ReadWordAt(Regs.SP, Addr);
end;

function TArchAdapterBase.GetCallerAtEntry(const Regs: TRegisters; AStep: Int;
  var AStackPtr: UInt64; out RetAddr: UInt64): Boolean;
begin
  RetAddr := 0;
  if FLinkReg >= 0 then
  begin
    RetAddr := Regs.R[FLinkReg];
    Exit(True);
  end;
  { each step pushed one word, the frame pointer, above the return address }
  AStackPtr := AStackPtr + UInt64(FPtrSize * AStep);
  Result := ReadWordAt(AStackPtr, RetAddr);
  AStackPtr := AStackPtr + UInt64(FPtrSize);
end;

function TArchAdapterBase.GetEntryStepLimit(): Int;
begin
  Result := FEntryStepLimit;
end;

function TArchAdapterBase.PopFrame(var Regs: TRegisters; AValue: Int64;
  AHasValue: Boolean): Boolean;
var
  FP, SavedFP, RetAddr: UInt64;
begin
  { the frame record is the same shape everywhere: [FP] the caller's frame
    pointer, [FP + word] the return address }
  Result := False;
  FP := Regs.R[FFrameReg];
  if not ReadWordAt(FP, SavedFP) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to read the saved frame pointer from the stack');
    Exit;
  end;
  if not ReadWordAt(FP + UInt64(FPtrSize), RetAddr) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to read return address from stack');
    Exit;
  end;
  Regs.SP := FP + UInt64(2 * FPtrSize);
  Regs.R[FFrameReg] := SavedFP;
  if FLinkReg >= 0 then
    Regs.R[FLinkReg] := RetAddr;
  Regs.PC := RetAddr;
  if AHasValue then
    Regs.R[FResultReg] := Truncated(UInt64(AValue));
  Result := True;
end;

function TArchAdapterBase.IsCallInto(const ABefore, AAfter: TRegisters;
  out AReturnAddr, AReturnSP: UInt64): Boolean;
var
  Ret: UInt64;
begin
  Result := False;
  AReturnAddr := 0;
  AReturnSP := 0;
  if FLinkReg >= 0 then
  begin
    { bl/blr put the address after the call in the link register; a ret or
      a branch leaves PC there (ret) or the link register untouched }
    if (AAfter.R[FLinkReg] = ABefore.PC + 4) and (AAfter.PC <> ABefore.PC + 4) then
    begin
      AReturnAddr := AAfter.R[FLinkReg];
      AReturnSP := AAfter.SP;
      Result := True;
    end;
  end
  { a call pushes the return address, just past the call instruction }
  else if (AAfter.SP = ABefore.SP - UInt64(FPtrSize)) and
     ReadWordAt(AAfter.SP, Ret) and
     (Ret > ABefore.PC) and (Ret <= ABefore.PC + 15) then
  begin
    AReturnAddr := Ret;
    AReturnSP := AAfter.SP + UInt64(FPtrSize);
    Result := True;
  end;
end;

{ TArchX86_64Adapter }

constructor TArchX86_64Adapter.Create(AProcessController: IProcessController);
begin
  inherited Create(AProcessController);
  FArch := caX86_64;
  FPtrSize := 8;
  FFrameReg := X86_RBP;
  FResultReg := X86_RAX;
  FArgRegs := [X86_RDI, X86_RSI, X86_RDX, X86_RCX, X86_R8, X86_R9];
  { Blaise begins every routine with pushq %rbp }
  FEntryStepLimit := 1;
end;

function TArchX86_64Adapter.FormatRegisters(const Regs: TRegisters): TStringArray;
begin
  Result := [
    RegLine('RAX', Regs.R[X86_RAX], 'RBX', Regs.R[X86_RBX]),
    RegLine('RCX', Regs.R[X86_RCX], 'RDX', Regs.R[X86_RDX]),
    RegLine('RSI', Regs.R[X86_RSI], 'RDI', Regs.R[X86_RDI]),
    RegLine('RBP', Regs.R[X86_RBP], 'RSP', Regs.SP),
    RegLine('R8 ', Regs.R[X86_R8], 'R9 ', Regs.R[X86_R9]),
    RegLine('R10', Regs.R[X86_R10], 'R11', Regs.R[X86_R11]),
    RegLine('R12', Regs.R[X86_R12], 'R13', Regs.R[X86_R13]),
    RegLine('R14', Regs.R[X86_R14], 'R15', Regs.R[X86_R15]),
    RegLine('RIP', Regs.PC, 'RFLAGS', Regs.Flags)];
end;

{ TArchX86Adapter }

constructor TArchX86Adapter.Create(AProcessController: IProcessController);
begin
  inherited Create(AProcessController);
  FArch := caI386;
  FPtrSize := 4;
  FFrameReg := I386_EBP;
  FResultReg := I386_EAX;
  FEntryStepLimit := 1;
end;

function TArchX86Adapter.FormatRegisters(const Regs: TRegisters): TStringArray;
begin
  Result := [
    RegLine('EAX', Regs.R[I386_EAX], 'EBX', Regs.R[I386_EBX]),
    RegLine('ECX', Regs.R[I386_ECX], 'EDX', Regs.R[I386_EDX]),
    RegLine('ESI', Regs.R[I386_ESI], 'EDI', Regs.R[I386_EDI]),
    RegLine('EBP', Regs.R[I386_EBP], 'ESP', Regs.SP),
    RegLine('EIP', Regs.PC, 'EFLAGS', Regs.Flags)];
end;

{ TArchAArch64Adapter }

constructor TArchAArch64Adapter.Create(AProcessController: IProcessController);
begin
  inherited Create(AProcessController);
  FArch := caAArch64;
  FPtrSize := 8;
  FFrameReg := A64_FP;
  FLinkReg := A64_LR;
  FResultReg := 0;
  FArgRegs := [0, 1, 2, 3, 4, 5, 6, 7];
end;

function TArchAArch64Adapter.FormatRegisters(const Regs: TRegisters): TStringArray;
var
  I: Int;

  function XName(N: Int): String;
  begin
    Result := 'X' + IntToStr(N);
    if N < 10 then
      Result := Result + ' ';
  end;

begin
  SetLength(Result, 0);
  for I := 0 to 14 do
    Result := Result + [RegLine(XName(I), Regs.R[I], XName(I + 15), Regs.R[I + 15])];
  Result := Result + [
    RegLine('FP ', Regs.R[A64_FP], 'LR ', Regs.R[A64_LR]),
    RegLine('SP ', Regs.SP, 'PC ', Regs.PC),
    '  CPSR = 0x' + IntToHex(Regs.Flags, 8)];
end;

{ TArchARMAdapter }

constructor TArchARMAdapter.Create(AProcessController: IProcessController);
begin
  inherited Create(AProcessController);
  FArch := caARM;
  FPtrSize := 4;
  FFrameReg := 11;
  FLinkReg := 14;
  FResultReg := 0;
  FArgRegs := [0, 1, 2, 3];
end;

function TArchARMAdapter.FormatRegisters(const Regs: TRegisters): TStringArray;
var
  I: Int;
begin
  SetLength(Result, 0);
  for I := 0 to 5 do
    Result := Result + [RegLine('R' + IntToStr(I) + ' ', Regs.R[I],
      'R' + IntToStr(I + 6) + ' ', Regs.R[I + 6])];
  Result := Result + [
    RegLine('R12', Regs.R[12], 'LR ', Regs.R[14]),
    RegLine('SP ', Regs.SP, 'PC ', Regs.PC),
    '  CPSR = 0x' + IntToHex(Regs.Flags, 8)];
end;

end.
