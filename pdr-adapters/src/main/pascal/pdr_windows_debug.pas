{
  PDR Debugger - Windows Debug API Adapter

  Copyright (c) 2025-2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Process control on Windows x86-64 through the Win32 debugging API:
  CreateProcessW with DEBUG_ONLY_THIS_PROCESS, WaitForDebugEvent and
  ContinueDebugEvent, Read/WriteProcessMemory and Get/SetThreadContext.

  Stops follow a pending-event model.  Windows freezes every thread of the
  debuggee while a debug event is outstanding, so a stop is reported by NOT
  continuing its event: the engine inspects the frozen process, and Resume
  or Step continue the event.  That gives the all-stop behaviour the ptrace
  adapters build by hand.

  A breakpoint is reported AT its address, with the instruction not yet run,
  and stepped over only when the program resumes, as on the other
  platforms.  A single step runs one thread with the others suspended.

  Blaise uses the System V convention internally on every target, Windows
  included, so an injected call passes Self in RDI as on Linux.

  A launched program gets pdr's standard handles, passed explicitly as a
  POSIX child inherits fds 0 to 2, or the null device when RedirectChildIO
  is set.

  Watchpoints use DR0-DR3 and DR7.  The x64 emulator of Windows on Arm
  accepts SetThreadContext but keeps no debug registers, so there a
  watchpoint is refused with a message rather than never firing.

  CONTEXT, DEBUG_EVENT and the other Win32 structures are reached by byte
  offset into buffers, with the x64 offsets from winnt.h and minwinbase.h;
  CONTEXT must be 16-byte aligned, which a buffer guarantees.
}
unit pdr_windows_debug;

interface

{$IFDEF WINDOWS}

uses
  SysUtils, StrUtils, pdr_ports, pdr_binary;

type
  TBreakpointInfo = record
    Address: UInt64;
    OriginalData: Byte;
    Active: Boolean;
  end;

  TWatchSlotInfo = record
    Address: UInt64;
    LenCode: UInt64;
    CondCode: UInt64;
    Active: Boolean;
  end;

  { Why WaitStop returned }
  TWinStopKind = (wskBreakpoint, wskStep, wskWatchpoint, wskException,
    wskInterrupt, wskInitial, wskSentinel, wskExited, wskError);

  TWindowsDebugAdapter = class(TObject, IProcessController)
  private
    FProcess: Pointer;
    FProcessId: UInt32;
    FAttached: Boolean;
    FImageLoadAddr: UInt64;
    FThreadIds: array of UInt32;
    FThreadHandles: array of Pointer;
    FThreadTebs: array of UInt64;
    FMainTid: UInt32;
    { The thread whose stop is reported, and the event left pending }
    FCurrentTid: UInt32;
    FPendingTid: UInt32;
    FHavePending: Boolean;
    FPendingStatus: UInt32;
    FInitialSeen: Boolean;
    FSentinelAddr: UInt64;
    FBreakpoints: array of TBreakpointInfo;
    FLastBreakpointAddr: UInt64;
    FLastBreakpointRBP: UInt64;
    FCommandLineArgs: array of String;
    FWatchSlots: array[0..3] of TWatchSlotInfo;
    FLastFiredWatchpoint: Int;
    FRedirectChildIO: Boolean;
    FCtxMem: Pointer;
    FCtx: Pointer;
    FEvent: Pointer;

    function ThreadIndex(ATid: UInt32): Int;
    function ThreadHandle(ATid: UInt32): Pointer;
    procedure AddThread(ATid: UInt32; AHandle: Pointer; ATeb: UInt64);
    procedure RemoveThread(ATid: UInt32);
    procedure SuspendOthers(ATid: UInt32);
    procedure ResumeOthers(ATid: UInt32);
    function LoadContext(ATid: UInt32; AFlags: UInt32): Boolean;
    function StoreContext(ATid: UInt32): Boolean;
    function SetThreadPC(ATid: UInt32; APC: UInt64): Boolean;
    function SetTrapFlag(ATid: UInt32; AOn: Boolean): Boolean;
    procedure ApplyWatchpoints(ATid: UInt32);
    function DebugRegistersTook(ATid: UInt32; ASlot: Int): Boolean;
    procedure RecordStopAt(ATid: UInt32; AAddr: UInt64);
    procedure ContinuePending();
    procedure Forget();
    function WaitStop(AStepTid: UInt32): TWinStopKind;
    function FindBreakpoint(Address: UInt64): Int;
    function StepOverBreakpointAtPC(out Stepped: Boolean;
      out Kind: TWinStopKind): Boolean;
    function SingleStep(ATid: UInt32): TWinStopKind;
    function ReadCodeByte(Address: UInt64; out Value: Byte): Boolean;
    function WriteCodeByte(Address: UInt64; Value: Byte): Boolean;
  public
    constructor Create;
    destructor Destroy; override;

    function Launch(const BinaryPath: String): Boolean;
    function Attach(PID: Int): Boolean;
    function Detach: Boolean;
    function Resume: Boolean;
    function Step: Boolean;
    function ReadMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;
    function WriteMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;
    function GetCpuArch(): TCpuArch;
    function KillProcess(): Boolean;
    function GetRegisters(out Regs: TRegisters): Boolean;
    function SetRegisters(const Regs: TRegisters): Boolean;
    function SetBreakpoint(Address: UInt64): Boolean;
    function RemoveBreakpoint(Address: UInt64): Boolean;
    function GetCurrentAddress: UInt64;
    function GetFrameBasePointer: UInt64;
    function GetLastBreakpointAddress: UInt64;
    function GetLastBreakpointRBP: UInt64;
    function SetCommandLineArgs(const Args: array of String): Boolean;
    function SetWatchpoint(Address: UInt64; Size: Byte;
      WatchType: TWatchpointType): Int;
    function ClearWatchpoint(Slot: Int): Boolean;
    function GetFiredWatchpoint: Int;
    function InjectCall(MethodAddr, SelfPtr: UInt64;
      ManagedReturn: Boolean; out RetValue: UInt64): Boolean;
    function SendInterrupt: Boolean;
    function GetLoadBase(const BinaryPath: String): UInt64;
    function GetTLSBase: UInt64;

    property IsAttached: Boolean read FAttached;
    property RedirectChildIO: Boolean read FRedirectChildIO write FRedirectChildIO;
  end;

{$ENDIF}

implementation

{$IFDEF WINDOWS}

const
  { Debug event codes }
  EXCEPTION_DEBUG_EVENT = 1;
  CREATE_THREAD_DEBUG_EVENT = 2;
  CREATE_PROCESS_DEBUG_EVENT = 3;
  EXIT_THREAD_DEBUG_EVENT = 4;
  EXIT_PROCESS_DEBUG_EVENT = 5;
  LOAD_DLL_DEBUG_EVENT = 6;

  { Exception codes }
  STATUS_BREAKPOINT = UInt32($80000003);
  STATUS_SINGLE_STEP = UInt32($80000004);
  STATUS_WX86_BREAKPOINT = UInt32($4000001F);
  STATUS_WX86_SINGLE_STEP = UInt32($4000001E);
  STATUS_ACCESS_VIOLATION = UInt32($C0000005);
  STATUS_IN_PAGE_ERROR = UInt32($C0000006);
  STATUS_ILLEGAL_INSTRUCTION = UInt32($C000001D);
  STATUS_ARRAY_BOUNDS_EXCEEDED = UInt32($C000008C);
  STATUS_FLOAT_FIRST = UInt32($C000008D);
  STATUS_FLOAT_LAST = UInt32($C0000093);
  STATUS_INTEGER_DIVIDE_BY_ZERO = UInt32($C0000094);
  STATUS_INTEGER_OVERFLOW = UInt32($C0000095);
  STATUS_PRIVILEGED_INSTRUCTION = UInt32($C0000096);
  STATUS_STACK_OVERFLOW = UInt32($C00000FD);

  DBG_CONTINUE = UInt32($00010002);
  DBG_EXCEPTION_NOT_HANDLED = UInt32($80010001);

  INFINITE = UInt32($FFFFFFFF);

  { CreateProcess flags }
  DEBUG_ONLY_THIS_PROCESS = $00000002;
  CREATE_NEW_PROCESS_GROUP = $00000200;
  STARTF_USESTDHANDLES = $00000100;

  PROCESS_ALL_ACCESS = $001FFFFF;
  GENERIC_READ = UInt32($80000000);
  STD_INPUT_HANDLE = UInt32(-10);
  STD_OUTPUT_HANDLE = UInt32(-11);
  STD_ERROR_HANDLE = UInt32(-12);
  DUPLICATE_SAME_ACCESS = 2;
  GENERIC_WRITE = $40000000;
  FILE_SHARE_READ = 1;
  FILE_SHARE_WRITE = 2;
  OPEN_EXISTING = 3;

  { CONTEXT flags (AMD64) }
  CONTEXT_AMD64 = $00100000;
  CONTEXT_CONTROL = CONTEXT_AMD64 or $1;
  CONTEXT_INTEGER = CONTEXT_AMD64 or $2;
  CONTEXT_DEBUG_REGISTERS = CONTEXT_AMD64 or $10;
  CONTEXT_FULL = CONTEXT_AMD64 or $1 or $2 or $8;

  { CONTEXT field offsets (AMD64, winnt.h) }
  CTX_SIZE = 1232;
  CTX_FLAGS = 48;
  CTX_EFLAGS = 68;
  CTX_DR0 = 72;
  CTX_DR6 = 104;
  CTX_DR7 = 112;
  CTX_RAX = 120;
  CTX_RCX = 128;
  CTX_RDX = 136;
  CTX_RBX = 144;
  CTX_RSP = 152;
  CTX_RBP = 160;
  CTX_RSI = 168;
  CTX_RDI = 176;
  CTX_R8 = 184;
  CTX_RIP = 248;

  { DEBUG_EVENT: the union starts at 16 and the whole is 176 bytes }
  EV_SIZE = 176;
  EV_CODE = 0;
  EV_TID = 8;
  EV_U = 16;
  { EXCEPTION_DEBUG_INFO within the union }
  EX_CODE = 0;
  EX_ADDRESS = 16;
  EX_FIRST_CHANCE = 152;

  { TEB.ThreadLocalStoragePointer }
  TEB_TLS_POINTER = $58;

  TRAP_FLAG = $100;
  INT3_OPCODE = $CC;

function W32CreateProcessW(AApp, ACmd: Pointer; AProcAttr, AThreadAttr: Pointer;
  AInherit: Int32; AFlags: UInt32; AEnv, ACurDir: Pointer;
  AStartup, AProcInfo: Pointer): Int32; external 'kernel32' name 'CreateProcessW';
function W32WaitForDebugEvent(AEvent: Pointer; AMilliseconds: UInt32): Int32;
  external 'kernel32' name 'WaitForDebugEvent';
function W32ContinueDebugEvent(APid, ATid, AStatus: UInt32): Int32;
  external 'kernel32' name 'ContinueDebugEvent';
function W32DebugActiveProcess(APid: UInt32): Int32;
  external 'kernel32' name 'DebugActiveProcess';
function W32DebugActiveProcessStop(APid: UInt32): Int32;
  external 'kernel32' name 'DebugActiveProcessStop';
function W32DebugBreakProcess(AProcess: Pointer): Int32;
  external 'kernel32' name 'DebugBreakProcess';
function W32OpenProcess(AAccess: UInt32; AInherit: Int32; APid: UInt32): Pointer;
  external 'kernel32' name 'OpenProcess';
function W32TerminateProcess(AProcess: Pointer; ACode: UInt32): Int32;
  external 'kernel32' name 'TerminateProcess';
function W32ReadProcessMemory(AProcess: Pointer; AAddress: Pointer;
  ABuffer: Pointer; ASize: UInt64; ARead: Pointer): Int32;
  external 'kernel32' name 'ReadProcessMemory';
function W32WriteProcessMemory(AProcess: Pointer; AAddress: Pointer;
  ABuffer: Pointer; ASize: UInt64; AWritten: Pointer): Int32;
  external 'kernel32' name 'WriteProcessMemory';
function W32FlushInstructionCache(AProcess: Pointer; AAddress: Pointer;
  ASize: UInt64): Int32; external 'kernel32' name 'FlushInstructionCache';
function W32GetThreadContext(AThread: Pointer; AContext: Pointer): Int32;
  external 'kernel32' name 'GetThreadContext';
function W32SetThreadContext(AThread: Pointer; AContext: Pointer): Int32;
  external 'kernel32' name 'SetThreadContext';
function W32SuspendThread(AThread: Pointer): UInt32;
  external 'kernel32' name 'SuspendThread';
function W32ResumeThread(AThread: Pointer): UInt32;
  external 'kernel32' name 'ResumeThread';
function W32CloseHandle(AHandle: Pointer): Int32;
  external 'kernel32' name 'CloseHandle';
function W32GetLastError(): UInt32; external 'kernel32' name 'GetLastError';
function W32MultiByteToWideChar(ACodePage, AFlags: UInt32; AMulti: Pointer;
  AMultiLen: Int32; AWide: Pointer; AWideLen: Int32): Int32;
  external 'kernel32' name 'MultiByteToWideChar';
function W32CreateFileW(AName: Pointer; AAccess, AShare: UInt32;
  ASecurity: Pointer; ADisposition, AFlags: UInt32;
  ATemplate: Pointer): Pointer; external 'kernel32' name 'CreateFileW';
function W32SetConsoleCtrlHandler(AHandler: Pointer; AAdd: Int32): Int32;
  external 'kernel32' name 'SetConsoleCtrlHandler';
function W32GetStdHandle(AWhich: UInt32): Pointer;
  external 'kernel32' name 'GetStdHandle';
function W32GetCurrentProcess(): Pointer;
  external 'kernel32' name 'GetCurrentProcess';
function W32DuplicateHandle(ASourceProcess, ASource, ATargetProcess: Pointer;
  ATarget: Pointer; AAccess: UInt32; AInherit: Int32;
  AOptions: UInt32): Int32; external 'kernel32' name 'DuplicateHandle';

{ An inheritable copy of the standard handle AWhich, or nil if there is none. }
function InheritableStdHandle(AWhich: UInt32): Pointer;
var
  H, Copy: Pointer;
begin
  Result := nil;
  H := W32GetStdHandle(AWhich);
  if (H = nil) or (H = Pointer(-1)) then
    Exit;
  Copy := nil;
  if W32DuplicateHandle(W32GetCurrentProcess(), H, W32GetCurrentProcess(),
       @Copy, 0, 1, DUPLICATE_SAME_ACCESS) <> 0 then
    Result := Copy;
end;

const
  CP_UTF8 = 65001;

var
  { Ctrl-C while the debuggee runs breaks into it (SIGINT on POSIX) }
  gWaitingProcess: Pointer = nil;
  gInterruptRequested: Boolean = False;

function CtrlHandler(ACtrlType: UInt32): Int32; cdecl;
begin
  Result := 0;
  if ACtrlType > 1 then
    Exit;  { only Ctrl-C and Ctrl-Break }
  if gWaitingProcess <> nil then
  begin
    gInterruptRequested := True;
    W32DebugBreakProcess(gWaitingProcess);
  end;
  Result := 1;
end;

function GetU32(P: Pointer; AOff: Int): UInt32;
begin
  Result := PUInt32(P + AOff)^;
end;

function GetU64(P: Pointer; AOff: Int): UInt64;
begin
  Result := PUInt64(P + AOff)^;
end;

procedure SetU32(P: Pointer; AOff: Int; AValue: UInt32);
begin
  PUInt32(P + AOff)^ := AValue;
end;

procedure SetU64(P: Pointer; AOff: Int; AValue: UInt64);
begin
  PUInt64(P + AOff)^ := AValue;
end;

{ S as NUL-terminated UTF-16 in a block the caller frees with FreeMem }
function WideZ(const S: String): Pointer;
var
  Len, N: Int32;
begin
  Len := Int32(Length(S));
  N := 0;
  if Len > 0 then
    N := W32MultiByteToWideChar(CP_UTF8, 0, PChar(S), Len, nil, 0);
  Result := GetMem((Int64(N) + 1) * 2);
  if N > 0 then
    W32MultiByteToWideChar(CP_UTF8, 0, PChar(S), Len, Result, N);
  PUInt16(Result + Int64(N) * 2)^ := 0;
end;

{ One argument quoted by the rules CommandLineToArgvW reverses }
function QuoteArg(const A: String): String;
var
  I, Slashes, K: Int;
  C: Byte;
begin
  if (A <> '') and (Pos(' ', A) < 0) and (Pos(#9, A) < 0) and (Pos('"', A) < 0) then
    Exit(A);
  Result := '"';
  Slashes := 0;
  for I := 0 to Length(A) - 1 do
  begin
    C := A[I];
    if C = Ord('\') then
      Inc(Slashes)
    else if C = Ord('"') then
    begin
      for K := 0 to Slashes do
        Result := Result + '\';
      Slashes := 0;
    end
    else
      Slashes := 0;
    Result := Result + Copy(A, I, 1);
  end;
  for K := 1 to Slashes do
    Result := Result + '\';
  Result := Result + '"';
end;

function ExceptionName(ACode: UInt32): String;
begin
  case ACode of
    STATUS_ACCESS_VIOLATION: Result := 'access violation';
    STATUS_IN_PAGE_ERROR: Result := 'in-page error';
    STATUS_ILLEGAL_INSTRUCTION: Result := 'illegal instruction';
    STATUS_ARRAY_BOUNDS_EXCEEDED: Result := 'array bounds exceeded';
    STATUS_INTEGER_DIVIDE_BY_ZERO: Result := 'integer divide by zero';
    STATUS_INTEGER_OVERFLOW: Result := 'integer overflow';
    STATUS_PRIVILEGED_INSTRUCTION: Result := 'privileged instruction';
    STATUS_STACK_OVERFLOW: Result := 'stack overflow';
  else
    if (ACode >= STATUS_FLOAT_FIRST) and (ACode <= STATUS_FLOAT_LAST) then
      Result := 'floating-point exception'
    else
      Result := 'exception';
  end;
end;

{ The exceptions a program does not expect to raise: the counterparts of
  SIGSEGV, SIGILL, SIGFPE and SIGBUS, which stop the program on first
  chance, before any handler of its own runs.  Any other first-chance
  exception is the program's business and passes to it. }
function IsFaultException(ACode: UInt32): Boolean;
begin
  Result := (ACode = STATUS_ACCESS_VIOLATION) or
    (ACode = STATUS_IN_PAGE_ERROR) or
    (ACode = STATUS_ILLEGAL_INSTRUCTION) or
    (ACode = STATUS_ARRAY_BOUNDS_EXCEEDED) or
    ((ACode >= STATUS_FLOAT_FIRST) and (ACode <= STATUS_FLOAT_LAST)) or
    (ACode = STATUS_INTEGER_DIVIDE_BY_ZERO) or
    (ACode = STATUS_INTEGER_OVERFLOW) or
    (ACode = STATUS_PRIVILEGED_INSTRUCTION) or
    (ACode = STATUS_STACK_OVERFLOW);
end;

{ TWindowsDebugAdapter }

constructor TWindowsDebugAdapter.Create;
var
  I: Int;
begin
  inherited Create();
  FProcess := nil;
  FProcessId := 0;
  FAttached := False;
  FHavePending := False;
  FPendingStatus := DBG_CONTINUE;
  FLastBreakpointAddr := 0;
  FLastFiredWatchpoint := -1;
  FRedirectChildIO := False;
  FSentinelAddr := 0;
  for I := 0 to 3 do
    FWatchSlots[I].Active := False;
  FCtxMem := GetMem(CTX_SIZE + 16);
  FCtx := Pointer((UInt64(FCtxMem) + 15) and not UInt64(15));
  FEvent := GetMem(EV_SIZE);
  W32SetConsoleCtrlHandler(Pointer(@CtrlHandler), 1);
end;

destructor TWindowsDebugAdapter.Destroy;
begin
  if FAttached then
    Detach();
  FreeMem(FCtxMem);
  FreeMem(FEvent);
  inherited Destroy();
end;

{ ---- Threads ---- }

function TWindowsDebugAdapter.ThreadIndex(ATid: UInt32): Int;
var
  I: Int;
begin
  Result := -1;
  for I := 0 to High(FThreadIds) do
    if FThreadIds[I] = ATid then
      Exit(I);
end;

function TWindowsDebugAdapter.ThreadHandle(ATid: UInt32): Pointer;
var
  I: Int;
begin
  I := ThreadIndex(ATid);
  if I < 0 then
    Exit(nil);
  Result := FThreadHandles[I];
end;

procedure TWindowsDebugAdapter.AddThread(ATid: UInt32; AHandle: Pointer; ATeb: UInt64);
var
  N: Int;
begin
  N := Length(FThreadIds);
  SetLength(FThreadIds, N + 1);
  SetLength(FThreadHandles, N + 1);
  SetLength(FThreadTebs, N + 1);
  FThreadIds[N] := ATid;
  FThreadHandles[N] := AHandle;
  FThreadTebs[N] := ATeb;
end;

procedure TWindowsDebugAdapter.RemoveThread(ATid: UInt32);
var
  I, J: Int;
begin
  I := ThreadIndex(ATid);
  if I < 0 then
    Exit;
  for J := I to High(FThreadIds) - 1 do
  begin
    FThreadIds[J] := FThreadIds[J + 1];
    FThreadHandles[J] := FThreadHandles[J + 1];
    FThreadTebs[J] := FThreadTebs[J + 1];
  end;
  SetLength(FThreadIds, Length(FThreadIds) - 1);
  SetLength(FThreadHandles, Length(FThreadHandles) - 1);
  SetLength(FThreadTebs, Length(FThreadTebs) - 1);
end;

procedure TWindowsDebugAdapter.SuspendOthers(ATid: UInt32);
var
  I: Int;
begin
  for I := 0 to High(FThreadIds) do
    if FThreadIds[I] <> ATid then
      W32SuspendThread(FThreadHandles[I]);
end;

procedure TWindowsDebugAdapter.ResumeOthers(ATid: UInt32);
var
  I: Int;
begin
  for I := 0 to High(FThreadIds) do
    if FThreadIds[I] <> ATid then
      W32ResumeThread(FThreadHandles[I]);
end;

{ ---- Thread context ---- }

function TWindowsDebugAdapter.LoadContext(ATid: UInt32; AFlags: UInt32): Boolean;
var
  H: Pointer;
begin
  Result := False;
  H := ThreadHandle(ATid);
  if H = nil then
    Exit;
  FillByte(PByte(FCtx)^, CTX_SIZE, 0);
  SetU32(FCtx, CTX_FLAGS, AFlags);
  Result := W32GetThreadContext(H, FCtx) <> 0;
  if not Result and gVerbose then
    WriteLn(StdErr, '[DEBUG] GetThreadContext failed for thread ', ATid,
            ': error ', W32GetLastError());
end;

{ Writes back the context LoadContext read, with its flags }
function TWindowsDebugAdapter.StoreContext(ATid: UInt32): Boolean;
var
  H: Pointer;
begin
  Result := False;
  H := ThreadHandle(ATid);
  if H = nil then
    Exit;
  Result := W32SetThreadContext(H, FCtx) <> 0;
  if not Result and gVerbose then
    WriteLn(StdErr, '[DEBUG] SetThreadContext failed for thread ', ATid,
            ': error ', W32GetLastError());
end;

function TWindowsDebugAdapter.SetThreadPC(ATid: UInt32; APC: UInt64): Boolean;
begin
  Result := LoadContext(ATid, CONTEXT_CONTROL);
  if not Result then
    Exit;
  SetU64(FCtx, CTX_RIP, APC);
  Result := StoreContext(ATid);
end;

function TWindowsDebugAdapter.SetTrapFlag(ATid: UInt32; AOn: Boolean): Boolean;
var
  Flags: UInt32;
begin
  Result := LoadContext(ATid, CONTEXT_CONTROL);
  if not Result then
    Exit;
  Flags := GetU32(FCtx, CTX_EFLAGS);
  if AOn then
    Flags := Flags or TRAP_FLAG
  else
    Flags := Flags and not UInt32(TRAP_FLAG);
  SetU32(FCtx, CTX_EFLAGS, Flags);
  Result := StoreContext(ATid);
end;

{ Debug registers are per thread: every thread gets the active slots }
procedure TWindowsDebugAdapter.ApplyWatchpoints(ATid: UInt32);
var
  Slot: Int;
  DR7: UInt64;
begin
  if not LoadContext(ATid, CONTEXT_DEBUG_REGISTERS) then
    Exit;
  DR7 := 0;
  for Slot := 0 to 3 do
  begin
    if FWatchSlots[Slot].Active then
    begin
      SetU64(FCtx, CTX_DR0 + Slot * 8, FWatchSlots[Slot].Address);
      DR7 := DR7 or (UInt64(1) shl (2 * Slot)) or
        (FWatchSlots[Slot].CondCode shl (16 + 4 * Slot)) or
        (FWatchSlots[Slot].LenCode shl (18 + 4 * Slot));
    end
    else
      SetU64(FCtx, CTX_DR0 + Slot * 8, 0);
  end;
  SetU64(FCtx, CTX_DR7, DR7);
  StoreContext(ATid);
end;

{ Whether the debug registers of ATid hold what ApplyWatchpoints wrote.  The
  x64 emulator of Windows on Arm accepts SetThreadContext and drops them. }
function TWindowsDebugAdapter.DebugRegistersTook(ATid: UInt32; ASlot: Int): Boolean;
begin
  Result := LoadContext(ATid, CONTEXT_DEBUG_REGISTERS) and
    (GetU64(FCtx, CTX_DR0 + ASlot * 8) = FWatchSlots[ASlot].Address) and
    ((GetU64(FCtx, CTX_DR7) and (UInt64(1) shl (2 * ASlot))) <> 0);
end;

procedure TWindowsDebugAdapter.RecordStopAt(ATid: UInt32; AAddr: UInt64);
begin
  FCurrentTid := ATid;
  FLastBreakpointAddr := AAddr;
  if LoadContext(ATid, CONTEXT_CONTROL) then
    FLastBreakpointRBP := GetU64(FCtx, CTX_RBP);
end;

{ ---- Events ---- }

procedure TWindowsDebugAdapter.ContinuePending();
begin
  if not FHavePending then
    Exit;
  W32ContinueDebugEvent(FProcessId, FPendingTid, FPendingStatus);
  FHavePending := False;
  FPendingStatus := DBG_CONTINUE;
end;

{ The process is gone: drop everything that described it }
procedure TWindowsDebugAdapter.Forget();
begin
  FAttached := False;
  FHavePending := False;
  if FProcess <> nil then
    W32CloseHandle(FProcess);
  FProcess := nil;
  FProcessId := 0;
  SetLength(FThreadIds, 0);
  SetLength(FThreadHandles, 0);
  SetLength(FThreadTebs, 0);
  SetLength(FBreakpoints, 0);
end;

{ Runs the debuggee until something the engine must see, and leaves that
  event pending.  AStepTid is the thread a single step was started on, or
  0: its trace trap is the stop the step waits for. }
function TWindowsDebugAdapter.WaitStop(AStepTid: UInt32): TWinStopKind;
var
  Code, Tid, ExCode: UInt32;
  U: Pointer;
  Addr, DR6: UInt64;
  Idx, Slot: Int;
  FirstChance: Boolean;
begin
  U := FEvent + EV_U;
  while True do
  begin
    gWaitingProcess := FProcess;
    if W32WaitForDebugEvent(FEvent, INFINITE) = 0 then
    begin
      gWaitingProcess := nil;
      WriteLn(StdErr, '[ERROR] WaitForDebugEvent failed: error ', W32GetLastError());
      Exit(wskError);
    end;
    gWaitingProcess := nil;
    Code := GetU32(FEvent, EV_CODE);
    Tid := GetU32(FEvent, EV_TID);
    FPendingTid := Tid;
    FHavePending := True;
    FPendingStatus := DBG_CONTINUE;

    case Code of
      CREATE_PROCESS_DEBUG_EVENT:
      begin
        if GetU64(U, 0) <> 0 then
          W32CloseHandle(Pointer(GetU64(U, 0)));
        FImageLoadAddr := GetU64(U, 24);
        FMainTid := Tid;
        FCurrentTid := Tid;
        AddThread(Tid, Pointer(GetU64(U, 16)), GetU64(U, 40));
      end;
      CREATE_THREAD_DEBUG_EVENT:
      begin
        AddThread(Tid, Pointer(GetU64(U, 0)), GetU64(U, 8));
        ApplyWatchpoints(Tid);
      end;
      EXIT_THREAD_DEBUG_EVENT:
        RemoveThread(Tid);
      LOAD_DLL_DEBUG_EVENT:
        if GetU64(U, 0) <> 0 then
          W32CloseHandle(Pointer(GetU64(U, 0)));
      EXIT_PROCESS_DEBUG_EVENT:
      begin
        WriteLn(StdErr, '[INFO] Process exited with code ', GetU32(U, 0));
        W32ContinueDebugEvent(FProcessId, Tid, DBG_CONTINUE);
        Forget();
        Exit(wskExited);
      end;
      EXCEPTION_DEBUG_EVENT:
      begin
        ExCode := GetU32(U, EX_CODE);
        Addr := GetU64(U, EX_ADDRESS);
        FirstChance := GetU32(U, EX_FIRST_CHANCE) <> 0;

        if (ExCode = STATUS_BREAKPOINT) or (ExCode = STATUS_WX86_BREAKPOINT) then
        begin
          if (FSentinelAddr <> 0) and (Addr = FSentinelAddr) then
          begin
            SetThreadPC(Tid, Addr);
            FCurrentTid := Tid;
            Exit(wskSentinel);
          end;
          Idx := FindBreakpoint(Addr);
          if (Idx >= 0) and FBreakpoints[Idx].Active then
          begin
            SetThreadPC(Tid, Addr);
            RecordStopAt(Tid, Addr);
            if gVerbose then
              WriteLn(StdErr, '[INFO] Hit breakpoint at 0x', IntToHex(Addr, 16));
            Exit(wskBreakpoint);
          end;
          if Idx >= 0 then
          begin
            { a hit queued before the breakpoint was removed: rerun the
              instruction now restored there }
            SetThreadPC(Tid, Addr);
          end
          else if gInterruptRequested then
          begin
            { DebugBreakProcess runs its INT3 on a thread of its own: report
              the program's main thread instead }
            gInterruptRequested := False;
            WriteLn('');
            WriteLn(StdErr, '[INFO] Interrupted');
            if ThreadIndex(FMainTid) >= 0 then
              Tid := FMainTid;
            FCurrentTid := Tid;
            if LoadContext(Tid, CONTEXT_CONTROL) then
              RecordStopAt(Tid, GetU64(FCtx, CTX_RIP));
            Exit(wskInterrupt);
          end
          else if not FInitialSeen then
          begin
            { the loader's breakpoint (launch) or the attach breakpoint }
            FInitialSeen := True;
            if ThreadIndex(FMainTid) >= 0 then
              Tid := FMainTid;
            FCurrentTid := Tid;
            Exit(wskInitial);
          end
          else
          begin
            { an INT3 compiled into the program: stop after it }
            WriteLn(StdErr, '[INFO] Program breakpoint instruction at $', IntToHex(Addr, 16));
            RecordStopAt(Tid, Addr + 1);
            Exit(wskBreakpoint);
          end;
        end
        else if (ExCode = STATUS_SINGLE_STEP) or (ExCode = STATUS_WX86_SINGLE_STEP) then
        begin
          DR6 := 0;
          if LoadContext(Tid, CONTEXT_DEBUG_REGISTERS) then
          begin
            DR6 := GetU64(FCtx, CTX_DR6);
            SetU64(FCtx, CTX_DR6, 0);
            StoreContext(Tid);
          end;
          if (DR6 and $F) <> 0 then
          begin
            Slot := -1;
            if (DR6 and 1) <> 0 then Slot := 0
            else if (DR6 and 2) <> 0 then Slot := 1
            else if (DR6 and 4) <> 0 then Slot := 2
            else if (DR6 and 8) <> 0 then Slot := 3;
            FLastFiredWatchpoint := Slot;
            if LoadContext(Tid, CONTEXT_CONTROL) then
              RecordStopAt(Tid, GetU64(FCtx, CTX_RIP));
            if gVerbose then
              WriteLn(StdErr, '[DEBUG] Hardware watchpoint hit: slot ', Slot);
            Exit(wskWatchpoint);
          end;
          if (AStepTid <> 0) and (Tid = AStepTid) then
          begin
            FCurrentTid := Tid;
            Exit(wskStep);
          end;
          { a stray trace trap: nothing to report }
        end
        else if FirstChance and not IsFaultException(ExCode) then
          FPendingStatus := DBG_EXCEPTION_NOT_HANDLED
        else
        begin
          WriteLn(StdErr, '[INFO] Process received exception $', IntToHex(ExCode, 8),
                  ' (', ExceptionName(ExCode), ')');
          { continuing hands the exception to the program }
          FPendingStatus := DBG_EXCEPTION_NOT_HANDLED;
          RecordStopAt(Tid, Addr);
          Exit(wskException);
        end;
      end;
    end;
    ContinuePending();
  end;
end;

{ ---- Launch, attach, detach ---- }

function TWindowsDebugAdapter.Launch(const BinaryPath: String): Boolean;
var
  StartupInfo: array[0..103] of Byte;
  ProcInfo: array[0..23] of Byte;
  Security: array[0..23] of Byte;
  CommandLine: String;
  App, Cmd, NulName: Pointer;
  Nul: Pointer;
  Std: array[0..2] of Pointer;
  Inherit: Int32;
  I: Int;
  Kind: TWinStopKind;
  SI, PI, SA: Pointer;
begin
  Result := False;

  if FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Already attached to a process');
    Exit;
  end;

  if not FileExists(BinaryPath) then
  begin
    WriteLn(StdErr, '[ERROR] Binary file not found: ', BinaryPath);
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Launching program: ', BinaryPath);

  SI := @StartupInfo[0];
  PI := @ProcInfo[0];
  SA := @Security[0];
  FillByte(StartupInfo, SizeOf(StartupInfo), 0);
  FillByte(ProcInfo, SizeOf(ProcInfo), 0);
  SetU32(SI, 0, 104);
  Inherit := 0;
  Nul := nil;
  Std[0] := nil;
  Std[1] := nil;
  Std[2] := nil;
  if FRedirectChildIO then
  begin
    { the counterpart of /dev/null: the child must not share pdr's
      standard handles, which carry the session }
    FillByte(Security, SizeOf(Security), 0);
    SetU32(SA, 0, 24);
    SetU32(SA, 16, 1);
    NulName := WideZ('NUL');
    Nul := W32CreateFileW(NulName, GENERIC_READ or GENERIC_WRITE,
      FILE_SHARE_READ or FILE_SHARE_WRITE, SA, OPEN_EXISTING, 0, nil);
    FreeMem(NulName);
    if Nul = Pointer(-1) then
      Nul := nil;
    if Nul <> nil then
    begin
      SetU32(SI, 60, STARTF_USESTDHANDLES);
      SetU64(SI, 80, UInt64(Nul));
      SetU64(SI, 88, UInt64(Nul));
      SetU64(SI, 96, UInt64(Nul));
      Inherit := 1;
    end;
  end
  else
  begin
    { Pass the standard handles pdr has now, as a POSIX child inherits fds
      0 to 2: pdr-dap points them away from its protocol channel before it
      launches anything.  Windows would otherwise give a console child the
      console, or nothing. }
    Std[0] := InheritableStdHandle(STD_INPUT_HANDLE);
    Std[1] := InheritableStdHandle(STD_OUTPUT_HANDLE);
    Std[2] := InheritableStdHandle(STD_ERROR_HANDLE);
    if (Std[0] <> nil) or (Std[1] <> nil) or (Std[2] <> nil) then
    begin
      SetU32(SI, 60, STARTF_USESTDHANDLES);
      SetU64(SI, 80, UInt64(Std[0]));
      SetU64(SI, 88, UInt64(Std[1]));
      SetU64(SI, 96, UInt64(Std[2]));
      Inherit := 1;
    end;
  end;

  CommandLine := QuoteArg(BinaryPath);
  for I := 0 to High(FCommandLineArgs) do
    CommandLine := CommandLine + ' ' + QuoteArg(FCommandLineArgs[I]);

  App := WideZ(BinaryPath);
  Cmd := WideZ(CommandLine);
  try
    if W32CreateProcessW(App, Cmd, nil, nil, Inherit,
         DEBUG_ONLY_THIS_PROCESS or CREATE_NEW_PROCESS_GROUP,
         nil, nil, SI, PI) = 0 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to create process: error ', W32GetLastError());
      Exit;
    end;
  finally
    FreeMem(App);
    FreeMem(Cmd);
    if Nul <> nil then
      W32CloseHandle(Nul);
    for I := 0 to 2 do
      if Std[I] <> nil then
        W32CloseHandle(Std[I]);
  end;

  FProcess := Pointer(GetU64(PI, 0));
  W32CloseHandle(Pointer(GetU64(PI, 8)));
  FProcessId := GetU32(PI, 16);
  FAttached := True;
  FInitialSeen := False;

  { Run the loader to its breakpoint: the image is mapped, its threads are
    known, and the program has not started }
  Kind := WaitStop(0);
  while (Kind <> wskInitial) and (Kind <> wskExited) and (Kind <> wskError) do
  begin
    ContinuePending();
    Kind := WaitStop(0);
  end;
  if Kind <> wskInitial then
    Exit;

  if gVerbose then
  begin
    WriteLn(StdErr, '[INFO] Child process created with PID ', FProcessId);
    WriteLn(StdErr, '[INFO] Debugger has control (process is paused)');
  end;
  Result := True;
end;

function TWindowsDebugAdapter.Attach(PID: Int): Boolean;
var
  Kind: TWinStopKind;
begin
  Result := False;

  if FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Already attached to a process');
    Exit;
  end;

  FProcess := W32OpenProcess(PROCESS_ALL_ACCESS, 0, UInt32(PID));
  if FProcess = nil then
  begin
    WriteLn(StdErr, '[ERROR] Failed to open process ', PID, ': error ', W32GetLastError());
    Exit;
  end;
  if W32DebugActiveProcess(UInt32(PID)) = 0 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to attach to process ', PID, ': error ', W32GetLastError());
    W32CloseHandle(FProcess);
    FProcess := nil;
    Exit;
  end;

  FProcessId := UInt32(PID);
  FAttached := True;
  FInitialSeen := False;
  Kind := WaitStop(0);
  while (Kind <> wskInitial) and (Kind <> wskExited) and (Kind <> wskError) do
  begin
    ContinuePending();
    Kind := WaitStop(0);
  end;
  if Kind <> wskInitial then
    Exit;

  WriteLn(StdErr, '[INFO] Successfully attached to PID ', PID);
  Result := True;
end;

function TWindowsDebugAdapter.Detach: Boolean;
var
  I: Int;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[WARN] Not attached to any process');
    Exit(True);
  end;

  for I := 0 to High(FBreakpoints) do
    if FBreakpoints[I].Active then
      RemoveBreakpoint(FBreakpoints[I].Address);
  SetLength(FBreakpoints, 0);
  for I := 0 to 3 do
    if FWatchSlots[I].Active then
      ClearWatchpoint(I);

  FPendingStatus := DBG_CONTINUE;
  ContinuePending();
  if W32DebugActiveProcessStop(FProcessId) = 0 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to detach from process: error ', W32GetLastError());
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Detached from PID ', FProcessId);
  Forget();
  Result := True;
end;

{ ---- Running ---- }

{ One instruction on thread ATid alone }
function TWindowsDebugAdapter.SingleStep(ATid: UInt32): TWinStopKind;
begin
  if not SetTrapFlag(ATid, True) then
    Exit(wskError);
  SuspendOthers(ATid);
  FPendingStatus := DBG_CONTINUE;
  ContinuePending();
  Result := WaitStop(ATid);
  if FAttached then
  begin
    ResumeOthers(ATid);
    SetTrapFlag(ATid, False);
  end;
end;

function TWindowsDebugAdapter.StepOverBreakpointAtPC(out Stepped: Boolean;
  out Kind: TWinStopKind): Boolean;
var
  PC: UInt64;
  Idx: Int;
  Tid: UInt32;
begin
  Result := False;
  Stepped := False;
  Kind := wskStep;
  Tid := FCurrentTid;
  if not LoadContext(Tid, CONTEXT_CONTROL) then
    Exit;
  PC := GetU64(FCtx, CTX_RIP);
  Idx := FindBreakpoint(PC);
  if (Idx < 0) or not FBreakpoints[Idx].Active then
    Exit(True);

  if not WriteCodeByte(PC, FBreakpoints[Idx].OriginalData) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to restore original instruction');
    Exit;
  end;
  Kind := SingleStep(Tid);
  Stepped := True;
  if not FAttached then
    Exit(True);  { the process ended: there is nothing to re-insert into }
  if not WriteCodeByte(PC, INT3_OPCODE) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to re-insert breakpoint');
    Exit;
  end;
  Result := Kind <> wskError;
end;

function TWindowsDebugAdapter.Resume: Boolean;
var
  Stepped: Boolean;
  Kind: TWinStopKind;
  Idx: Int;
  PC: UInt64;
begin
  Result := False;
  FLastFiredWatchpoint := -1;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  { Resuming from a breakpoint: run the instruction under it first }
  if FPendingStatus = DBG_CONTINUE then
  begin
    if not StepOverBreakpointAtPC(Stepped, Kind) then
      Exit;
    if Stepped then
    begin
      if Kind <> wskStep then
        Exit(Kind <> wskError);
      { the step landed on another active breakpoint: that is a hit }
      if LoadContext(FCurrentTid, CONTEXT_CONTROL) then
      begin
        PC := GetU64(FCtx, CTX_RIP);
        Idx := FindBreakpoint(PC);
        if (Idx >= 0) and FBreakpoints[Idx].Active then
        begin
          RecordStopAt(FCurrentTid, PC);
          Exit(True);
        end;
      end;
    end;
  end;

  ContinuePending();
  Kind := WaitStop(0);
  Result := Kind <> wskError;
end;

function TWindowsDebugAdapter.Step: Boolean;
var
  Stepped: Boolean;
  Kind: TWinStopKind;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  { On a breakpoint, stepping over it IS the single step }
  if not StepOverBreakpointAtPC(Stepped, Kind) then
    Exit;
  if not Stepped then
    Kind := SingleStep(FCurrentTid);
  if Kind = wskError then
    Exit;
  if Kind = wskStep then
  begin
    if gVerbose then
      WriteLn(StdErr, '[INFO] Step complete');
    { The program now stops here: locals, evaluation and the next step
      anchor on this address, not on the breakpoint hit before the step. }
    if LoadContext(FCurrentTid, CONTEXT_CONTROL) then
      RecordStopAt(FCurrentTid, GetU64(FCtx, CTX_RIP));
  end;
  Result := True;
end;

{ ---- Memory ---- }

function TWindowsDebugAdapter.ReadMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;
var
  Done: UInt64;
begin
  Result := False;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;
  if Size = 0 then
    Exit(True);
  Done := 0;
  if (W32ReadProcessMemory(FProcess, Pointer(Address), Buffer, Size, @Done) = 0) or
     (Done <> Size) then
  begin
    if gVerbose then
      WriteLn(StdErr, '[ERROR] Failed to read memory at $', IntToHex(Address, 16),
              ': error ', W32GetLastError());
    Exit;
  end;
  Result := True;
end;

function TWindowsDebugAdapter.WriteMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;
var
  Done: UInt64;
begin
  Result := False;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;
  if Size = 0 then
    Exit(True);
  Done := 0;
  if (W32WriteProcessMemory(FProcess, Pointer(Address), Buffer, Size, @Done) = 0) or
     (Done <> Size) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write memory at $', IntToHex(Address, 16),
            ': error ', W32GetLastError());
    Exit;
  end;
  W32FlushInstructionCache(FProcess, Pointer(Address), Size);
  Result := True;
end;

function TWindowsDebugAdapter.ReadCodeByte(Address: UInt64; out Value: Byte): Boolean;
begin
  Value := 0;
  Result := ReadMemory(Address, 1, @Value);
end;

function TWindowsDebugAdapter.WriteCodeByte(Address: UInt64; Value: Byte): Boolean;
begin
  Result := WriteMemory(Address, 1, @Value);
end;

function TWindowsDebugAdapter.GetCpuArch(): TCpuArch;
begin
  Result := caX86_64;
end;

function TWindowsDebugAdapter.KillProcess(): Boolean;
var
  Kind: TWinStopKind;
  Guard: Int;
begin
  Result := FAttached and (FProcess <> nil);
  if not Result then
    Exit;
  W32TerminateProcess(FProcess, 1);
  FPendingStatus := DBG_CONTINUE;
  Guard := 0;
  repeat
    ContinuePending();
    Kind := WaitStop(0);
    Inc(Guard);
  until (Kind = wskExited) or (Kind = wskError) or (Guard > 1000);
end;

{ ---- Registers ---- }

function TWindowsDebugAdapter.GetRegisters(out Regs: TRegisters): Boolean;
var
  I: Int;
begin
  Result := False;
  FillByte(Regs, SizeOf(Regs), 0);
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;
  if not LoadContext(FCurrentTid, CONTEXT_FULL) then
    Exit;
  Regs.R[X86_RAX] := GetU64(FCtx, CTX_RAX);
  Regs.R[X86_RBX] := GetU64(FCtx, CTX_RBX);
  Regs.R[X86_RCX] := GetU64(FCtx, CTX_RCX);
  Regs.R[X86_RDX] := GetU64(FCtx, CTX_RDX);
  Regs.R[X86_RSI] := GetU64(FCtx, CTX_RSI);
  Regs.R[X86_RDI] := GetU64(FCtx, CTX_RDI);
  Regs.R[X86_RBP] := GetU64(FCtx, CTX_RBP);
  for I := 0 to 7 do
    Regs.R[X86_R8 + I] := GetU64(FCtx, CTX_R8 + I * 8);
  Regs.SP := GetU64(FCtx, CTX_RSP);
  Regs.PC := GetU64(FCtx, CTX_RIP);
  Regs.Flags := GetU32(FCtx, CTX_EFLAGS);
  Result := True;
end;

function TWindowsDebugAdapter.SetRegisters(const Regs: TRegisters): Boolean;
var
  I: Int;
begin
  Result := False;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;
  if not LoadContext(FCurrentTid, CONTEXT_FULL) then
    Exit;
  SetU64(FCtx, CTX_RAX, Regs.R[X86_RAX]);
  SetU64(FCtx, CTX_RBX, Regs.R[X86_RBX]);
  SetU64(FCtx, CTX_RCX, Regs.R[X86_RCX]);
  SetU64(FCtx, CTX_RDX, Regs.R[X86_RDX]);
  SetU64(FCtx, CTX_RSI, Regs.R[X86_RSI]);
  SetU64(FCtx, CTX_RDI, Regs.R[X86_RDI]);
  SetU64(FCtx, CTX_RBP, Regs.R[X86_RBP]);
  for I := 0 to 7 do
    SetU64(FCtx, CTX_R8 + I * 8, Regs.R[X86_R8 + I]);
  SetU64(FCtx, CTX_RSP, Regs.SP);
  SetU64(FCtx, CTX_RIP, Regs.PC);
  SetU32(FCtx, CTX_EFLAGS, UInt32(Regs.Flags));
  Result := StoreContext(FCurrentTid);
end;

{ ---- Breakpoints ---- }

function TWindowsDebugAdapter.FindBreakpoint(Address: UInt64): Int;
var
  I: Int;
begin
  Result := -1;
  for I := 0 to High(FBreakpoints) do
    if FBreakpoints[I].Address = Address then
      Exit(I);
end;

function TWindowsDebugAdapter.SetBreakpoint(Address: UInt64): Boolean;
var
  OrigByte: Byte;
  Idx: Int;
  BpInfo: TBreakpointInfo;
begin
  Result := False;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  Idx := FindBreakpoint(Address);
  if Idx >= 0 then
  begin
    if FBreakpoints[Idx].Active then
    begin
      WriteLn(StdErr, '[WARN] Breakpoint already set at $', IntToHex(Address, 16));
      Exit(True);
    end;
    if not WriteCodeByte(Address, INT3_OPCODE) then
    begin
      WriteLn(StdErr, '[ERROR] Failed to reactivate breakpoint at $', IntToHex(Address, 16));
      Exit;
    end;
    FBreakpoints[Idx].Active := True;
    Exit(True);
  end;

  if not ReadCodeByte(Address, OrigByte) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to read memory for breakpoint at $', IntToHex(Address, 16));
    Exit;
  end;
  if not WriteCodeByte(Address, INT3_OPCODE) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to set breakpoint at $', IntToHex(Address, 16));
    Exit;
  end;
  BpInfo.Address := Address;
  BpInfo.OriginalData := OrigByte;
  BpInfo.Active := True;
  SetLength(FBreakpoints, Length(FBreakpoints) + 1);
  FBreakpoints[High(FBreakpoints)] := BpInfo;
  if gVerbose then
    WriteLn(StdErr, '[INFO] Breakpoint set at $', IntToHex(Address, 16));
  Result := True;
end;

function TWindowsDebugAdapter.RemoveBreakpoint(Address: UInt64): Boolean;
var
  Idx: Int;
begin
  Result := False;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;
  Idx := FindBreakpoint(Address);
  if Idx < 0 then
  begin
    WriteLn(StdErr, '[ERROR] No breakpoint found at $', IntToHex(Address, 16));
    Exit;
  end;
  if not FBreakpoints[Idx].Active then
    Exit(True);
  if not WriteCodeByte(Address, FBreakpoints[Idx].OriginalData) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to remove breakpoint at $', IntToHex(Address, 16));
    Exit;
  end;
  FBreakpoints[Idx].Active := False;
  Result := True;
end;

function TWindowsDebugAdapter.GetCurrentAddress: UInt64;
begin
  Result := 0;
  if FAttached and LoadContext(FCurrentTid, CONTEXT_CONTROL) then
    Result := GetU64(FCtx, CTX_RIP);
end;

function TWindowsDebugAdapter.GetFrameBasePointer: UInt64;
begin
  Result := 0;
  if FAttached and LoadContext(FCurrentTid, CONTEXT_CONTROL) then
    Result := GetU64(FCtx, CTX_RBP);
end;

function TWindowsDebugAdapter.GetLastBreakpointAddress: UInt64;
begin
  Result := FLastBreakpointAddr;
end;

function TWindowsDebugAdapter.GetLastBreakpointRBP: UInt64;
begin
  Result := FLastBreakpointRBP;
end;

function TWindowsDebugAdapter.SetCommandLineArgs(const Args: array of String): Boolean;
var
  I: Int;
begin
  SetLength(FCommandLineArgs, Length(Args));
  for I := 0 to High(Args) do
    FCommandLineArgs[I] := Args[I];
  if Length(Args) > 0 then
    WriteLn(StdErr, '[INFO] Set command-line arguments: ', JoinStr(' ', Args));
  Result := True;
end;

{ ---- Watchpoints ---- }

function TWindowsDebugAdapter.SetWatchpoint(Address: UInt64; Size: Byte;
  WatchType: TWatchpointType): Int;
var
  Slot, I: Int;
  LenCode: UInt64;
begin
  Result := -1;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  Slot := -1;
  for I := 0 to 3 do
    if not FWatchSlots[I].Active then
    begin
      Slot := I;
      Break;
    end;
  if Slot = -1 then
  begin
    WriteLn(StdErr, '[ERROR] All 4 hardware watchpoint slots are in use');
    Exit;
  end;

  case Size of
    1: LenCode := 0;
    2: LenCode := 1;
    4: LenCode := 3;
    8: LenCode := 2;
  else
    WriteLn(StdErr, '[ERROR] Unsupported watchpoint size: ', Size, ' (must be 1, 2, 4, or 8)');
    Exit;
  end;

  FWatchSlots[Slot].Address := Address;
  FWatchSlots[Slot].LenCode := LenCode;
  if WatchType = wtWrite then
    FWatchSlots[Slot].CondCode := 1
  else
    FWatchSlots[Slot].CondCode := 3;
  FWatchSlots[Slot].Active := True;
  for I := 0 to High(FThreadIds) do
    ApplyWatchpoints(FThreadIds[I]);
  if not DebugRegistersTook(FCurrentTid, Slot) then
  begin
    FWatchSlots[Slot].Active := False;
    for I := 0 to High(FThreadIds) do
      ApplyWatchpoints(FThreadIds[I]);
    WriteLn(StdErr, '[ERROR] Hardware watchpoints are not available for this ',
            'process: its debug registers do not keep a value (an x64 program ',
            'under emulation on Windows on Arm has none)');
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Watchpoint set in slot ', Slot,
            ' at 0x', IntToHex(Address, 16), ' size=', Size);
  Result := Slot;
end;

function TWindowsDebugAdapter.ClearWatchpoint(Slot: Int): Boolean;
var
  I: Int;
begin
  Result := False;
  if (Slot < 0) or (Slot > 3) then
  begin
    WriteLn(StdErr, '[ERROR] Invalid watchpoint slot: ', Slot);
    Exit;
  end;
  if FWatchSlots[Slot].Active then
  begin
    FWatchSlots[Slot].Active := False;
    for I := 0 to High(FThreadIds) do
      ApplyWatchpoints(FThreadIds[I]);
  end;
  Result := True;
end;

function TWindowsDebugAdapter.GetFiredWatchpoint: Int;
begin
  Result := FLastFiredWatchpoint;
end;

{ ---- Call injection ---- }

{ Runs MethodAddr(SelfPtr) on the stopped thread and returns to where it
  stopped.  The return address is the stopped PC, patched with an INT3
  sentinel; the other threads stay suspended, so the call runs alone. }
function TWindowsDebugAdapter.InjectCall(MethodAddr, SelfPtr: UInt64;
  ManagedReturn: Boolean; out RetValue: UInt64): Boolean;
const
  MAX_ITERATIONS = 1000;
var
  SavedRegs, NewRegs, RetRegs: TRegisters;
  SentinelAddr, NewRSP, ResultBufAddr, ReturnAddr, ZeroBuf: UInt64;
  SavedLastAddr, SavedLastRBP: UInt64;
  OrigByte: Byte;
  Iterations: Int;
  Tid: UInt32;
  Kind: TWinStopKind;
  Stepped: Boolean;
begin
  Result := False;
  RetValue := 0;
  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: not attached to any process');
    Exit;
  end;
  if not GetRegisters(SavedRegs) then
    Exit;
  Tid := FCurrentTid;
  SavedLastAddr := FLastBreakpointAddr;
  SavedLastRBP := FLastBreakpointRBP;

  SentinelAddr := SavedRegs.PC;
  if not ReadCodeByte(SentinelAddr, OrigByte) then
    Exit;
  if not WriteCodeByte(SentinelAddr, INT3_OPCODE) then
    Exit;

  NewRSP := (SavedRegs.SP - 128 - 8) and UInt64($FFFFFFFFFFFFFFF0);
  ResultBufAddr := 0;
  if ManagedReturn then
  begin
    ResultBufAddr := NewRSP - 8;
    NewRSP := (NewRSP - 16) and UInt64($FFFFFFFFFFFFFFF0);
    ZeroBuf := 0;
    if not WriteMemory(ResultBufAddr, 8, @ZeroBuf) then
    begin
      WriteCodeByte(SentinelAddr, OrigByte);
      Exit;
    end;
  end;
  { the call's return address, as a CALL would leave it }
  NewRSP := NewRSP - 8;
  ReturnAddr := SentinelAddr;
  if not WriteMemory(NewRSP, 8, @ReturnAddr) then
  begin
    WriteCodeByte(SentinelAddr, OrigByte);
    Exit;
  end;

  NewRegs := SavedRegs;
  NewRegs.PC := MethodAddr;
  NewRegs.SP := NewRSP;
  NewRegs.R[X86_RDI] := SelfPtr;
  if ManagedReturn then
    NewRegs.R[X86_RSI] := ResultBufAddr;
  if not SetRegisters(NewRegs) then
  begin
    WriteCodeByte(SentinelAddr, OrigByte);
    Exit;
  end;

  FSentinelAddr := SentinelAddr;
  SuspendOthers(Tid);
  Iterations := 0;
  repeat
    FPendingStatus := DBG_CONTINUE;
    ContinuePending();
    Kind := WaitStop(0);
    if Kind = wskSentinel then
    begin
      if GetRegisters(RetRegs) then
      begin
        RetValue := RetRegs.R[X86_RAX];
        if ManagedReturn then
          RetValue := ResultBufAddr;
        Result := True;
      end;
      Break;
    end;
    if (Kind = wskExited) or (Kind = wskError) then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: process ended during the call');
      FSentinelAddr := 0;
      Exit;
    end;
    if Kind = wskBreakpoint then
    begin
      { a user breakpoint inside the called code: run past it }
      if not StepOverBreakpointAtPC(Stepped, Kind) then
        Break;
    end;
    Inc(Iterations);
  until Iterations >= MAX_ITERATIONS;
  FSentinelAddr := 0;
  if Iterations >= MAX_ITERATIONS then
    WriteLn(StdErr, '[ERROR] InjectCall: timeout - iteration limit reached');

  ResumeOthers(Tid);
  FCurrentTid := Tid;
  WriteCodeByte(SentinelAddr, OrigByte);
  SetRegisters(SavedRegs);
  FLastBreakpointAddr := SavedLastAddr;
  FLastBreakpointRBP := SavedLastRBP;
end;

function TWindowsDebugAdapter.SendInterrupt: Boolean;
begin
  Result := False;
  if (FProcess = nil) or not FAttached then
    Exit;
  gInterruptRequested := True;
  Result := W32DebugBreakProcess(FProcess) <> 0;
end;

{ OPDF addresses assume the image's preferred base; ASLR places it
  elsewhere.  The engine adds what this returns to every address, so it is
  the slide itself, as on macOS. }
function TWindowsDebugAdapter.GetLoadBase(const BinaryPath: String): UInt64;
var
  Reader: TPEBinaryReader;
begin
  Result := 0;
  if FImageLoadAddr = 0 then
    Exit;
  try
    Reader := TPEBinaryReader.Create(BinaryPath);
    try
      Result := FImageLoadAddr - Reader.ImageBase;
    finally
      Reader.Free();
    end;
  except
    on E: Exception do
      Result := 0;
  end;
  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Image loaded at $', IntToHex(FImageLoadAddr, 16),
            ', slide $', IntToHex(Result, 16));
end;

{ The executable's TLS block: TEB.ThreadLocalStoragePointer[0] (an
  executable's TLS index is 0), where the PE TLS model addresses threadvars }
function TWindowsDebugAdapter.GetTLSBase: UInt64;
var
  I: Int;
  TlsArray: UInt64;
begin
  Result := 0;
  I := ThreadIndex(FCurrentTid);
  if (I < 0) or (FThreadTebs[I] = 0) then
    Exit;
  TlsArray := 0;
  if not ReadMemory(FThreadTebs[I] + TEB_TLS_POINTER, 8, @TlsArray) or (TlsArray = 0) then
    Exit;
  if not ReadMemory(TlsArray, 8, @Result) then
    Result := 0;
end;

{$ENDIF} { WINDOWS }

end.
