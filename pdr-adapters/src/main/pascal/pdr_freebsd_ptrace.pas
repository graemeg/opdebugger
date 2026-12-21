{
  PDR Debugger - FreeBSD Ptrace Adapter

  Copyright (c) 2025-2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Platform-specific process control implementation for FreeBSD using ptrace.

  NOTE: First bring-up in progress on FreeBSD 14.3 (amd64), compiled with
  FPC.  Memory access and breakpoint patching use PT_IO (arbitrary-length
  transfers); FreeBSD's PT_READ_D/PT_WRITE_D operate on 4-byte ints and are
  not used.  The i386 code paths remain untested.
}
unit pdr_freebsd_ptrace;

interface

{$IFDEF FREEBSD}

uses
  SysUtils, StrUtils, Generics.Collections, pdr_posix, pdr_ports;

type
  { FreeBSD thread (LWP) ids }
  TLwpIdArray = array of Int32;

  TBreakpointInfo = record
    Address: UInt64;
    OriginalData: Byte;   // Original first instruction byte (replaced by INT3)
    Active: Boolean;
  end;

  TWatchSlotInfo = record
    Address: UInt64;
    Size: Byte;
    Active: Boolean;
  end;

  TFreeBSDPtraceAdapter = class(TObject, IProcessController)
  private
    FPID: Int;
    FAttached: Boolean;
    FBreakpoints: array of TBreakpointInfo;
    FLastBreakpointAddr: UInt64;
    FLastBreakpointRBP: UInt64;
    FCommandLineArgs: array of String;
    FWatchSlots: array[0..3] of TWatchSlotInfo;
    FLastFiredWatchpoint: Int;
    FPendingSignal: Int;
    FRedirectChildIO: Boolean;     // Redirect child stdin/stdout/stderr to /dev/null

    function IsStopSignal(Sig: Int): Boolean;
    function SuspendOtherThreads(): TLwpIdArray;
    procedure ResumeThreads(const AThreads: TLwpIdArray);
    function StepStoppedThread(ASignal: Int32; out Status: Int32): Boolean;
    function SignalName(Sig: Int): String;
    function FindBreakpoint(Address: UInt64): Int;
    function HandleBreakpointHit: Boolean;
    { Resuming from a breakpoint: when the program counter is on an active
      breakpoint, run the instruction under it (restore, single-step,
      re-insert).  Stepped says whether it did; Status is the wait status of
      that step.  A stop is reported AT the breakpoint, with the instruction
      not yet run, and stepped over only here, when the program resumes --
      as the macOS adapter does. }
    function StepOverBreakpointAtPC(out Stepped: Boolean; out Status: Int32): Boolean;
    function ReadCodeByte(Address: UInt64; out Value: Byte): Boolean;
    function WriteCodeByte(Address: UInt64; Value: Byte): Boolean;
    function ReadDebugRegister(RegIndex: Int): UInt64;
    function WriteDebugRegister(RegIndex: Int; Value: UInt64): Boolean;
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

    property PID: Int read FPID;
    property IsAttached: Boolean read FAttached;
    property RedirectChildIO: Boolean read FRedirectChildIO write FRedirectChildIO;
  end;

{$ENDIF}

implementation

{$IFDEF FREEBSD}

const
  { FreeBSD ptrace request codes (from sys/ptrace.h) }
  PT_TRACE_ME   = 0;
  PT_READ_I     = 1;
  PT_READ_D     = 2;
  PT_WRITE_I    = 4;
  PT_WRITE_D    = 5;
  PT_CONTINUE   = 7;
  PT_KILL       = 8;
  PT_STEP       = 9;
  PT_ATTACH     = 10;
  PT_DETACH     = 11;
  PT_IO         = 12;
  PT_LWPINFO    = 13;
  PT_GETNUMLWPS = 14;
  PT_GETLWPLIST = 15;
  PT_SUSPEND    = 18;
  PT_RESUME     = 19;
  PT_GETREGS    = 33;
  PT_SETREGS    = 34;
  PT_GETDBREGS  = 37;
  PT_SETDBREGS  = 38;
  { amd64 machine-dependent request: PT_FIRSTMACH (64) + 7, machine/ptrace.h }
  PT_GETFSBASE  = 71;

  { PT_IO operation codes (struct ptrace_io_desc, sys/ptrace.h) }
  PIOD_READ_D   = 1;
  PIOD_WRITE_D  = 2;

  { sysctl MIB for the process VM map (kern.proc.vmmap.<pid>) }
  CTL_KERN        = 1;
  KERN_PROC       = 14;
  KERN_PROC_VMMAP = 32;

  INT3_OPCODE = $CC;

  { Signal numbers (FreeBSD — same as POSIX) }
  SIGHUP    = 1;
  SIGINT    = 2;
  SIGQUIT   = 3;
  SIGILL    = 4;
  SIGTRAP   = 5;
  SIGABRT   = 6;
  SIGBUS    = 10;
  SIGFPE    = 8;
  SIGKILL   = 9;
  SIGSEGV   = 11;
  SIGPIPE   = 13;
  SIGALRM   = 14;
  SIGTERM   = 15;
  SIGSTOP   = 17;
  SIGTSTP   = 18;

type
  { FreeBSD register structure for x86_64 (from machine/reg.h) }
  {$IFDEF CPUX86_64}
  TFreeBSDRegs = packed record
    r_r15: UInt64;
    r_r14: UInt64;
    r_r13: UInt64;
    r_r12: UInt64;
    r_r11: UInt64;
    r_r10: UInt64;
    r_r9: UInt64;
    r_r8: UInt64;
    r_rdi: UInt64;
    r_rsi: UInt64;
    r_rbp: UInt64;
    r_rbx: UInt64;
    r_rdx: UInt64;
    r_rcx: UInt64;
    r_rax: UInt64;
    r_trapno: UInt32;
    r_fs: UInt16;
    r_gs: UInt16;
    r_err: UInt32;
    r_es: UInt16;
    r_ds: UInt16;
    r_rip: UInt64;
    r_cs: UInt64;
    r_rflags: UInt64;
    r_rsp: UInt64;
    r_ss: UInt64;
  end;

  TFreeBSDDBregs = packed record
    dr: array[0..15] of UInt64;
  end;
  {$ENDIF}
  {$IFDEF CPUI386}
  TFreeBSDRegs = packed record
    r_fs: UInt32;
    r_es: UInt32;
    r_ds: UInt32;
    r_edi: UInt32;
    r_esi: UInt32;
    r_ebp: UInt32;
    r_isp: UInt32;
    r_ebx: UInt32;
    r_edx: UInt32;
    r_ecx: UInt32;
    r_eax: UInt32;
    r_trapno: UInt32;
    r_err: UInt32;
    r_eip: UInt32;
    r_cs: UInt32;
    r_eflags: UInt32;
    r_esp: UInt32;
    r_ss: UInt32;
  end;

  TFreeBSDDBregs = packed record
    dr: array[0..7] of UInt32;
  end;
  {$ENDIF}

{$PACKRECORDS C}
type
  { struct ptrace_io_desc (sys/ptrace.h).  C alignment inserts 4 pad bytes
    after piod_op on amd64; PACKRECORDS C reproduces that. }
  TPtraceIODesc = record
    piod_op: Int32;        { PIOD_READ_D / PIOD_WRITE_D }
    piod_offs: Pointer;   { child (tracee) address }
    piod_addr: Pointer;   { parent (tracer) buffer }
    piod_len: UInt64;    { in: requested length; out: bytes transferred }
  end;
{$PACKRECORDS DEFAULT}

{ FreeBSD libc: int ptrace(int request, pid_t pid, caddr_t addr, int data).
  The return type is int — unlike Linux where ptrace returns long.  All
  memory transfers go through PT_IO, so no caller needs a word-sized result. }
function ptrace(request: Int32; pid: TPid; addr: Pointer; data: Int32): Int32;
  cdecl; external 'c' name 'ptrace';

function c_setpgid(pid: TPid; pgid: TPid): Int32;
  cdecl; external 'c' name 'setpgid';

function c_sysctl(name: PInt32; namelen: UInt32; oldp: Pointer;
  var oldlenp: UInt64; newp: Pointer; newlen: UInt64): Int32;
  cdecl; external 'c' name 'sysctl';

{ C errno — ptrace is linked from libc, so it sets the C errno, not FPC's
  internal one.  FreeBSD libc exposes it via __error (glibc: __errno_location). }
function __error: PInt32; cdecl; external 'c' name '__error';

function LibcErrno: Int32;
begin
  Result := __error()^;
end;

var
  gWaitingPID: TPid = -1;
  gUserInterrupted: Boolean = False;

procedure HandleSIGINT(Sig: Int32); cdecl;
begin
  if gWaitingPID > 0 then
    FpKill(gWaitingPID, SIGSTOP);
  gUserInterrupted := True;
end;

{ TFreeBSDPtraceAdapter }

constructor TFreeBSDPtraceAdapter.Create;
var
  I: Int;
  SigAct, OldAct: SigActionRec;
begin
  inherited Create();
  FPID := -1;
  FAttached := False;
  FLastBreakpointAddr := 0;
  FLastFiredWatchpoint := -1;
  FPendingSignal := 0;
  FRedirectChildIO := False;
  for I := 0 to 3 do
    FWatchSlots[I].Active := False;

  FillByte(SigAct, SizeOf(SigAct), 0);
  SigAct.sa_handler := SigActionHandler(@HandleSIGINT);
  SigAct.sa_flags := SA_RESTART;
  FpSigAction(SIGINT, @SigAct, @OldAct);
end;

destructor TFreeBSDPtraceAdapter.Destroy;
begin
  if FAttached then
    Detach();
  inherited Destroy();
end;

function TFreeBSDPtraceAdapter.IsStopSignal(Sig: Int): Boolean;
begin
  case Sig of
    SIGSEGV, SIGFPE, SIGILL, SIGBUS, SIGABRT:
      Result := True;
  else
    Result := False;
  end;
end;

function TFreeBSDPtraceAdapter.SignalName(Sig: Int): String;
begin
  case Sig of
    SIGHUP:   Result := 'SIGHUP';
    SIGINT:   Result := 'SIGINT';
    SIGQUIT:  Result := 'SIGQUIT';
    SIGILL:   Result := 'SIGILL';
    SIGTRAP:  Result := 'SIGTRAP';
    SIGABRT:  Result := 'SIGABRT';
    SIGBUS:   Result := 'SIGBUS';
    SIGFPE:   Result := 'SIGFPE';
    SIGKILL:  Result := 'SIGKILL';
    SIGSEGV:  Result := 'SIGSEGV';
    SIGPIPE:  Result := 'SIGPIPE';
    SIGALRM:  Result := 'SIGALRM';
    SIGTERM:  Result := 'SIGTERM';
    SIGSTOP:  Result := 'SIGSTOP';
    SIGTSTP:  Result := 'SIGTSTP';
  else
    Result := 'SIG' + IntToStr(Sig);
  end;
end;

{ Threads.  A ptrace request made with the pid acts on the thread that
  reported the stop, but PT_STEP and PT_CONTINUE resume every thread of
  the process.  While one thread steps over a breakpoint, its INT3 is out
  of the code, so another thread running then passed it unseen; and a trap
  another thread had pending was taken for the step's end and lost.  A
  single step, and an injected call, therefore run the stopped thread
  alone: the others are suspended (PT_SUSPEND) and resumed afterwards, and
  a suspended thread reports nothing until it runs again. }

{ Suspends every thread but the one that reported the stop; returns them. }
function TFreeBSDPtraceAdapter.SuspendOtherThreads(): TLwpIdArray;
var
  Current: Int32;
  N, Got, I, Count: Int;
  All: TLwpIdArray;
begin
  SetLength(Result, 0);
  Current := 0;
  { the first member of struct ptrace_lwpinfo is pl_lwpid }
  if ptrace(PT_LWPINFO, FPID, @Current, SizeOf(Int32)) = -1 then
    Exit;
  N := ptrace(PT_GETNUMLWPS, FPID, nil, 0);
  if N <= 1 then
    Exit;
  SetLength(All, N);
  Got := ptrace(PT_GETLWPLIST, FPID, @All[0], Int32(N));
  if Got <= 0 then
    Exit;
  SetLength(Result, Got);
  Count := 0;
  for I := 0 to Got - 1 do
    if (All[I] <> Current) and (ptrace(PT_SUSPEND, All[I], nil, 0) <> -1) then
    begin
      Result[Count] := All[I];
      Inc(Count);
    end;
  SetLength(Result, Count);
end;

{ Lets threads that SuspendOtherThreads held run again on the next resume.
  A thread may have exited meanwhile; its PT_RESUME fails harmlessly. }
procedure TFreeBSDPtraceAdapter.ResumeThreads(const AThreads: TLwpIdArray);
var
  I: Int;
begin
  for I := 0 to High(AThreads) do
    ptrace(PT_RESUME, AThreads[I], nil, 0);
end;

{ Single-steps the stopped thread with the others held, delivering ASignal,
  and waits for the result.  False if ptrace or wait fails. }
function TFreeBSDPtraceAdapter.StepStoppedThread(ASignal: Int32;
  out Status: Int32): Boolean;
var
  Held: TLwpIdArray;
  WaitResult: TPid;
begin
  Result := False;
  Status := 0;
  Held := SuspendOtherThreads();
  { FreeBSD PT_STEP: addr=1 means resume at current PC, data=signal }
  if ptrace(PT_STEP, FPID, Pointer(1), ASignal) = -1 then
  begin
    ResumeThreads(Held);
    Exit;
  end;
  gWaitingPID := FPID;
  WaitResult := FpWaitPid(FPID, @Status, 0);
  gWaitingPID := -1;
  if WaitResult = -1 then
    Exit;
  if WIFSTOPPED(Status) then
    ResumeThreads(Held);
  Result := True;
end;

function TFreeBSDPtraceAdapter.Launch(const BinaryPath: String): Boolean;
var
  ChildPID: TPid;
  Status: Int32;
  Args: array of PChar;
  I: Int;
  NullFD: Int32;
begin
  Result := False;

  if FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Already attached to PID ', FPID);
    Exit;
  end;

  if not FileExists(BinaryPath) then
  begin
    WriteLn(StdErr, '[ERROR] Binary file not found: ', BinaryPath);
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Launching program: ', BinaryPath);

  ChildPID := FpFork();

  if ChildPID = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to fork: ', SysErrorMessage(FpGetErrno()));
    Exit;
  end;

  if ChildPID = 0 then
  begin
    c_setpgid(0, 0);

    if FRedirectChildIO then
    begin
      NullFD := FpOpen('/dev/null', O_RDWR);
      if NullFD >= 0 then
      begin
        FpDup2(NullFD, 0);
        FpDup2(NullFD, 1);
        FpDup2(NullFD, 2);
        if NullFD > 2 then
          FpClose(NullFD);
      end;
    end;

    { FreeBSD uses PT_TRACE_ME; addr and data are ignored }
    if ptrace(PT_TRACE_ME, 0, nil, 0) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Child: Failed to enable tracing');
      fpExit(1);
    end;

    SetLength(Args, Length(FCommandLineArgs) + 2);
    Args[0] := PChar(BinaryPath);
    for I := 0 to High(FCommandLineArgs) do
      Args[I + 1] := PChar(FCommandLineArgs[I]);
    Args[Length(Args) - 1] := nil;

    FpExecV(PChar(BinaryPath), @Args[0]);

    WriteLn(StdErr, '[ERROR] Child: Failed to exec: ', SysErrorMessage(FpGetErrno()));
    fpExit(1);
  end
  else
  begin
    if gVerbose then
      WriteLn(StdErr, '[INFO] Child process created with PID ', ChildPID);

    gWaitingPID := ChildPID;
    gUserInterrupted := False;
    if FpWaitPid(ChildPID, @Status, 0) = -1 then
    begin
      gWaitingPID := -1;
      WriteLn(StdErr, '[ERROR] Failed to wait for child process: ', SysErrorMessage(FpGetErrno()));
      Exit;
    end;
    gWaitingPID := -1;

    if not WIFSTOPPED(Status) then
    begin
      WriteLn(StdErr, '[ERROR] Child process did not stop as expected');
      Exit;
    end;

    FPID := ChildPID;
    FAttached := True;

    if gVerbose then
    begin
      WriteLn(StdErr, '[INFO] Child process stopped at entry point');
      WriteLn(StdErr, '[INFO] Debugger has control (process is paused)');
    end;
    Result := True;
  end;
end;

function TFreeBSDPtraceAdapter.Attach(PID: Int): Boolean;
var
  Status: Int32;
begin
  Result := False;

  if FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Already attached to PID ', FPID);
    Exit;
  end;

  FPID := PID;

  if ptrace(PT_ATTACH, FPID, nil, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to attach to process ', PID, ': ', SysErrorMessage(LibcErrno()));
    FPID := -1;
    Exit;
  end;

  if FpWaitPid(FPID, @Status, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to wait for process: ', SysErrorMessage(FpGetErrno()));
    ptrace(PT_DETACH, FPID, nil, 0);
    FPID := -1;
    Exit;
  end;

  FAttached := True;
  WriteLn(StdErr, '[INFO] Successfully attached to PID ', FPID);
  Result := True;
end;

function TFreeBSDPtraceAdapter.Detach: Boolean;
var
  I: Int;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[WARN] Not attached to any process');
    Exit(True);
  end;

  if Length(FBreakpoints) > 0 then
  begin
    if gVerbose then
      WriteLn(StdErr, '[INFO] Removing all breakpoints before detach');
    for I := 0 to High(FBreakpoints) do
    begin
      if FBreakpoints[I].Active then
        RemoveBreakpoint(FBreakpoints[I].Address);
    end;
    SetLength(FBreakpoints, 0);
  end;

  { FreeBSD PT_DETACH: addr=1 (resume at current PC), data=signal to deliver }
  if ptrace(PT_DETACH, FPID, Pointer(1), 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to detach from process: ', SysErrorMessage(LibcErrno()));
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Detached from PID ', FPID);
  FAttached := False;
  FPID := -1;
  Result := True;
end;

function TFreeBSDPtraceAdapter.Resume: Boolean;
var
  Status: Int32;
  WaitResult: TPid;
  DR6: UInt64;
  Regs: TRegisters;
  WatchSlot: Int;
  Sig: Int;
  DataSignal: Int32;
  Stepped: Boolean;
  BpIdx: Int;
begin
  Result := False;
  FLastFiredWatchpoint := -1;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  if FPendingSignal <> 0 then
  begin
    DataSignal := FPendingSignal;
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] Delivering pending signal ', SignalName(FPendingSignal),
              ' to process');
    FPendingSignal := 0;
  end
  else
  begin
    DataSignal := 0;

    { Resuming from a breakpoint: run the instruction under it first }
    if not StepOverBreakpointAtPC(Stepped, Status) then
      Exit;
    if Stepped then
    begin
      if WIFEXITED(Status) then
      begin
        WriteLn(StdErr, '[INFO] Process exited with code ', WEXITSTATUS(Status));
        FAttached := False;
        FPID := -1;
        FPendingSignal := 0;
        Exit(True);
      end;
      if WIFSIGNALED(Status) then
      begin
        WriteLn(StdErr, '[INFO] Process terminated by signal ',
                SignalName(WTERMSIG(Status)), ' (', WTERMSIG(Status), ')');
        FAttached := False;
        FPID := -1;
        FPendingSignal := 0;
        Exit(True);
      end;
      Sig := WSTOPSIG(Status);
      if Sig = SIGSTOP then
      begin
        WriteLn(StdErr, '[INFO] Interrupted');
        Exit(True);
      end
      else if Sig <> SIGTRAP then
      begin
        if IsStopSignal(Sig) then
        begin
          WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig), ' (signal ', Sig, ')');
          FPendingSignal := Sig;
          Exit(True);
        end;
        DataSignal := Sig;
      end
      else if GetRegisters(Regs) then
      begin
        { The step landed on another active breakpoint: that is a hit }
        {$IFDEF CPUX86_64}
        BpIdx := FindBreakpoint(Regs.PC);
        {$ENDIF}
        {$IFDEF CPUI386}
        BpIdx := FindBreakpoint(Regs.PC);
        {$ENDIF}
        if (BpIdx >= 0) and FBreakpoints[BpIdx].Active then
        begin
          FLastBreakpointAddr := FBreakpoints[BpIdx].Address;
          {$IFDEF CPUX86_64}
          FLastBreakpointRBP := Regs.R[X86_RBP];
          {$ENDIF}
          {$IFDEF CPUI386}
          FLastBreakpointRBP := Regs.R[I386_EBP];
          {$ENDIF}
          if gVerbose then
            WriteLn(StdErr, '[INFO] Hit breakpoint at 0x', IntToHex(FLastBreakpointAddr, 16));
          Exit(True);
        end;
      end;
    end;
  end;

  while True do
  begin
    { FreeBSD PT_CONTINUE: addr=1 means resume at current PC, data=signal }
    if ptrace(PT_CONTINUE, FPID, Pointer(1), DataSignal) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to continue process: ', SysErrorMessage(LibcErrno()));
      Exit;
    end;

    DataSignal := 0;

    gWaitingPID := FPID;
    gUserInterrupted := False;
    WaitResult := FpWaitPid(FPID, @Status, 0);
    gWaitingPID := -1;
    if WaitResult = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to wait for process: ', SysErrorMessage(FpGetErrno()));
      Exit;
    end;

    if WIFSTOPPED(Status) then
    begin
      Sig := WSTOPSIG(Status);

      if Sig = SIGTRAP then
      begin
        DR6 := ReadDebugRegister(6);
        WriteDebugRegister(6, 0);

        if (DR6 and $F) <> 0 then
        begin
          WatchSlot := -1;
          if (DR6 and 1) <> 0 then WatchSlot := 0
          else if (DR6 and 2) <> 0 then WatchSlot := 1
          else if (DR6 and 4) <> 0 then WatchSlot := 2
          else if (DR6 and 8) <> 0 then WatchSlot := 3;

          FLastFiredWatchpoint := WatchSlot;

          if GetRegisters(Regs) then
          begin
            {$IFDEF CPUX86_64}
            FLastBreakpointAddr := Regs.PC;
            FLastBreakpointRBP := Regs.R[X86_RBP];
            {$ENDIF}
            {$IFDEF CPUI386}
            FLastBreakpointAddr := Regs.PC;
            FLastBreakpointRBP := Regs.R[I386_EBP];
            {$ENDIF}
          end;

          if gVerbose then
            WriteLn(StdErr, '[DEBUG] Hardware watchpoint hit: slot ', WatchSlot);
        end
        else
        begin
          if not HandleBreakpointHit() then
          begin
            WriteLn(StdErr, '[ERROR] Failed to handle breakpoint');
            Exit;
          end;
        end;
        Result := True;
        Exit;
      end
      else if Sig = SIGSTOP then
      begin
        gUserInterrupted := False;
        WriteLn('');
        WriteLn(StdErr, '[INFO] Interrupted');
        Result := True;
        Exit;
      end
      else if IsStopSignal(Sig) then
      begin
        WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig), ' (signal ', Sig, ')');
        FPendingSignal := Sig;
        Result := True;
        Exit;
      end
      else
      begin
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Passing through ', SignalName(Sig), ' to process');
        DataSignal := Sig;
      end;
    end
    else if WIFEXITED(Status) then
    begin
      WriteLn(StdErr, '[INFO] Process exited with code ', WEXITSTATUS(Status));
      FAttached := False;
      FPID := -1;
      FPendingSignal := 0;
      Result := True;
      Exit;
    end
    else if WIFSIGNALED(Status) then
    begin
      WriteLn(StdErr, '[INFO] Process terminated by signal ',
              SignalName(WTERMSIG(Status)), ' (', WTERMSIG(Status), ')');
      FAttached := False;
      FPID := -1;
      FPendingSignal := 0;
      Result := True;
      Exit;
    end;
  end;
end;

function TFreeBSDPtraceAdapter.Step: Boolean;
var
  Regs: TRegisters;
  Status: Int32;
  Sig: Int;
  DataSignal: Int32;
  HaveStatus: Boolean;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  DataSignal := 0;

  { On a breakpoint, stepping over it IS the single step }
  if not StepOverBreakpointAtPC(HaveStatus, Status) then
    Exit;

  while True do
  begin
    if not HaveStatus then
    begin
      gUserInterrupted := False;
      if not StepStoppedThread(DataSignal, Status) then
      begin
        WriteLn(StdErr, '[ERROR] Failed to single step: ', SysErrorMessage(LibcErrno()));
        Exit;
      end;
      DataSignal := 0;
    end;
    HaveStatus := False;

    if WIFSTOPPED(Status) then
    begin
      Sig := WSTOPSIG(Status);

      if Sig = SIGTRAP then
      begin
        if gVerbose then WriteLn(StdErr, '[INFO] Step complete');
        { The program now stops here: locals, evaluation and the next step
          anchor on this address, not on the breakpoint hit before the step. }
        if GetRegisters(Regs) then
        begin
          {$IFDEF CPUX86_64}
          FLastBreakpointAddr := Regs.PC;
          FLastBreakpointRBP := Regs.R[X86_RBP];
          {$ENDIF}
          {$IFDEF CPUI386}
          FLastBreakpointAddr := Regs.PC;
          FLastBreakpointRBP := Regs.R[I386_EBP];
          {$ENDIF}
        end;
        Result := True;
        Exit;
      end
      else if Sig = SIGSTOP then
      begin
        gUserInterrupted := False;
        WriteLn('');
        WriteLn(StdErr, '[INFO] Interrupted');
        Result := True;
        Exit;
      end
      else if IsStopSignal(Sig) then
      begin
        WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig),
                ' (signal ', Sig, ') during step');
        FPendingSignal := Sig;
        Result := True;
        Exit;
      end
      else
      begin
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Passing through ', SignalName(Sig), ' during step');
        DataSignal := Sig;
      end;
    end
    else if WIFEXITED(Status) then
    begin
      WriteLn(StdErr, '[INFO] Process exited during step with code ', WEXITSTATUS(Status));
      FAttached := False;
      FPID := -1;
      FPendingSignal := 0;
      Result := True;
      Exit;
    end
    else if WIFSIGNALED(Status) then
    begin
      WriteLn(StdErr, '[INFO] Process terminated during step by signal ',
              SignalName(WTERMSIG(Status)), ' (', WTERMSIG(Status), ')');
      FAttached := False;
      FPID := -1;
      FPendingSignal := 0;
      Result := True;
      Exit;
    end;
  end;
end;

{ Memory access uses PT_IO exclusively.  FreeBSD's PT_READ_D/PT_WRITE_D
  transfer 4-byte ints (unlike Linux's word-sized PTRACE_PEEKDATA), so a
  word-loop ported from Linux corrupts every transfer.  PT_IO takes an
  arbitrary length and does the whole copy in one syscall. }

function TFreeBSDPtraceAdapter.ReadMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;
var
  IO: TPtraceIODesc;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  if Size = 0 then
    Exit(True);

  FillByte(IO, SizeOf(IO), 0);
  IO.piod_op := PIOD_READ_D;
  IO.piod_offs := Pointer(UInt64(Address));
  IO.piod_addr := Buffer;
  IO.piod_len := Size;

  if ptrace(PT_IO, FPID, @IO, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to read memory at $', IntToHex(Address, 16),
            ': ', SysErrorMessage(LibcErrno()));
    Exit;
  end;

  if IO.piod_len <> Size then
  begin
    WriteLn(StdErr, '[ERROR] Short memory read at $', IntToHex(Address, 16),
            ': got ', IO.piod_len, ' of ', Size, ' bytes');
    Exit;
  end;

  Result := True;
end;

function TFreeBSDPtraceAdapter.WriteMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;
var
  IO: TPtraceIODesc;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  if Size = 0 then
    Exit(True);

  FillByte(IO, SizeOf(IO), 0);
  IO.piod_op := PIOD_WRITE_D;
  IO.piod_offs := Pointer(UInt64(Address));
  IO.piod_addr := Buffer;
  IO.piod_len := Size;

  if ptrace(PT_IO, FPID, @IO, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write memory at $', IntToHex(Address, 16),
            ': ', SysErrorMessage(LibcErrno()));
    Exit;
  end;

  if IO.piod_len <> Size then
  begin
    WriteLn(StdErr, '[ERROR] Short memory write at $', IntToHex(Address, 16),
            ': wrote ', IO.piod_len, ' of ', Size, ' bytes');
    Exit;
  end;

  Result := True;
end;

{ Single-byte code patching for INT3 breakpoints.  PT_IO writes through
  read-only text mappings (proc_rwmem handles the protection), so these
  are plain 1-byte transfers. }

function TFreeBSDPtraceAdapter.ReadCodeByte(Address: UInt64; out Value: Byte): Boolean;
begin
  Value := 0;
  Result := ReadMemory(Address, 1, @Value);
end;

function TFreeBSDPtraceAdapter.WriteCodeByte(Address: UInt64; Value: Byte): Boolean;
begin
  Result := WriteMemory(Address, 1, @Value);
end;


{ The debuggee runs natively, so its instruction set is the one this adapter
  is built for }
function TFreeBSDPtraceAdapter.GetCpuArch(): TCpuArch;
begin
  {$IFDEF CPUX86_64}
  Result := caX86_64;
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := caI386;
  {$ENDIF}
  {$IFDEF CPUAARCH64}
  Result := caAArch64;
  {$ENDIF}
  {$IFDEF CPUARM}
  Result := caARM;
  {$ENDIF}
end;

{ End the debuggee and reap it.  A tracee stopped under ptrace does not act on
  SIGKILL until it is continued, so the wait would block: PT_KILL ends it. }
function TFreeBSDPtraceAdapter.KillProcess(): Boolean;
begin
  Result := FPID > 0;
  if not Result then
    Exit;
  ptrace(PT_KILL, FPID, nil, 0);
  FpKill(FPID, SIGKILL);
  FpWaitPid(FPID, nil, 0);
end;

function TFreeBSDPtraceAdapter.GetRegisters(out Regs: TRegisters): Boolean;
var
  FreeBSDRegs: TFreeBSDRegs;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  FillByte(FreeBSDRegs, SizeOf(FreeBSDRegs), 0);

  { FreeBSD PT_GETREGS: addr is ignored, data points to struct reg }
  if ptrace(PT_GETREGS, FPID, @FreeBSDRegs, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get registers: ', SysErrorMessage(LibcErrno()));
    Exit;
  end;

  {$IFDEF CPUX86_64}
  Regs.R[X86_RAX] := FreeBSDRegs.r_rax;
  Regs.R[X86_RBX] := FreeBSDRegs.r_rbx;
  Regs.R[X86_RCX] := FreeBSDRegs.r_rcx;
  Regs.R[X86_RDX] := FreeBSDRegs.r_rdx;
  Regs.R[X86_RSI] := FreeBSDRegs.r_rsi;
  Regs.R[X86_RDI] := FreeBSDRegs.r_rdi;
  Regs.R[X86_RBP] := FreeBSDRegs.r_rbp;
  Regs.SP := FreeBSDRegs.r_rsp;
  Regs.R[X86_R8] := FreeBSDRegs.r_r8;
  Regs.R[X86_R9] := FreeBSDRegs.r_r9;
  Regs.R[X86_R10] := FreeBSDRegs.r_r10;
  Regs.R[X86_R11] := FreeBSDRegs.r_r11;
  Regs.R[X86_R12] := FreeBSDRegs.r_r12;
  Regs.R[X86_R13] := FreeBSDRegs.r_r13;
  Regs.R[X86_R14] := FreeBSDRegs.r_r14;
  Regs.R[X86_R15] := FreeBSDRegs.r_r15;
  Regs.PC := FreeBSDRegs.r_rip;
  Regs.Flags := FreeBSDRegs.r_rflags;
  {$ENDIF}

  {$IFDEF CPUI386}
  Regs.R[I386_EAX] := FreeBSDRegs.r_eax;
  Regs.R[I386_EBX] := FreeBSDRegs.r_ebx;
  Regs.R[I386_ECX] := FreeBSDRegs.r_ecx;
  Regs.R[I386_EDX] := FreeBSDRegs.r_edx;
  Regs.R[I386_ESI] := FreeBSDRegs.r_esi;
  Regs.R[I386_EDI] := FreeBSDRegs.r_edi;
  Regs.R[I386_EBP] := FreeBSDRegs.r_ebp;
  Regs.SP := FreeBSDRegs.r_esp;
  Regs.PC := FreeBSDRegs.r_eip;
  Regs.Flags := FreeBSDRegs.r_eflags;
  {$ENDIF}

  Result := True;
end;

function TFreeBSDPtraceAdapter.SetRegisters(const Regs: TRegisters): Boolean;
var
  FreeBSDRegs: TFreeBSDRegs;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  FillByte(FreeBSDRegs, SizeOf(FreeBSDRegs), 0);

  { Get current registers first to preserve segment registers etc. }
  if ptrace(PT_GETREGS, FPID, @FreeBSDRegs, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get current registers: ', SysErrorMessage(LibcErrno()));
    Exit;
  end;

  {$IFDEF CPUX86_64}
  FreeBSDRegs.r_rax := Regs.R[X86_RAX];
  FreeBSDRegs.r_rbx := Regs.R[X86_RBX];
  FreeBSDRegs.r_rcx := Regs.R[X86_RCX];
  FreeBSDRegs.r_rdx := Regs.R[X86_RDX];
  FreeBSDRegs.r_rsi := Regs.R[X86_RSI];
  FreeBSDRegs.r_rdi := Regs.R[X86_RDI];
  FreeBSDRegs.r_rbp := Regs.R[X86_RBP];
  FreeBSDRegs.r_rsp := Regs.SP;
  FreeBSDRegs.r_r8 := Regs.R[X86_R8];
  FreeBSDRegs.r_r9 := Regs.R[X86_R9];
  FreeBSDRegs.r_r10 := Regs.R[X86_R10];
  FreeBSDRegs.r_r11 := Regs.R[X86_R11];
  FreeBSDRegs.r_r12 := Regs.R[X86_R12];
  FreeBSDRegs.r_r13 := Regs.R[X86_R13];
  FreeBSDRegs.r_r14 := Regs.R[X86_R14];
  FreeBSDRegs.r_r15 := Regs.R[X86_R15];
  FreeBSDRegs.r_rip := Regs.PC;
  FreeBSDRegs.r_rflags := Regs.Flags;
  {$ENDIF}

  {$IFDEF CPUI386}
  FreeBSDRegs.r_eax := Regs.R[I386_EAX];
  FreeBSDRegs.r_ebx := Regs.R[I386_EBX];
  FreeBSDRegs.r_ecx := Regs.R[I386_ECX];
  FreeBSDRegs.r_edx := Regs.R[I386_EDX];
  FreeBSDRegs.r_esi := Regs.R[I386_ESI];
  FreeBSDRegs.r_edi := Regs.R[I386_EDI];
  FreeBSDRegs.r_ebp := Regs.R[I386_EBP];
  FreeBSDRegs.r_esp := Regs.SP;
  FreeBSDRegs.r_eip := Regs.PC;
  FreeBSDRegs.r_eflags := Regs.Flags;
  {$ENDIF}

  if ptrace(PT_SETREGS, FPID, @FreeBSDRegs, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to set registers: ', SysErrorMessage(LibcErrno()));
    Exit;
  end;

  Result := True;
end;

{ Breakpoint management }

function TFreeBSDPtraceAdapter.HandleBreakpointHit: Boolean;
var
  Regs: TRegisters;
  BreakpointAddr: UInt64;
  Idx: Int;
  Status: Int32;
begin
  Result := False;

  if not GetRegisters(Regs) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get registers after breakpoint');
    Exit;
  end;

  {$IFDEF CPUX86_64}
  BreakpointAddr := Regs.PC - 1;
  {$ENDIF}
  {$IFDEF CPUI386}
  BreakpointAddr := Regs.PC - 1;
  {$ENDIF}

  FLastBreakpointAddr := BreakpointAddr;
  {$IFDEF CPUX86_64}
  FLastBreakpointRBP := Regs.R[X86_RBP];
  {$ENDIF}
  {$IFDEF CPUI386}
  FLastBreakpointRBP := Regs.R[I386_EBP];
  {$ENDIF}

  Idx := FindBreakpoint(BreakpointAddr);
  if Idx < 0 then
  begin
    WriteLn(StdErr, '[WARN] Breakpoint hit at unknown address: 0x', IntToHex(BreakpointAddr, 16));
    Exit(True);
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Hit breakpoint at 0x', IntToHex(BreakpointAddr, 16));

  { Back up instruction pointer }
  {$IFDEF CPUX86_64}
  Regs.PC := BreakpointAddr;
  {$ENDIF}
  {$IFDEF CPUI386}
  Regs.PC := BreakpointAddr;
  {$ENDIF}

  if not SetRegisters(Regs) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to restore instruction pointer');
    Exit;
  end;

  { The INT3 stays in place: the stop is reported AT the breakpoint, with
    its instruction not yet run, and Continue or Step runs it on resuming
    (StepOverBreakpointAtPC).  Stepping over it here, before the engine
    looked at the stop, showed the engine the state one instruction on: a
    pushq after a call moved RSP, so RunToReturn took the return for a
    deeper activation and let the program run to its end. }
  Result := True;
end;

function TFreeBSDPtraceAdapter.StepOverBreakpointAtPC(out Stepped: Boolean;
  out Status: Int32): Boolean;
var
  Regs: TRegisters;
  PC: UInt64;
  Idx: Int;
begin
  Result := False;
  Stepped := False;
  Status := 0;
  if not GetRegisters(Regs) then
    Exit;
  {$IFDEF CPUX86_64}
  PC := Regs.PC;
  {$ENDIF}
  {$IFDEF CPUI386}
  PC := Regs.PC;
  {$ENDIF}
  Idx := FindBreakpoint(PC);
  if (Idx < 0) or not FBreakpoints[Idx].Active then
    Exit(True);

  if not WriteCodeByte(PC, FBreakpoints[Idx].OriginalData) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to restore original instruction');
    Exit;
  end;
  if not StepStoppedThread(0, Status) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to single-step over breakpoint');
    Exit;
  end;
  Stepped := True;
  if not WIFSTOPPED(Status) then
    Exit(True);  { the process ended: there is nothing to re-insert into }

  { Clear DR6 in case the stepped instruction triggered a watchpoint }
  WriteDebugRegister(6, 0);
  if not WriteCodeByte(PC, INT3_OPCODE) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to re-insert breakpoint');
    Exit;
  end;
  Result := True;
end;

function TFreeBSDPtraceAdapter.FindBreakpoint(Address: UInt64): Int;
var
  I: Int;
begin
  Result := -1;
  for I := 0 to High(FBreakpoints) do
  begin
    if FBreakpoints[I].Address = Address then
      Exit(I);
  end;
end;

function TFreeBSDPtraceAdapter.SetBreakpoint(Address: UInt64): Boolean;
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
    end
    else
    begin
      if not WriteCodeByte(Address, INT3_OPCODE) then
      begin
        WriteLn(StdErr, '[ERROR] Failed to reactivate breakpoint at $', IntToHex(Address, 16));
        Exit(False);
      end;

      FBreakpoints[Idx].Active := True;
      if gVerbose then
        WriteLn(StdErr, '[INFO] Reactivated breakpoint at $', IntToHex(Address, 16));
      Exit(True);
    end;
  end;

  if not ReadCodeByte(Address, OrigByte) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to read memory for breakpoint at $', IntToHex(Address, 16));
    Exit;
  end;

  BpInfo.Address := Address;
  BpInfo.OriginalData := OrigByte;
  BpInfo.Active := True;

  if not WriteCodeByte(Address, INT3_OPCODE) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to set breakpoint at $', IntToHex(Address, 16));
    Exit;
  end;

  SetLength(FBreakpoints, Length(FBreakpoints) + 1);
  FBreakpoints[High(FBreakpoints)] := BpInfo;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Breakpoint set at $', IntToHex(Address, 16));
  Result := True;
end;

function TFreeBSDPtraceAdapter.RemoveBreakpoint(Address: UInt64): Boolean;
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
  begin
    WriteLn(StdErr, '[WARN] Breakpoint at $', IntToHex(Address, 16), ' already removed');
    Exit(True);
  end;

  if not WriteCodeByte(Address, FBreakpoints[Idx].OriginalData) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to remove breakpoint at $', IntToHex(Address, 16));
    Exit;
  end;

  FBreakpoints[Idx].Active := False;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Breakpoint removed from $', IntToHex(Address, 16));
  Result := True;
end;

function TFreeBSDPtraceAdapter.GetCurrentAddress: UInt64;
var
  Regs: TRegisters;
begin
  Result := 0;
  if not FAttached then Exit;
  if not GetRegisters(Regs) then Exit;
  {$IFDEF CPUX86_64}
  Result := Regs.PC;
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := Regs.PC;
  {$ENDIF}
end;

function TFreeBSDPtraceAdapter.GetFrameBasePointer: UInt64;
var
  Regs: TRegisters;
begin
  Result := 0;
  if not FAttached then Exit;
  if not GetRegisters(Regs) then Exit;
  {$IFDEF CPUX86_64}
  Result := Regs.R[X86_RBP];
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := Regs.R[I386_EBP];
  {$ENDIF}
end;

function TFreeBSDPtraceAdapter.GetLastBreakpointAddress: UInt64;
begin
  Result := FLastBreakpointAddr;
end;

function TFreeBSDPtraceAdapter.GetLastBreakpointRBP: UInt64;
begin
  Result := FLastBreakpointRBP;
end;

function TFreeBSDPtraceAdapter.SetCommandLineArgs(const Args: array of String): Boolean;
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

{ Debug register access via PT_GETDBREGS/PT_SETDBREGS }

function TFreeBSDPtraceAdapter.ReadDebugRegister(RegIndex: Int): UInt64;
var
  DBregs: TFreeBSDDBregs;
begin
  Result := 0;
  FillByte(DBregs, SizeOf(DBregs), 0);
  if ptrace(PT_GETDBREGS, FPID, @DBregs, 0) = -1 then
    Exit;
  {$IFDEF CPUX86_64}
  Result := DBregs.dr[RegIndex];
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := DBregs.dr[RegIndex];
  {$ENDIF}
end;

function TFreeBSDPtraceAdapter.WriteDebugRegister(RegIndex: Int;
  Value: UInt64): Boolean;
var
  DBregs: TFreeBSDDBregs;
begin
  Result := False;
  FillByte(DBregs, SizeOf(DBregs), 0);
  if ptrace(PT_GETDBREGS, FPID, @DBregs, 0) = -1 then
    Exit;
  {$IFDEF CPUX86_64}
  DBregs.dr[RegIndex] := Value;
  {$ENDIF}
  {$IFDEF CPUI386}
  DBregs.dr[RegIndex] := UInt32(Value);
  {$ENDIF}
  Result := ptrace(PT_SETDBREGS, FPID, @DBregs, 0) <> -1;
end;

function TFreeBSDPtraceAdapter.SetWatchpoint(Address: UInt64; Size: Byte;
  WatchType: TWatchpointType): Int;
var
  Slot: Int;
  DR7, EnableBit, CondBits, LenBits: UInt64;
  LenCode, CondCode: UInt64;
begin
  Result := -1;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  Slot := -1;
  for Result := 0 to 3 do
    if not FWatchSlots[Result].Active then
    begin
      Slot := Result;
      Break;
    end;

  if Slot = -1 then
  begin
    WriteLn(StdErr, '[ERROR] All 4 hardware watchpoint slots are in use');
    Result := -1;
    Exit;
  end;

  case Size of
    1: LenCode := 0;
    2: LenCode := 1;
    4: LenCode := 3;
    8: LenCode := 2;
  else
    WriteLn(StdErr, '[ERROR] Unsupported watchpoint size: ', Size, ' (must be 1, 2, 4, or 8)');
    Result := -1;
    Exit;
  end;

  case WatchType of
    wtWrite:     CondCode := 1;
    wtReadWrite: CondCode := 3;
  end;

  if not WriteDebugRegister(Slot, Address) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write watchpoint address to DR', Slot);
    Result := -1;
    Exit;
  end;

  DR7 := ReadDebugRegister(7);

  EnableBit := UInt64(1) shl (2 * Slot);
  CondBits := CondCode shl (16 + 4 * Slot);
  LenBits := LenCode shl (18 + 4 * Slot);

  DR7 := DR7 or EnableBit or CondBits or LenBits;

  if not WriteDebugRegister(7, DR7) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write DR7 control register');
    Result := -1;
    Exit;
  end;

  FWatchSlots[Slot].Address := Address;
  FWatchSlots[Slot].Size := Size;
  FWatchSlots[Slot].Active := True;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Watchpoint set in slot ', Slot,
            ' at 0x', IntToHex(Address, 16), ' size=', Size);

  Result := Slot;
end;

function TFreeBSDPtraceAdapter.ClearWatchpoint(Slot: Int): Boolean;
var
  DR7, Mask: UInt64;
begin
  Result := False;

  if (Slot < 0) or (Slot > 3) then
  begin
    WriteLn(StdErr, '[ERROR] Invalid watchpoint slot: ', Slot);
    Exit;
  end;

  if not FWatchSlots[Slot].Active then
  begin
    if gVerbose then WriteLn(StdErr, '[INFO] Watchpoint slot ', Slot, ' already inactive');
    Result := True;
    Exit;
  end;

  DR7 := ReadDebugRegister(7);
  Mask := not (UInt64($3) shl (2 * Slot) or UInt64($F) shl (16 + 4 * Slot));
  DR7 := DR7 and Mask;

  if not WriteDebugRegister(7, DR7) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to clear DR7 for slot ', Slot);
    Exit;
  end;

  WriteDebugRegister(Slot, 0);

  FWatchSlots[Slot].Active := False;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Watchpoint slot ', Slot, ' cleared');

  Result := True;
end;

function TFreeBSDPtraceAdapter.GetFiredWatchpoint: Int;
begin
  Result := FLastFiredWatchpoint;
end;

function TFreeBSDPtraceAdapter.InjectCall(MethodAddr, SelfPtr: UInt64;
  ManagedReturn: Boolean; out RetValue: UInt64): Boolean;
{$IFDEF CPUX86_64}
const
  MAX_ITERATIONS = 1000;
var
  SavedRegs, NewRegs, RetRegs: TRegisters;
  SentinelAddr: UInt64;
  OrigByte: Byte;
  NewRSP, ResultBufAddr: UInt64;
  ReturnAddr: UInt64;
  ZeroBuf: UInt64;
  Status: Int32;
  Iterations: Int;
  StoppedAddr: UInt64;
  BpIdx: Int;
  Held: TLwpIdArray;
begin
  Result := False;
  RetValue := 0;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: not attached to any process');
    Exit;
  end;

  if not GetRegisters(SavedRegs) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to save registers');
    Exit;
  end;

  SentinelAddr := SavedRegs.PC;

  if not ReadCodeByte(SentinelAddr, OrigByte) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to read memory at sentinel');
    Exit;
  end;

  if not WriteCodeByte(SentinelAddr, INT3_OPCODE) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to write INT3 sentinel');
    Exit;
  end;

  NewRSP := (SavedRegs.SP - 128 - 8) and UInt64($FFFFFFFFFFFFFFF0);

  ResultBufAddr := 0;
  if ManagedReturn then
  begin
    ResultBufAddr := NewRSP - 8;
    NewRSP := (NewRSP - 16) and UInt64($FFFFFFFFFFFFFFF0);
    ZeroBuf := 0;
    if not WriteMemory(ResultBufAddr, 8, @ZeroBuf) then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to zero result buffer');
      WriteCodeByte(SentinelAddr, OrigByte);
      Exit;
    end;
  end;

  ReturnAddr := SentinelAddr;
  if not WriteMemory(NewRSP, 8, @ReturnAddr) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to write return address');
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
    WriteLn(StdErr, '[ERROR] InjectCall: failed to set registers');
    WriteCodeByte(SentinelAddr, OrigByte);
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] InjectCall: calling $', IntToHex(MethodAddr, 16),
            ' Self=$', IntToHex(SelfPtr, 16),
            ' RSP=$', IntToHex(NewRSP, 16));

  { The call runs on the stopped thread alone: another thread would run the
    program on while it ran, and could stop in place of the sentinel }
  Held := SuspendOtherThreads();
  Iterations := 0;
  repeat
    if ptrace(PT_CONTINUE, FPID, Pointer(1), 0) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to continue');
      Break;
    end;

    if FpWaitPid(FPID, @Status, 0) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to wait');
      Break;
    end;

    if WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: process terminated during injection');
      FAttached := False;
      FPID := -1;
      Exit;
    end;

    if not WIFSTOPPED(Status) then
      Break;

    if not GetRegisters(RetRegs) then
      Break;
    StoppedAddr := RetRegs.PC - 1;

    if StoppedAddr = SentinelAddr then
    begin
      RetValue := RetRegs.R[X86_RAX];
      if ManagedReturn then
        RetValue := ResultBufAddr;
      Result := True;
      Break;
    end;

    BpIdx := FindBreakpoint(StoppedAddr);
    if BpIdx >= 0 then
    begin
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] InjectCall: hit user breakpoint at $',
                IntToHex(StoppedAddr, 16), ' — stepping past');
      RetRegs.PC := StoppedAddr;
      SetRegisters(RetRegs);
      WriteCodeByte(StoppedAddr, FBreakpoints[BpIdx].OriginalData);
      { the other threads are held for the whole call already }
      ptrace(PT_STEP, FPID, Pointer(1), 0);
      FpWaitPid(FPID, @Status, 0);
      WriteDebugRegister(6, 0);
      WriteCodeByte(StoppedAddr, INT3_OPCODE);
    end
    else
    begin
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] InjectCall: unexpected stop at $',
                IntToHex(StoppedAddr, 16), ' signal=', WSTOPSIG(Status));
    end;

    Inc(Iterations);
  until Iterations >= MAX_ITERATIONS;

  if Iterations >= MAX_ITERATIONS then
    WriteLn(StdErr, '[ERROR] InjectCall: timeout - iteration limit reached');

  ResumeThreads(Held);
  WriteCodeByte(SentinelAddr, OrigByte);
  SetRegisters(SavedRegs);

  if gVerbose and Result then
    WriteLn(StdErr, '[DEBUG] InjectCall: completed, RetValue=$', IntToHex(RetValue, 16));
end;
{$ELSE}
begin
  Result := False;
  RetValue := 0;
  WriteLn(StdErr, '[ERROR] InjectCall: only supported on x86_64');
end;
{$ENDIF}

function TFreeBSDPtraceAdapter.SendInterrupt: Boolean;
begin
  Result := False;
  if (FPID <= 0) or (not FAttached) then
    Exit;
  FpKill(FPID, SIGSTOP);
  Result := True;
end;

{ Load base discovery.  The engine only calls GetLoadBase for ET_DYN (PIE)
  binaries — a static ET_EXEC (the Blaise default on FreeBSD) never reaches
  here because its OPDF addresses are absolute and need no slide.

  Primary path is the kern.proc.vmmap sysctl, which works whether or not
  procfs is mounted (FreeBSD does not mount /proc by default).  The vmmap
  returns a packed array of kinfo_vmentry records; each record's actual
  length is its leading kve_structsize field.  We use only the fields whose
  offsets have been stable since FreeBSD 10 (kve_start at +8, kve_offset at
  +24, and kve_path at +136: KINFO_VMENTRY_SIZE is 1160 = 136 + PATH_MAX).
  The kernel packs each record, cutting kve_path to the path's own length
  and kve_structsize with it, so kve_path cannot be found from the record's
  end.
  The load base is the lowest mapping of the binary with file offset 0. }

function TFreeBSDPtraceAdapter.GetLoadBase(const BinaryPath: String): UInt64;
const
  KVE_START_OFS = 8;
  KVE_OFFSET_OFS = 24;
  KVE_PATH_OFS = 136;
var
  Mib: array[0..3] of Int32;
  Buf: array of Byte;
  Len: UInt64;
  P: UInt64;
  StructSize: Int32;
  KStart, KOffset: UInt64;
  EntryPath, BinaryBaseName: String;
  Lines: TList<String>;
  Line, AddrStr: String;
  SpacePos, L: Int;
begin
  Result := 0;

  if FPID <= 0 then
    Exit;

  BinaryBaseName := ExtractFileName(BinaryPath);

  Mib[0] := CTL_KERN;
  Mib[1] := KERN_PROC;
  Mib[2] := KERN_PROC_VMMAP;
  Mib[3] := FPID;

  Len := 0;
  if (c_sysctl(@Mib[0], 4, nil, Len, nil, 0) = 0) and (Len > 0) then
  begin
    { The map can grow between the size probe and the fetch; pad generously. }
    SetLength(Buf, Len + Len div 2 + 4096);
    Len := Length(Buf);
    if c_sysctl(@Mib[0], 4, @Buf[0], Len, nil, 0) = 0 then
    begin
      P := 0;
      while P + 32 <= Len do
      begin
        StructSize := PInt32(@Buf[P])^;
        if (StructSize <= 0) or (P + UInt64(StructSize) > Len) then
          Break;
        if StructSize > KVE_PATH_OFS then
        begin
          KStart := PUInt64(@Buf[P + KVE_START_OFS])^;
          KOffset := PUInt64(@Buf[P + KVE_OFFSET_OFS])^;
          EntryPath := string(PChar(@Buf[P + KVE_PATH_OFS]));
          if (KOffset = 0) and (EntryPath <> '') and
             (ExtractFileName(EntryPath) = BinaryBaseName) then
          begin
            Result := KStart;
            Break;
          end;
        end;
        Inc(P, UInt64(StructSize));
      end;
    end;
  end;

  if Result <> 0 then
  begin
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] Load base from kern.proc.vmmap: $', IntToHex(Result, 16));
    Exit;
  end;

  { Fallback: procfs text map, if the user has procfs mounted.  Line format:
    0x<start> 0x<end> resident privres obj perms ... vnode /path/to/file ...
    Entries are sorted by address; the first line naming the binary is its
    lowest mapping. }
  Lines := SplitLines(ReadFile('/proc/' + IntToStr(FPID) + '/map'));
  for L := 0 to Lines.Count - 1 do
  begin
    Line := Lines[L];
    if Pos('/' + BinaryBaseName, Line) < 0 then
      Continue;
    SpacePos := Pos(' ', Line);
    if (SpacePos > 2) and (Copy(Line, 0, 2) = '0x') then
    begin
      AddrStr := Copy(Line, 2, SpacePos - 2);
      if not TryStrToUInt64('$' + AddrStr, Result) then
        Result := 0;
      Break;
    end;
  end;

  if gVerbose and (Result <> 0) then
    WriteLn(StdErr, '[DEBUG] Load base from /proc/map: $', IntToHex(Result, 16));
end;

function TFreeBSDPtraceAdapter.GetTLSBase: UInt64;
{$IFDEF CPUX86_64}
var
  Base: UInt64;
begin
  Result := 0;
  if (FPID <= 0) or (not FAttached) then
    Exit;
  Base := 0;
  { PT_GETFSBASE stores the tracee's %fs base into the addr operand }
  if ptrace(PT_GETFSBASE, FPID, @Base, 0) = -1 then
  begin
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] PT_GETFSBASE failed: ', SysErrorMessage(LibcErrno()));
    Exit;
  end;
  Result := Base;
  if gVerbose then
    WriteLn(StdErr, '[DEBUG] TLS base (fsbase): $', IntToHex(Result, 16));
end;
{$ELSE}
begin
  { i386: the TLS base lives in %gs; PT_GETGSBASE exists but the i386 code
    paths of this adapter are untested — not implemented yet. }
  Result := 0;
end;
{$ENDIF}

{$ENDIF} { FREEBSD }

end.
