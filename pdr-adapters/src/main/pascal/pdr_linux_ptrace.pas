{
  PDR Debugger - Linux Ptrace Adapter

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Platform-specific process control implementation for Linux using ptrace.
}
unit pdr_linux_ptrace;

{$mode objfpc}{$H+}

interface

{$IFDEF LINUX}

uses
  SysUtils, BaseUnix, Unix, pdr_ports;

type
  { Breakpoint information }
  TBreakpointInfo = record
    Address: QWord;
    OriginalData: cLong;  // Original instruction data
    Active: Boolean;
  end;

  { One traced thread (LWP).  Linux ptrace traces threads, not processes:
    a stop pauses only the thread that trapped, so the adapter keeps every
    thread of the program here and stops and resumes them together. }
  TLinuxThreadInfo = record
    Tid: TPid;
    Running: Boolean;     // resumed, and no stop of it collected since
    StopSent: Boolean;    // a SIGSTOP we sent (or a new thread's first stop) is still to arrive
    NeedsSetup: Boolean;  // new thread: give it the watchpoint registers at its first stop
    PendingSig: Integer;  // signal to deliver when it is next resumed
    HasEvent: Boolean;    // a stop to report, collected while stopping the others
    EventStatus: cInt;
    EventDR6: QWord;
  end;

  { Watchpoint slot info }
  TWatchSlotInfo = record
    Address: QWord;
    Size: Byte;
    Active: Boolean;
  end;

  { Linux ptrace implementation of IProcessController }
  TLinuxPtraceAdapter = class(TObject, IProcessController)
  private
    FPID: Integer;              // the process (thread group, = its main thread)
    FTid: TPid;                 // the current thread: registers, steps and resumes act on it
    FThreads: array of TLinuxThreadInfo;
    FDR7: QWord;                // DR7 as every thread carries it (watchpoints are per thread)
    FAttached: Boolean;
    FBreakpoints: array of TBreakpointInfo;
    FLastBreakpointAddr: QWord;  // Address of last breakpoint hit (before handling)
    FLastBreakpointRBP: QWord;   // Frame base pointer saved at last breakpoint hit
    FCommandLineArgs: array of String;  // Command-line arguments for the program
    FWatchSlots: array[0..3] of TWatchSlotInfo;
    FLastFiredWatchpoint: Integer;  // -1 = none, 0-3 = slot
    FPendingSignal: Integer;       // Signal to deliver on next continue (0 = none)
    FRedirectChildIO: Boolean;     // Redirect child stdin/stdout/stderr to /dev/null

    { Signal classification helpers }
    function IsStopSignal(Sig: Integer): Boolean;
    function SignalName(Sig: Integer): String;

    { Breakpoint management helpers }
    function FindBreakpoint(Address: QWord): Integer;
    function GetOriginalData(Address: QWord): cLong;
    function HandleBreakpointHit: Boolean;

    { Threads }
    function ThreadIndex(ATid: TPid): Integer;
    function AddThread(ATid: TPid; ARunning: Boolean): Integer;
    procedure RemoveThread(ATid: TPid);
    procedure ProcessGone;
    procedure SetupThread(Idx: Integer);
    function WriteDebugRegisterTo(ATid: TPid; RegIndex: Integer; Value: QWord): Boolean;
    function WriteDebugRegisterAll(RegIndex: Integer; Value: QWord): Boolean;
    function WaitAny(out Status: cInt): TPid;
    function WaitThread(ATid: TPid; out Status: cInt): TPid;
    procedure NoteClone(AParent: TPid);
    procedure CollectStop(Idx: Integer; Status: cInt);
    procedure FlushStopSignal(Idx: Integer);
    procedure StopOtherThreads;
    procedure ResumeAllThreads;
    function ReportStop(Sig: Integer; DR6: QWord): Boolean;
    { Resuming from a breakpoint: when the program counter is on an active
      breakpoint, run the instruction under it (restore, single-step,
      re-insert).  Stepped says whether it did; Status is the wait status of
      that step.  A stop is reported AT the breakpoint, with the instruction
      not yet run, and stepped over only here, when the program resumes --
      as the macOS adapter does. }
    function StepOverBreakpointAtPC(out Stepped: Boolean; out Status: cInt): Boolean;

    { Debug register helpers }
    function ReadDebugRegister(RegIndex: Integer): QWord;
    function WriteDebugRegister(RegIndex: Integer; Value: QWord): Boolean;
  public
    constructor Create;
    destructor Destroy; override;

    { IProcessController implementation }
    function Launch(const BinaryPath: String): Boolean;
    function Attach(PID: Integer): Boolean;
    function Detach: Boolean;
    function Resume: Boolean;
    function Step: Boolean;
    function ReadMemory(Address: QWord; Size: Cardinal; out Buffer): Boolean;
    function WriteMemory(Address: QWord; Size: Cardinal; const Buffer): Boolean;
    function GetCpuArch(): TCpuArch;
    function KillProcess(): Boolean;
    function GetRegisters(out Regs: TRegisters): Boolean;
    function SetRegisters(const Regs: TRegisters): Boolean;
    function SetBreakpoint(Address: QWord): Boolean;
    function RemoveBreakpoint(Address: QWord): Boolean;
    function GetCurrentAddress: QWord;
    function GetFrameBasePointer: QWord;

    { Get the address of the last breakpoint that was hit (before handling) }
    function GetLastBreakpointAddress: QWord;

    { Get the frame base pointer saved at last breakpoint hit (before single-step) }
    function GetLastBreakpointRBP: QWord;

    { Set command-line arguments for program }
    function SetCommandLineArgs(const Args: array of String): Boolean;

    { Hardware watchpoints }
    function SetWatchpoint(Address: QWord; Size: Byte;
      WatchType: TWatchpointType): Integer;
    function ClearWatchpoint(Slot: Integer): Boolean;
    function GetFiredWatchpoint: Integer;

    { Method call injection }
    function InjectCall(MethodAddr, SelfPtr: QWord;
      ManagedReturn: Boolean; out RetValue: QWord): Boolean;

    function SendInterrupt: Boolean;

    { Read the load base address from /proc/<pid>/maps for PIE/ASLR support.
      Returns the start address of the first executable mapping matching
      BinaryPath. Returns 0 if not found or on error. }
    function GetLoadBase(const BinaryPath: String): QWord;
    function GetTLSBase: QWord;

    property PID: Integer read FPID;
    property IsAttached: Boolean read FAttached;
    property RedirectChildIO: Boolean read FRedirectChildIO write FRedirectChildIO;
  end;

{$ENDIF}

implementation

{$IFDEF LINUX}

const
  { ptrace request codes }
  PTRACE_TRACEME    = 0;
  PTRACE_PEEKTEXT   = 1;
  PTRACE_PEEKDATA   = 2;
  PTRACE_PEEKUSER   = 3;
  PTRACE_POKETEXT   = 4;
  PTRACE_POKEDATA   = 5;
  PTRACE_POKEUSER   = 6;
  PTRACE_CONT       = 7;
  PTRACE_KILL       = 8;
  PTRACE_SINGLESTEP = 9;
  PTRACE_GETREGS    = 12;
  PTRACE_SETREGS    = 13;
  PTRACE_ATTACH     = 16;
  PTRACE_DETACH     = 17;
  PTRACE_SYSCALL    = 24;
  PTRACE_SETOPTIONS = $4200;
  PTRACE_GETEVENTMSG = $4201;
  PTRACE_GETSIGINFO = $4202;
  PTRACE_SETSIGINFO = $4203;

  { ptrace options and events }
  PTRACE_O_TRACECLONE = $8;
  PTRACE_EVENT_CLONE = 3;

  { waitpid: wait for every child, threads (clone children) included }
  WAIT_ALL = $40000000;  // __WALL

  { Offset of u_debugreg[0] in struct user (x86_64 Linux) }
  DR_OFFSET_BASE = 848;

  { Signal numbers }
  SIGHUP    = 1;
  SIGINT    = 2;
  SIGQUIT   = 3;
  SIGILL    = 4;
  SIGTRAP   = 5;
  SIGABRT   = 6;
  SIGBUS    = 7;
  SIGFPE    = 8;
  SIGKILL   = 9;
  SIGSEGV   = 11;
  SIGPIPE   = 13;
  SIGALRM   = 14;
  SIGTERM   = 15;
  SIGSTOP   = 19;
  SIGTSTP   = 20;
  SIGWINCH  = 28;

{ External ptrace function }
function ptrace(request: cInt; pid: TPid; addr: Pointer; data: Pointer): cLong; cdecl; external 'c' name 'ptrace';

{ C errno — ptrace is linked from libc, so it sets the C errno, not FPC's internal one }
function __errno_location: PLongInt; cdecl; external 'c' name '__errno_location';

{ Signal one thread of a thread group }
function c_tgkill(tgid, tid: TPid; sig: cInt): cInt; cdecl; external 'c' name 'tgkill';

{ External setpgid function }
function c_setpgid(pid: TPid; pgid: TPid): cInt; cdecl; external 'c' name 'setpgid';

var
  { Ctrl+C support: unit-level state for SIGINT handler }
  gWaitingPID: TPid = -1;           { PID of tracee we are blocked waiting on; -1 = not waiting }
  gUserInterrupted: Boolean = False; { Set True by SIGINT handler }

procedure HandleSIGINT(Sig: cInt); cdecl;
begin
  gUserInterrupted := True;
  if gWaitingPID > 0 then
    FpKill(gWaitingPID, SIGSTOP);
end;

{ TLinuxPtraceAdapter }

constructor TLinuxPtraceAdapter.Create;
var
  I: Integer;
  SigAct, OldAct: SigActionRec;
begin
  inherited Create;
  FPID := -1;
  FAttached := False;
  FLastBreakpointAddr := 0;
  FLastFiredWatchpoint := -1;
  FPendingSignal := 0;
  FRedirectChildIO := False;
  for I := 0 to 3 do
    FWatchSlots[I].Active := False;

  { Install SIGINT handler so Ctrl+C interrupts the tracee instead of killing pdr }
  FillChar(SigAct, SizeOf(SigAct), 0);
  SigAct.sa_handler := SigActionHandler(@HandleSIGINT);
  SigAct.sa_flags := SA_RESTART;  { FpWaitPid restarts; handler sends SIGSTOP to wake it }
  FpSigAction(SIGINT, @SigAct, @OldAct);
end;

destructor TLinuxPtraceAdapter.Destroy;
begin
  if FAttached then
    Detach;
  inherited Destroy;
end;

function TLinuxPtraceAdapter.IsStopSignal(Sig: Integer): Boolean;
begin
  { Signals that indicate a real problem — stop and report to user }
  case Sig of
    SIGSEGV, SIGFPE, SIGILL, SIGBUS, SIGABRT:
      Result := True;
  else
    Result := False;
  end;
end;

function TLinuxPtraceAdapter.SignalName(Sig: Integer): String;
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
    SIGWINCH: Result := 'SIGWINCH';
  else
    Result := 'SIG' + IntToStr(Sig);
  end;
end;

function TLinuxPtraceAdapter.Launch(const BinaryPath: String): Boolean;
var
  ChildPID: TPid;
  Status: cInt;
  Args: array of PChar;
  I: Integer;
  NullFD: cInt;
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

  // Fork a child process
  ChildPID := FpFork;

  if ChildPID = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to fork: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  if ChildPID = 0 then
  begin
    // Child process - enable tracing and exec the target program

    // Put child in its own process group so terminal Ctrl+C
    // only goes to pdr, not the tracee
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

    if ptrace(PTRACE_TRACEME, 0, nil, nil) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Child: Failed to enable tracing');
      fpExit(1);
    end;

    // Prepare arguments - include program name and any command-line arguments
    SetLength(Args, Length(FCommandLineArgs) + 2);  // +1 for program name, +1 for nil terminator
    Args[0] := PChar(BinaryPath);
    for I := 0 to High(FCommandLineArgs) do
      Args[I + 1] := PChar(FCommandLineArgs[I]);
    Args[Length(Args) - 1] := nil;  // Null-terminate the array

    // Execute the target program
    FpExecV(PChar(BinaryPath), @Args[0]);

    // If execv returns, it failed
    WriteLn(StdErr, '[ERROR] Child: Failed to exec: ', SysErrorMessage(fpgeterrno));
    fpExit(1);
  end
  else
  begin
    // Parent process - wait for child to stop at exec
    if gVerbose then
      WriteLn(StdErr, '[INFO] Child process created with PID ', ChildPID);

    gWaitingPID := ChildPID;
    gUserInterrupted := False;
    if FpWaitPid(ChildPID, @Status, 0) = -1 then
    begin
      gWaitingPID := -1;
      WriteLn(StdErr, '[ERROR] Failed to wait for child process: ', SysErrorMessage(fpgeterrno));
      Exit;
    end;
    gWaitingPID := -1;

    // Check if child stopped due to SIGTRAP (from ptrace)
    if not WIFSTOPPED(Status) then
    begin
      WriteLn(StdErr, '[ERROR] Child process did not stop as expected');
      Exit;
    end;

    FPID := ChildPID;
    FAttached := True;
    { Trace every thread the program creates: each is attached as it is
      cloned and starts with a SIGSTOP. }
    if ptrace(PTRACE_SETOPTIONS, ChildPID, nil, Pointer(PtrUInt(PTRACE_O_TRACECLONE))) = -1 then
      WriteLn(StdErr, '[WARN] Failed to trace new threads: ', SysErrorMessage(fpgeterrno));
    SetLength(FThreads, 0);
    AddThread(ChildPID, False);
    FTid := ChildPID;

    if gVerbose then
    begin
      WriteLn(StdErr, '[INFO] Child process stopped at entry point');
      WriteLn(StdErr, '[INFO] Debugger has control (process is paused)');
    end;
    Result := True;
  end;
end;

function TLinuxPtraceAdapter.Attach(PID: Integer): Boolean;
var
  Status: cInt;
  SR: TSearchRec;
  Tid: TPid;
  Added: Boolean;
begin
  Result := False;

  if FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Already attached to PID ', FPID);
    Exit;
  end;

  FPID := PID;
  FTid := PID;
  SetLength(FThreads, 0);

  { Linux ptrace attaches one thread at a time: attach every thread in
    /proc/<pid>/task, and scan again until no new one has appeared. }
  repeat
    Added := False;
    if FindFirst('/proc/' + IntToStr(PID) + '/task/*', faDirectory, SR) = 0 then
    begin
      repeat
        Tid := StrToIntDef(SR.Name, -1);
        if (Tid > 0) and (ThreadIndex(Tid) < 0) then
        begin
          if ptrace(PTRACE_ATTACH, Tid, nil, nil) = -1 then
          begin
            if Tid = PID then
            begin
              WriteLn(StdErr, '[ERROR] Failed to attach to process ', PID, ': ',
                      SysErrorMessage(fpgeterrno));
              FindClose(SR);
              FPID := -1;
              FTid := -1;
              Exit;
            end;
            System.Resume;  { the thread ended meanwhile }
          end;
          if FpWaitPid(Tid, @Status, WAIT_ALL) = -1 then
            System.Resume;
          ptrace(PTRACE_SETOPTIONS, Tid, nil, Pointer(PtrUInt(PTRACE_O_TRACECLONE)));
          AddThread(Tid, False);
          Added := True;
        end;
      until FindNext(SR) <> 0;
      FindClose(SR);
    end;
  until not Added;

  if ThreadIndex(PID) < 0 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to attach to process ', PID);
    for Tid := 0 to High(FThreads) do
      ptrace(PTRACE_DETACH, FThreads[Tid].Tid, nil, nil);
    ProcessGone;
    Exit;
  end;

  FAttached := True;
  WriteLn(StdErr, '[INFO] Successfully attached to PID ', FPID);
  Result := True;
end;

function TLinuxPtraceAdapter.Detach: Boolean;
var
  I, R: Integer;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[WARN] Not attached to any process');
    Exit(True);
  end;

  { Every thread must be stopped, with no SIGSTOP of ours still pending:
    one delivered after the detach would stop the whole program. }
  StopOtherThreads;

  // Remove all breakpoints before detaching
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

  { A watchpoint left armed would trap the detached program }
  if FDR7 <> 0 then
  begin
    for I := 0 to High(FThreads) do
    begin
      WriteDebugRegisterTo(FThreads[I].Tid, 7, 0);
      for R := 0 to 3 do
        WriteDebugRegisterTo(FThreads[I].Tid, R, 0);
    end;
    FDR7 := 0;
    for I := 0 to 3 do
      FWatchSlots[I].Active := False;
  end;

  for I := 0 to High(FThreads) do
    if FThreads[I].Tid <> FPID then
      ptrace(PTRACE_DETACH, FThreads[I].Tid, nil, Pointer(PtrUInt(FThreads[I].PendingSig)));
  I := ThreadIndex(FPID);
  if (I >= 0) and (ptrace(PTRACE_DETACH, FPID, nil, Pointer(PtrUInt(FThreads[I].PendingSig))) = -1) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to detach from process: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Detached from PID ', FPID);
  FAttached := False;
  ProcessGone;
  Result := True;
end;

{ Threads

  Inside this class a bare Continue calls the Continue method, not the
  loop statement: loops here write System.Resume. }

function TLinuxPtraceAdapter.ThreadIndex(ATid: TPid): Integer;
var
  I: Integer;
begin
  for I := 0 to High(FThreads) do
    if FThreads[I].Tid = ATid then
      Exit(I);
  Result := -1;
end;

function TLinuxPtraceAdapter.AddThread(ATid: TPid; ARunning: Boolean): Integer;
begin
  Result := Length(FThreads);
  SetLength(FThreads, Result + 1);
  FillChar(FThreads[Result], SizeOf(TLinuxThreadInfo), 0);
  FThreads[Result].Tid := ATid;
  { A thread found running is a new one: its first stop is a SIGSTOP from
    the kernel, after which it needs the watchpoint registers. }
  FThreads[Result].Running := ARunning;
  FThreads[Result].StopSent := ARunning;
  FThreads[Result].NeedsSetup := ARunning;
  if gVerbose and ARunning then
    WriteLn(StdErr, '[DEBUG] New thread ', ATid);
end;

procedure TLinuxPtraceAdapter.RemoveThread(ATid: TPid);
var
  I, J: Integer;
begin
  I := ThreadIndex(ATid);
  if I < 0 then
    Exit;
  for J := I to High(FThreads) - 1 do
    FThreads[J] := FThreads[J + 1];
  SetLength(FThreads, Length(FThreads) - 1);
  if ATid = FTid then
    FTid := FPID;
  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Thread ', ATid, ' exited');
end;

procedure TLinuxPtraceAdapter.ProcessGone;
begin
  FAttached := False;
  FPID := -1;
  FTid := -1;
  FPendingSignal := 0;
  SetLength(FThreads, 0);
end;

function TLinuxPtraceAdapter.WriteDebugRegisterTo(ATid: TPid; RegIndex: Integer;
  Value: QWord): Boolean;
begin
  Result := ptrace(PTRACE_POKEUSER, ATid,
    Pointer(PtrUInt(DR_OFFSET_BASE + RegIndex * 8)),
    Pointer(PtrUInt(Value))) <> -1;
end;

procedure TLinuxPtraceAdapter.SetupThread(Idx: Integer);
var
  Slot: Integer;
begin
  FThreads[Idx].NeedsSetup := False;
  if FDR7 = 0 then
    Exit;
  { Debug registers are per thread and a clone does not inherit them }
  for Slot := 0 to 3 do
    if FWatchSlots[Slot].Active then
      WriteDebugRegisterTo(FThreads[Idx].Tid, Slot, FWatchSlots[Slot].Address);
  WriteDebugRegisterTo(FThreads[Idx].Tid, 7, FDR7);
end;

function TLinuxPtraceAdapter.WaitAny(out Status: cInt): TPid;
begin
  gWaitingPID := FPID;
  Result := FpWaitPid(-1, @Status, WAIT_ALL);
  gWaitingPID := -1;
  if Result = -1 then
    WriteLn(StdErr, '[ERROR] Failed to wait for process: ', SysErrorMessage(fpgeterrno));
end;

{ Wait until ATid reports, or the process ends (the main thread's exit is
  returned whatever ATid is).  Every other thread's report on the way is
  recorded: an exit, a new thread's first stop, a clone. }
function TLinuxPtraceAdapter.WaitThread(ATid: TPid; out Status: cInt): TPid;
var
  Idx: Integer;
begin
  repeat
    Result := WaitAny(Status);
    if (Result = -1) or (Result = ATid) then
      Exit;
    if WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      if Result = FPID then
        Exit;
      RemoveThread(Result);
      System.Resume;
    end;
    if not WIFSTOPPED(Status) then
      System.Resume;
    Idx := ThreadIndex(Result);
    if Idx < 0 then
      Idx := AddThread(Result, True);
    CollectStop(Idx, Status);
  until False;
end;

{ AParent stopped on a clone: the new thread is traced already and will
  report a SIGSTOP as its first stop (which may have been seen first). }
procedure TLinuxPtraceAdapter.NoteClone(AParent: TPid);
var
  Msg: culong;
begin
  Msg := 0;
  if ptrace(PTRACE_GETEVENTMSG, AParent, nil, @Msg) = -1 then
    Exit;
  if ThreadIndex(TPid(Msg)) < 0 then
    AddThread(TPid(Msg), True);
end;

{ Record a stop of a thread that is not the one being reported: it stays
  stopped until the others are resumed.  A breakpoint it hit is undone (its
  PC goes back onto the INT3, to be hit again on resuming); any other stop
  worth reporting is kept for the next Continue. }
procedure TLinuxPtraceAdapter.CollectStop(Idx: Integer; Status: cInt);
var
  Sig: Integer;
  DR6: QWord;
  Regs: TRegisters;
  SaveTid: TPid;
  Bp: Integer;
begin
  FThreads[Idx].Running := False;
  if (Status shr 16) = PTRACE_EVENT_CLONE then
    NoteClone(FThreads[Idx].Tid)
  else if (Status shr 16) = 0 then
  begin
    Sig := WSTOPSIG(Status);
    if (Sig = SIGSTOP) and FThreads[Idx].StopSent then
      FThreads[Idx].StopSent := False
    else if Sig = SIGSTOP then
      { a stray SIGSTOP (a second one after an interrupt): nothing to do }
    else if Sig = SIGTRAP then
    begin
      SaveTid := FTid;
      FTid := FThreads[Idx].Tid;
      DR6 := ReadDebugRegister(6);
      WriteDebugRegister(6, 0);
      Bp := -1;
      if ((DR6 and $F) = 0) and GetRegisters(Regs) then
      begin
        Bp := FindBreakpoint(Regs.PC - 1);
        if (Bp >= 0) and FBreakpoints[Bp].Active then
        begin
          Regs.PC := Regs.PC - 1;
          SetRegisters(Regs);
          if gVerbose then
            WriteLn(StdErr, '[DEBUG] Thread ', FTid, ' hit a breakpoint while stopping: rewound to hit it again');
        end
        else
          Bp := -1;
      end;
      FTid := SaveTid;
      if Bp < 0 then
      begin
        FThreads[Idx].HasEvent := True;
        FThreads[Idx].EventStatus := Status;
        FThreads[Idx].EventDR6 := DR6;
      end;
    end
    else if IsStopSignal(Sig) then
    begin
      FThreads[Idx].HasEvent := True;
      FThreads[Idx].EventStatus := Status;
      FThreads[Idx].EventDR6 := 0;
    end
    else if FThreads[Idx].PendingSig = 0 then
      FThreads[Idx].PendingSig := Sig;
  end;
  if FThreads[Idx].NeedsSetup and not FThreads[Idx].StopSent then
    SetupThread(Idx);
  FlushStopSignal(Idx);
end;

{ The thread stopped for something else before our SIGSTOP arrived: take
  that SIGSTOP now, so it cannot stop the thread (or, after a detach, the
  whole program) later.  A pending signal is delivered before the thread
  runs any instruction, so resuming it just reaches the stop. }
procedure TLinuxPtraceAdapter.FlushStopSignal(Idx: Integer);
var
  Status: cInt;
  Sig: Integer;
  Tid: TPid;
begin
  Tid := FThreads[Idx].Tid;
  while FThreads[Idx].StopSent do
  begin
    if ptrace(PTRACE_CONT, Tid, nil, nil) = -1 then
      Exit;
    if FpWaitPid(Tid, @Status, WAIT_ALL) = -1 then
      Exit;
    if not WIFSTOPPED(Status) then
    begin
      RemoveThread(Tid);
      Exit;
    end;
    if (Status shr 16) <> 0 then
      System.Resume;
    Sig := WSTOPSIG(Status);
    if Sig = SIGSTOP then
      FThreads[Idx].StopSent := False
    else if FThreads[Idx].PendingSig = 0 then
      FThreads[Idx].PendingSig := Sig;
  end;
end;

{ All-stop: the current thread has stopped; stop every other thread too,
  as the FreeBSD and macOS kernels do by themselves. }
procedure TLinuxPtraceAdapter.StopOtherThreads;
var
  I: Integer;
  W: TPid;
  Status: cInt;
  AnyRunning: Boolean;
begin
  for I := 0 to High(FThreads) do
    if FThreads[I].Running and not FThreads[I].StopSent and
       (FThreads[I].Tid <> FTid) then
    begin
      if c_tgkill(FPID, FThreads[I].Tid, SIGSTOP) = 0 then
        FThreads[I].StopSent := True;
    end;

  repeat
    AnyRunning := False;
    for I := 0 to High(FThreads) do
      if FThreads[I].Running and (FThreads[I].Tid <> FTid) then
        AnyRunning := True;
    if not AnyRunning then
      Break;
    W := WaitAny(Status);
    if W = -1 then
      Break;
    if WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      RemoveThread(W);
      System.Resume;
    end;
    if not WIFSTOPPED(Status) then
      System.Resume;
    I := ThreadIndex(W);
    if I < 0 then
      I := AddThread(W, True);
    CollectStop(I, Status);
  until False;
end;

procedure TLinuxPtraceAdapter.ResumeAllThreads;
var
  I: Integer;
begin
  for I := 0 to High(FThreads) do
    if not FThreads[I].Running then
    begin
      if FThreads[I].NeedsSetup then
        SetupThread(I);
      if ptrace(PTRACE_CONT, FThreads[I].Tid, nil,
                Pointer(PtrUInt(FThreads[I].PendingSig))) <> -1 then
      begin
        FThreads[I].Running := True;
        FThreads[I].PendingSig := 0;
      end;
    end;
end;

{ Report the stop of the current thread (FTid), all threads stopped. }
function TLinuxPtraceAdapter.ReportStop(Sig: Integer; DR6: QWord): Boolean;
var
  Regs: TRegisters;
  WatchSlot: Integer;
begin
  Result := True;
  if Sig = SIGTRAP then
  begin
    if (DR6 and $F) <> 0 then
    begin
      // Hardware watchpoint triggered
      WatchSlot := -1;
      if (DR6 and 1) <> 0 then WatchSlot := 0
      else if (DR6 and 2) <> 0 then WatchSlot := 1
      else if (DR6 and 4) <> 0 then WatchSlot := 2
      else if (DR6 and 8) <> 0 then WatchSlot := 3;
      FLastFiredWatchpoint := WatchSlot;

      // Save current RIP/RBP for scope-aware variable evaluation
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
    else if not HandleBreakpointHit then
    begin
      WriteLn(StdErr, '[ERROR] Failed to handle breakpoint');
      Result := False;
    end;
  end
  else if Sig = SIGSTOP then
  begin
    // User pressed Ctrl+C or external SIGSTOP — return to prompt
    gUserInterrupted := False;
    WriteLn('');
    WriteLn(StdErr, '[INFO] Interrupted');
  end
  else
  begin
    // Serious signal — stop and report to user
    WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig), ' (signal ', Sig, ')');
    FPendingSignal := Sig;
  end;
end;

function TLinuxPtraceAdapter.Resume: Boolean;
var
  Status: cInt;
  W: TPid;
  DR6: QWord;
  Regs: TRegisters;
  Sig: Integer;
  Stepped: Boolean;
  BpIdx, Idx, I: Integer;
begin
  Result := False;
  FLastFiredWatchpoint := -1;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  { A stop another thread made while the last one was reported comes
    first: report it now, without resuming anything. }
  for I := 0 to High(FThreads) do
    if FThreads[I].HasEvent then
    begin
      FThreads[I].HasEvent := False;
      FTid := FThreads[I].Tid;
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] Reporting held stop of thread ', FTid);
      Exit(ReportStop(WSTOPSIG(FThreads[I].EventStatus), FThreads[I].EventDR6));
    end;

  Idx := ThreadIndex(FTid);
  if Idx < 0 then
  begin
    FTid := FPID;
    Idx := ThreadIndex(FTid);
  end;

  // Deliver any pending signal from a previous stop, otherwise no signal
  if FPendingSignal <> 0 then
  begin
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] Delivering pending signal ', SignalName(FPendingSignal),
              ' to process');
    if Idx >= 0 then
      FThreads[Idx].PendingSig := FPendingSignal;
    FPendingSignal := 0;
  end
  else
  begin
    { Resuming from a breakpoint: run the instruction under it first, the
      other threads held, so none of them can run past it meanwhile. }
    if not StepOverBreakpointAtPC(Stepped, Status) then
      Exit;
    if Stepped then
    begin
      if WIFEXITED(Status) then
      begin
        WriteLn(StdErr, '[INFO] Process exited with code ', WEXITSTATUS(Status));
        ProcessGone;
        Exit(True);
      end;
      if WIFSIGNALED(Status) then
      begin
        WriteLn(StdErr, '[INFO] Process terminated by signal ',
                SignalName(WTERMSIG(Status)), ' (', WTERMSIG(Status), ')');
        ProcessGone;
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
        Idx := ThreadIndex(FTid);
        if Idx >= 0 then
          FThreads[Idx].PendingSig := Sig;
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

  ResumeAllThreads;
  gUserInterrupted := False;

  { Wait for a stop worth reporting; threads come and go meanwhile. }
  while True do
  begin
    W := WaitAny(Status);
    if W = -1 then
      Exit;

    if WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      if W <> FPID then
      begin
        RemoveThread(W);
        System.Resume;
      end;
      if WIFEXITED(Status) then
        WriteLn(StdErr, '[INFO] Process exited with code ', WEXITSTATUS(Status))
      else
        WriteLn(StdErr, '[INFO] Process terminated by signal ',
                SignalName(WTERMSIG(Status)), ' (', WTERMSIG(Status), ')');
      ProcessGone;
      Exit(True);
    end;
    if not WIFSTOPPED(Status) then
      System.Resume;

    Idx := ThreadIndex(W);
    if Idx < 0 then
      Idx := AddThread(W, True);  { a new thread's first stop, before its clone report }
    FThreads[Idx].Running := False;

    if (Status shr 16) <> 0 then
    begin
      { A ptrace event: a clone; the cloning thread just carries on }
      if (Status shr 16) = PTRACE_EVENT_CLONE then
        NoteClone(W);
      if ptrace(PTRACE_CONT, W, nil, nil) <> -1 then
        FThreads[Idx].Running := True;
      System.Resume;
    end;

    Sig := WSTOPSIG(Status);
    if (Sig = SIGSTOP) and (FThreads[Idx].StopSent or not gUserInterrupted) then
    begin
      { A new thread's first stop, or a stray SIGSTOP: let it run on }
      FThreads[Idx].StopSent := False;
      if FThreads[Idx].NeedsSetup then
        SetupThread(Idx);
      if ptrace(PTRACE_CONT, W, nil, nil) <> -1 then
        FThreads[Idx].Running := True;
      System.Resume;
    end;

    if (Sig = SIGTRAP) or (Sig = SIGSTOP) or IsStopSignal(Sig) then
    begin
      { This thread stops the program: it becomes the current thread }
      FTid := W;
      DR6 := 0;
      if Sig = SIGTRAP then
      begin
        // Check DR6 to distinguish watchpoint from software breakpoint
        DR6 := ReadDebugRegister(6);
        // Clear DR6 status to prevent stale triggers
        WriteDebugRegister(6, 0);
      end;
      StopOtherThreads;
      if gVerbose and (Length(FThreads) > 1) then
        WriteLn(StdErr, '[DEBUG] Stopped in thread ', FTid, ' (', Length(FThreads), ' threads)');
      Exit(ReportStop(Sig, DR6));
    end;

    // Benign signal — re-inject and continue waiting
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] Passing through ', SignalName(Sig), ' to process');
    if ptrace(PTRACE_CONT, W, nil, Pointer(PtrUInt(Sig))) <> -1 then
      FThreads[Idx].Running := True;
  end;
end;

function TLinuxPtraceAdapter.Step: Boolean;
var
  Regs: TRegisters;
  Status: cInt;
  WaitResult: TPid;
  Sig: Integer;
  SignalToDeliver: Pointer;
  HaveStatus, Done: Boolean;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  SignalToDeliver := nil;

  { On a breakpoint, stepping over it IS the single step }
  if not StepOverBreakpointAtPC(HaveStatus, Status) then
    Exit;

  { Only the current thread runs; the others stay stopped.  Step + wait
    loop: re-injects benign signals and re-steps automatically. }
  Done := False;
  repeat
    if not HaveStatus then
    begin
      if ptrace(PTRACE_SINGLESTEP, FTid, nil, SignalToDeliver) = -1 then
      begin
        WriteLn(StdErr, '[ERROR] Failed to single step: ', SysErrorMessage(fpgeterrno));
        Exit;
      end;

      SignalToDeliver := nil;

      gUserInterrupted := False;
      WaitResult := WaitThread(FTid, Status);
      if WaitResult = -1 then
        Exit;
    end
    else
      WaitResult := FTid;
    HaveStatus := False;

    if (WaitResult <> FTid) or WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      if (WaitResult = FTid) and (FTid <> FPID) then
      begin
        { The thread being stepped ended: carry on with the others }
        RemoveThread(WaitResult);
        Exit(Continue);
      end;
      if WIFEXITED(Status) then
        WriteLn(StdErr, '[INFO] Process exited during step with code ', WEXITSTATUS(Status))
      else
        WriteLn(StdErr, '[INFO] Process terminated during step by signal ',
                SignalName(WTERMSIG(Status)), ' (', WTERMSIG(Status), ')');
      ProcessGone;
      Exit(True);
    end;

    if WIFSTOPPED(Status) then
    begin
      Sig := WSTOPSIG(Status);

      if (Status shr 16) <> 0 then
      begin
        { A ptrace event (a clone) before the step completed: note it and
          step on; the new thread waits at its first stop. }
        if (Status shr 16) = PTRACE_EVENT_CLONE then
          NoteClone(FTid);
      end
      else if Sig = SIGTRAP then
      begin
        // Normal single-step completion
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
        Done := True;
      end
      else if Sig = SIGSTOP then
      begin
        // User pressed Ctrl+C during step — return to prompt
        gUserInterrupted := False;
        WriteLn('');
        WriteLn(StdErr, '[INFO] Interrupted');
        Done := True;
      end
      else if IsStopSignal(Sig) then
      begin
        // Serious signal during step — stop and report
        WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig),
                ' (signal ', Sig, ') during step');
        FPendingSignal := Sig;
        Done := True;
      end
      else
      begin
        // Benign signal during step — re-inject and re-step
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Passing through ', SignalName(Sig),
                  ' during step');
        SignalToDeliver := Pointer(PtrUInt(Sig));
      end;
    end;
  until Done;
  Result := True;
end;

function TLinuxPtraceAdapter.ReadMemory(Address: QWord; Size: Cardinal; out Buffer): Boolean;
var
  P: PByte;
  I: Cardinal;
  Data: cLong;
  BytesToCopy: Cardinal;
  Offset: Cardinal;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  P := @Buffer;
  Offset := 0;

  // ptrace reads word-sized chunks (8 bytes on x86_64, 4 bytes on i386)
  while Offset < Size do
  begin
    // Read a word from the process memory
    __errno_location^ := 0;
    Data := ptrace(PTRACE_PEEKDATA, FTid, Pointer(PtrUInt(Address + Offset)), nil);

    if (Data = -1) and (__errno_location^ <> 0) then
    begin
      WriteLn(StdErr, '[ERROR] Failed to read memory at $', IntToHex(Address + Offset, 16),
              ': ', SysErrorMessage(__errno_location^));
      Exit;
    end;

    // Determine how many bytes to copy from this word
    BytesToCopy := SizeOf(cLong);
    if Offset + BytesToCopy > Size then
      BytesToCopy := Size - Offset;

    // Copy the data
    Move(Data, P[Offset], BytesToCopy);
    Inc(Offset, SizeOf(cLong));
  end;

  Result := True;
end;

function TLinuxPtraceAdapter.WriteMemory(Address: QWord; Size: Cardinal; const Buffer): Boolean;
var
  P: PByte;
  I: Cardinal;
  Data: cLong;
  Offset: Cardinal;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  P := @Buffer;
  Offset := 0;

  // ptrace writes word-sized chunks
  while Offset < Size do
  begin
    // For partial writes at the end, we need to read-modify-write
    if Offset + SizeOf(cLong) > Size then
    begin
      // Read existing data
      __errno_location^ := 0;
      Data := ptrace(PTRACE_PEEKDATA, FTid, Pointer(PtrUInt(Address + Offset)), nil);
      if (Data = -1) and (__errno_location^ <> 0) then
      begin
        WriteLn(StdErr, '[ERROR] Failed to read memory for partial write: ', SysErrorMessage(__errno_location^));
        Exit;
      end;

      // Modify only the bytes we want to change
      Move(P[Offset], Data, Size - Offset);
    end
    else
    begin
      // Full word write
      Move(P[Offset], Data, SizeOf(cLong));
    end;

    // Write the word
    if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(Address + Offset)), Pointer(Data)) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to write memory at $', IntToHex(Address + Offset, 16),
              ': ', SysErrorMessage(__errno_location^));
      Exit;
    end;

    Inc(Offset, SizeOf(cLong));
  end;

  Result := True;
end;


{ The debuggee runs natively, so its instruction set is the one this adapter
  is built for }
function TLinuxPtraceAdapter.GetCpuArch(): TCpuArch;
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

{ End the debuggee and reap it }
function TLinuxPtraceAdapter.KillProcess(): Boolean;
begin
  Result := FPID > 0;
  if not Result then
    Exit;
  FpKill(FPID, SIGKILL);
  FpWaitPid(FPID, nil, 0);
end;

function TLinuxPtraceAdapter.GetRegisters(out Regs: TRegisters): Boolean;
{$IFDEF CPUX86_64}
type
  user_regs_struct = record
    r15: QWord;
    r14: QWord;
    r13: QWord;
    r12: QWord;
    rbp: QWord;
    rbx: QWord;
    r11: QWord;
    r10: QWord;
    r9: QWord;
    r8: QWord;
    rax: QWord;
    rcx: QWord;
    rdx: QWord;
    rsi: QWord;
    rdi: QWord;
    orig_rax: QWord;
    rip: QWord;
    cs: QWord;
    eflags: QWord;
    rsp: QWord;
    ss: QWord;
    fs_base: QWord;
    gs_base: QWord;
    ds: QWord;
    es: QWord;
    fs: QWord;
    gs: QWord;
  end;
var
  KernelRegs: user_regs_struct;
{$ENDIF}
{$IFDEF CPUI386}
type
  user_regs_struct = record
    ebx: Cardinal;
    ecx: Cardinal;
    edx: Cardinal;
    esi: Cardinal;
    edi: Cardinal;
    ebp: Cardinal;
    eax: Cardinal;
    xds: Cardinal;
    xes: Cardinal;
    xfs: Cardinal;
    xgs: Cardinal;
    orig_eax: Cardinal;
    eip: Cardinal;
    xcs: Cardinal;
    eflags: Cardinal;
    esp: Cardinal;
    xss: Cardinal;
  end;
var
  KernelRegs: user_regs_struct;
{$ENDIF}
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  FillChar(KernelRegs, SizeOf(KernelRegs), 0);

  if ptrace(PTRACE_GETREGS, FTid, nil, @KernelRegs) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get registers: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  {$IFDEF CPUX86_64}
  Regs.R[X86_RAX] := KernelRegs.rax;
  Regs.R[X86_RBX] := KernelRegs.rbx;
  Regs.R[X86_RCX] := KernelRegs.rcx;
  Regs.R[X86_RDX] := KernelRegs.rdx;
  Regs.R[X86_RSI] := KernelRegs.rsi;
  Regs.R[X86_RDI] := KernelRegs.rdi;
  Regs.R[X86_RBP] := KernelRegs.rbp;
  Regs.SP := KernelRegs.rsp;
  Regs.R[X86_R8] := KernelRegs.r8;
  Regs.R[X86_R9] := KernelRegs.r9;
  Regs.R[X86_R10] := KernelRegs.r10;
  Regs.R[X86_R11] := KernelRegs.r11;
  Regs.R[X86_R12] := KernelRegs.r12;
  Regs.R[X86_R13] := KernelRegs.r13;
  Regs.R[X86_R14] := KernelRegs.r14;
  Regs.R[X86_R15] := KernelRegs.r15;
  Regs.PC := KernelRegs.rip;
  Regs.Flags := KernelRegs.eflags;
  {$ENDIF}

  {$IFDEF CPUI386}
  Regs.R[I386_EAX] := KernelRegs.eax;
  Regs.R[I386_EBX] := KernelRegs.ebx;
  Regs.R[I386_ECX] := KernelRegs.ecx;
  Regs.R[I386_EDX] := KernelRegs.edx;
  Regs.R[I386_ESI] := KernelRegs.esi;
  Regs.R[I386_EDI] := KernelRegs.edi;
  Regs.R[I386_EBP] := KernelRegs.ebp;
  Regs.SP := KernelRegs.esp;
  Regs.PC := KernelRegs.eip;
  Regs.Flags := KernelRegs.eflags;
  {$ENDIF}

  Result := True;
end;

function TLinuxPtraceAdapter.SetRegisters(const Regs: TRegisters): Boolean;
{$IFDEF CPUX86_64}
type
  user_regs_struct = record
    r15: QWord;
    r14: QWord;
    r13: QWord;
    r12: QWord;
    rbp: QWord;
    rbx: QWord;
    r11: QWord;
    r10: QWord;
    r9: QWord;
    r8: QWord;
    rax: QWord;
    rcx: QWord;
    rdx: QWord;
    rsi: QWord;
    rdi: QWord;
    orig_rax: QWord;
    rip: QWord;
    cs: QWord;
    eflags: QWord;
    rsp: QWord;
    ss: QWord;
    fs_base: QWord;
    gs_base: QWord;
    ds: QWord;
    es: QWord;
    fs: QWord;
    gs: QWord;
  end;
var
  KernelRegs: user_regs_struct;
{$ENDIF}
{$IFDEF CPUI386}
type
  user_regs_struct = record
    ebx: Cardinal;
    ecx: Cardinal;
    edx: Cardinal;
    esi: Cardinal;
    edi: Cardinal;
    ebp: Cardinal;
    eax: Cardinal;
    xds: Cardinal;
    xes: Cardinal;
    xfs: Cardinal;
    xgs: Cardinal;
    orig_eax: Cardinal;
    eip: Cardinal;
    xcs: Cardinal;
    eflags: Cardinal;
    esp: Cardinal;
    xss: Cardinal;
  end;
var
  KernelRegs: user_regs_struct;
{$ENDIF}
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  // First get current registers
  FillChar(KernelRegs, SizeOf(KernelRegs), 0);

  if ptrace(PTRACE_GETREGS, FTid, nil, @KernelRegs) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get current registers: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  // Update with new values
  {$IFDEF CPUX86_64}
  KernelRegs.rax := Regs.R[X86_RAX];
  KernelRegs.rbx := Regs.R[X86_RBX];
  KernelRegs.rcx := Regs.R[X86_RCX];
  KernelRegs.rdx := Regs.R[X86_RDX];
  KernelRegs.rsi := Regs.R[X86_RSI];
  KernelRegs.rdi := Regs.R[X86_RDI];
  KernelRegs.rbp := Regs.R[X86_RBP];
  KernelRegs.rsp := Regs.SP;
  KernelRegs.r8 := Regs.R[X86_R8];
  KernelRegs.r9 := Regs.R[X86_R9];
  KernelRegs.r10 := Regs.R[X86_R10];
  KernelRegs.r11 := Regs.R[X86_R11];
  KernelRegs.r12 := Regs.R[X86_R12];
  KernelRegs.r13 := Regs.R[X86_R13];
  KernelRegs.r14 := Regs.R[X86_R14];
  KernelRegs.r15 := Regs.R[X86_R15];
  KernelRegs.rip := Regs.PC;
  KernelRegs.eflags := Regs.Flags;
  {$ENDIF}

  {$IFDEF CPUI386}
  KernelRegs.eax := Regs.R[I386_EAX];
  KernelRegs.ebx := Regs.R[I386_EBX];
  KernelRegs.ecx := Regs.R[I386_ECX];
  KernelRegs.edx := Regs.R[I386_EDX];
  KernelRegs.esi := Regs.R[I386_ESI];
  KernelRegs.edi := Regs.R[I386_EDI];
  KernelRegs.ebp := Regs.R[I386_EBP];
  KernelRegs.esp := Regs.SP;
  KernelRegs.eip := Regs.PC;
  KernelRegs.eflags := Regs.Flags;
  {$ENDIF}

  // Set the registers
  if ptrace(PTRACE_SETREGS, FTid, nil, @KernelRegs) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to set registers: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  Result := True;
end;

{ Breakpoint management helpers }

function TLinuxPtraceAdapter.HandleBreakpointHit: Boolean;
var
  Regs: TRegisters;
  BreakpointAddr: QWord;
  Idx: Integer;
  Status: cInt;
begin
  Result := False;

  // Get current registers to find RIP
  if not GetRegisters(Regs) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get registers after breakpoint');
    Exit;
  end;

  {$IFDEF CPUX86_64}
  // RIP points to the byte AFTER the INT3, so subtract 1
  BreakpointAddr := Regs.PC - 1;
  {$ENDIF}
  {$IFDEF CPUI386}
  BreakpointAddr := Regs.PC - 1;
  {$ENDIF}

  // Store the breakpoint address and frame pointer for scope-aware variable evaluation
  FLastBreakpointAddr := BreakpointAddr;
  {$IFDEF CPUX86_64}
  FLastBreakpointRBP := Regs.R[X86_RBP];
  {$ENDIF}
  {$IFDEF CPUI386}
  FLastBreakpointRBP := Regs.R[I386_EBP];
  {$ENDIF}

  // Find the breakpoint at this address
  Idx := FindBreakpoint(BreakpointAddr);
  if Idx < 0 then
  begin
    WriteLn(StdErr, '[WARN] Breakpoint hit at unknown address: 0x', IntToHex(BreakpointAddr, 16));
    Exit(True);  // Still return success
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Hit breakpoint at 0x', IntToHex(BreakpointAddr, 16));

  // Step 1: Back up RIP to point to the original instruction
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

function TLinuxPtraceAdapter.StepOverBreakpointAtPC(out Stepped: Boolean;
  out Status: cInt): Boolean;
var
  Regs: TRegisters;
  PC: QWord;
  Idx: Integer;
  W: TPid;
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

  if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(PC)),
            Pointer(FBreakpoints[Idx].OriginalData)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to restore original instruction');
    Exit;
  end;
  if ptrace(PTRACE_SINGLESTEP, FTid, nil, nil) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to single-step over breakpoint');
    Exit;
  end;
  W := WaitThread(FTid, Status);
  if W = -1 then
    Exit;
  Stepped := True;
  if (W = FTid) and (FTid <> FPID) and not WIFSTOPPED(Status) then
  begin
    { Only this thread ended: put the INT3 back and carry on }
    RemoveThread(W);
    Stepped := False;
    if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(PC)),
              Pointer(FBreakpoints[Idx].OriginalData and not cLong($FF) or $CC)) = -1 then
      Exit;
    Exit(True);
  end;
  if not WIFSTOPPED(Status) then
    Exit(True);  { the process ended: there is nothing to re-insert into }

  { Clear DR6 in case the stepped instruction triggered a watchpoint }
  WriteDebugRegister(6, 0);
  if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(PC)),
            Pointer(FBreakpoints[Idx].OriginalData and not cLong($FF) or $CC)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to re-insert breakpoint');
    Exit;
  end;
  Result := True;
end;

function TLinuxPtraceAdapter.FindBreakpoint(Address: QWord): Integer;
var
  I: Integer;
begin
  Result := -1;
  for I := 0 to High(FBreakpoints) do
  begin
    if FBreakpoints[I].Address = Address then
      Exit(I);
  end;
end;

function TLinuxPtraceAdapter.GetOriginalData(Address: QWord): cLong;
var
  Idx: Integer;
begin
  Result := 0;
  Idx := FindBreakpoint(Address);
  if Idx >= 0 then
    Result := FBreakpoints[Idx].OriginalData;
end;

function TLinuxPtraceAdapter.SetBreakpoint(Address: QWord): Boolean;
var
  Data: cLong;
  ModifiedData: cLong;
  Trap: Byte;
  Idx: Integer;
  BpInfo: TBreakpointInfo;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  // Check if breakpoint already exists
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
      // Reactivate existing breakpoint - write INT3 back to memory
      Trap := $CC;
      ModifiedData := FBreakpoints[Idx].OriginalData;
      Move(Trap, ModifiedData, 1);

      if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(Address)), Pointer(ModifiedData)) = -1 then
      begin
        WriteLn(StdErr, '[ERROR] Failed to reactivate breakpoint: ', SysErrorMessage(fpgeterrno));
        Exit(False);
      end;

      FBreakpoints[Idx].Active := True;
      if gVerbose then
        WriteLn(StdErr, '[INFO] Reactivated breakpoint at $', IntToHex(Address, 16));
      Exit(True);
    end;
  end;

  // Read current instruction
  Data := ptrace(PTRACE_PEEKDATA, FTid, Pointer(PtrUInt(Address)), nil);
  if (Data = -1) and (fpgeterrno <> 0) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to read memory for breakpoint: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  // Save original instruction
  BpInfo.Address := Address;
  BpInfo.OriginalData := Data;
  BpInfo.Active := True;

  // Create modified data with INT3 (0xCC on x86/x86_64)
  ModifiedData := Data;
  Trap := $CC;
  Move(Trap, ModifiedData, 1);

  // Write breakpoint
  if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(Address)), Pointer(ModifiedData)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to set breakpoint: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  // Store breakpoint info
  SetLength(FBreakpoints, Length(FBreakpoints) + 1);
  FBreakpoints[High(FBreakpoints)] := BpInfo;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Breakpoint set at $', IntToHex(Address, 16));
  Result := True;
end;

function TLinuxPtraceAdapter.RemoveBreakpoint(Address: QWord): Boolean;
var
  Idx: Integer;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  // Find breakpoint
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

  // Restore original instruction
  if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(Address)),
            Pointer(FBreakpoints[Idx].OriginalData)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to remove breakpoint: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  // Mark as inactive (keep in list for potential reactivation)
  FBreakpoints[Idx].Active := False;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Breakpoint removed from $', IntToHex(Address, 16));
  Result := True;
end;

function TLinuxPtraceAdapter.GetCurrentAddress: QWord;
var
  Regs: TRegisters;
begin
  Result := 0;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  if not GetRegisters(Regs) then
    Exit;

  {$IFDEF CPUX86_64}
  Result := Regs.PC;
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := Regs.PC;
  {$ENDIF}
end;

function TLinuxPtraceAdapter.GetFrameBasePointer: QWord;
var
  Regs: TRegisters;
begin
  Result := 0;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  if not GetRegisters(Regs) then
    Exit;

  {$IFDEF CPUX86_64}
  Result := Regs.R[X86_RBP];
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := Regs.R[I386_EBP];
  {$ENDIF}
end;

function TLinuxPtraceAdapter.GetLastBreakpointAddress: QWord;
begin
  Result := FLastBreakpointAddr;
end;

function TLinuxPtraceAdapter.GetLastBreakpointRBP: QWord;
begin
  Result := FLastBreakpointRBP;
end;

function TLinuxPtraceAdapter.SetCommandLineArgs(const Args: array of String): Boolean;
var
  I: Integer;
begin
  { Store the command-line arguments }
  SetLength(FCommandLineArgs, Length(Args));
  for I := 0 to High(Args) do
    FCommandLineArgs[I] := Args[I];

  if Length(Args) > 0 then
    WriteLn(StdErr, '[INFO] Set command-line arguments: ', String.Join(' ', Args));

  Result := True;
end;

{ Debug register access helpers }

function TLinuxPtraceAdapter.ReadDebugRegister(RegIndex: Integer): QWord;
begin
  Result := QWord(ptrace(PTRACE_PEEKUSER, FTid,
    Pointer(PtrUInt(DR_OFFSET_BASE + RegIndex * 8)), nil));
end;

{ Debug registers are per thread: a watchpoint is armed in every thread.
  A thread not yet stopped (a new one) gets them at its first stop. }
function TLinuxPtraceAdapter.WriteDebugRegisterAll(RegIndex: Integer; Value: QWord): Boolean;
var
  I: Integer;
begin
  Result := True;
  for I := 0 to High(FThreads) do
    if not FThreads[I].Running then
      if not WriteDebugRegisterTo(FThreads[I].Tid, RegIndex, Value) and
         (FThreads[I].Tid = FTid) then
        Result := False;
end;

function TLinuxPtraceAdapter.WriteDebugRegister(RegIndex: Integer; Value: QWord): Boolean;
begin
  Result := ptrace(PTRACE_POKEUSER, FTid,
    Pointer(PtrUInt(DR_OFFSET_BASE + RegIndex * 8)),
    Pointer(PtrUInt(Value))) <> -1;
end;

{ Hardware watchpoints }

function TLinuxPtraceAdapter.SetWatchpoint(Address: QWord; Size: Byte;
  WatchType: TWatchpointType): Integer;
var
  Slot: Integer;
  DR7, EnableBit, CondBits, LenBits: QWord;
  LenCode, CondCode: QWord;
begin
  Result := -1;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  { Find a free slot }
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

  { Encode length }
  case Size of
    1: LenCode := 0;  { 00 }
    2: LenCode := 1;  { 01 }
    4: LenCode := 3;  { 11 }
    8: LenCode := 2;  { 10 }
  else
    WriteLn(StdErr, '[ERROR] Unsupported watchpoint size: ', Size, ' (must be 1, 2, 4, or 8)');
    Result := -1;
    Exit;
  end;

  { Encode condition }
  case WatchType of
    wtWrite:     CondCode := 1;  { 01 = write only }
    wtReadWrite: CondCode := 3;  { 11 = read or write }
  end;

  { Write address to DRn }
  if not WriteDebugRegisterAll(Slot, Address) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write watchpoint address to DR', Slot);
    Result := -1;
    Exit;
  end;

  { Set the bits for this slot in DR7 }
  DR7 := FDR7;

  EnableBit := QWord(1) shl (2 * Slot);
  CondBits := CondCode shl (16 + 4 * Slot);
  LenBits := LenCode shl (18 + 4 * Slot);

  DR7 := DR7 or EnableBit or CondBits or LenBits;

  if not WriteDebugRegisterAll(7, DR7) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write DR7 control register');
    Result := -1;
    Exit;
  end;

  FDR7 := DR7;

  { Record slot info }
  FWatchSlots[Slot].Address := Address;
  FWatchSlots[Slot].Size := Size;
  FWatchSlots[Slot].Active := True;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Watchpoint set in slot ', Slot,
            ' at 0x', IntToHex(Address, 16), ' size=', Size);

  Result := Slot;
end;

function TLinuxPtraceAdapter.ClearWatchpoint(Slot: Integer): Boolean;
var
  DR7, Mask: QWord;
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

  { Clear DR7 bits for this slot: enable (2 bits) + condition/length (4 bits) }
  DR7 := FDR7;
  Mask := not (QWord($3) shl (2 * Slot) or QWord($F) shl (16 + 4 * Slot));
  DR7 := DR7 and Mask;

  if not WriteDebugRegisterAll(7, DR7) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to clear DR7 for slot ', Slot);
    Exit;
  end;

  FDR7 := DR7;

  { Clear address register }
  WriteDebugRegisterAll(Slot, 0);

  FWatchSlots[Slot].Active := False;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Watchpoint slot ', Slot, ' cleared');

  Result := True;
end;

function TLinuxPtraceAdapter.GetFiredWatchpoint: Integer;
begin
  Result := FLastFiredWatchpoint;
end;

{ Method call injection }

function TLinuxPtraceAdapter.InjectCall(MethodAddr, SelfPtr: QWord;
  ManagedReturn: Boolean; out RetValue: QWord): Boolean;
{$IFDEF CPUX86_64}
const
  MAX_ITERATIONS = 1000;  { Safety limit against infinite loops }
var
  SavedRegs, NewRegs, RetRegs: TRegisters;
  SentinelAddr: QWord;
  OrigByte: Byte;
  OrigData: cLong;
  NewRSP, ResultBufAddr: QWord;
  ReturnAddr: QWord;
  ZeroBuf: QWord;
  Status: cInt;
  Iterations: Integer;
  StoppedAddr: QWord;
  BpIdx: Integer;
begin
  Result := False;
  RetValue := 0;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: not attached to any process');
    Exit;
  end;

  { 1. Save all registers }
  if not GetRegisters(SavedRegs) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to save registers');
    Exit;
  end;

  SentinelAddr := SavedRegs.PC;

  { 2. Save original byte at sentinel address }
  OrigData := ptrace(PTRACE_PEEKDATA, FTid, Pointer(PtrUInt(SentinelAddr)), nil);
  if (OrigData = -1) and (fpgeterrno <> 0) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to read memory at sentinel');
    Exit;
  end;
  OrigByte := Byte(OrigData and $FF);

  { 3. Write INT3 at sentinel address }
  if ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(SentinelAddr)),
            Pointer(OrigData and cLong($FFFFFFFFFFFFFF00) or $CC)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to write INT3 sentinel');
    Exit;
  end;

  { 4. Compute new RSP — skip red zone (128 bytes), align to 16 bytes }
  NewRSP := (SavedRegs.SP - 128 - 8) and QWord($FFFFFFFFFFFFFFF0);

  { 5. If managed return, allocate result buffer below return address }
  ResultBufAddr := 0;
  if ManagedReturn then
  begin
    ResultBufAddr := NewRSP - 8;
    NewRSP := (NewRSP - 16) and QWord($FFFFFFFFFFFFFFF0);
    { Write zero to result buffer (prevents AnsiString ref-count issues) }
    ZeroBuf := 0;
    if not WriteMemory(ResultBufAddr, 8, ZeroBuf) then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to zero result buffer');
      { Restore sentinel }
      ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));
      Exit;
    end;
  end;

  { 6. Write return address (sentinel) at [NewRSP] }
  ReturnAddr := SentinelAddr;
  if not WriteMemory(NewRSP, 8, ReturnAddr) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to write return address');
    ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));
    Exit;
  end;

  { 7. Set up registers for call }
  NewRegs := SavedRegs;
  NewRegs.PC := MethodAddr;
  NewRegs.SP := NewRSP;
  NewRegs.R[X86_RDI] := SelfPtr;
  if ManagedReturn then
    NewRegs.R[X86_RSI] := ResultBufAddr;

  if not SetRegisters(NewRegs) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to set registers');
    ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] InjectCall: calling $', IntToHex(MethodAddr, 16),
            ' Self=$', IntToHex(SelfPtr, 16),
            ' RSP=$', IntToHex(NewRSP, 16));

  { 8. Continue execution — method runs and returns to INT3 sentinel }
  Iterations := 0;
  repeat
    if ptrace(PTRACE_CONT, FTid, nil, nil) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to continue');
      Break;
    end;

    if WaitThread(FTid, Status) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to wait');
      Break;
    end;

    { Check if process exited }
    if WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: process terminated during injection');
      ProcessGone;
      Exit;
    end;

    if not WIFSTOPPED(Status) then
      Break;

    { Check if we hit our sentinel INT3 }
    if not GetRegisters(RetRegs) then
      Break;
    StoppedAddr := RetRegs.PC - 1;  { RIP points after INT3 }

    if StoppedAddr = SentinelAddr then
    begin
      { We hit the sentinel — method returned successfully }
      RetValue := RetRegs.R[X86_RAX];
      if ManagedReturn then
        RetValue := ResultBufAddr;
      Result := True;
      Break;
    end;

    { Not our sentinel — we hit an existing user breakpoint during injection.
      Handle it: restore original instruction, single-step, re-insert, continue. }
    BpIdx := FindBreakpoint(StoppedAddr);
    if BpIdx >= 0 then
    begin
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] InjectCall: hit user breakpoint at $',
                IntToHex(StoppedAddr, 16), ' — stepping past');
      { Back up RIP to breakpoint address }
      RetRegs.PC := StoppedAddr;
      SetRegisters(RetRegs);
      { Restore original instruction }
      ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(StoppedAddr)),
             Pointer(FBreakpoints[BpIdx].OriginalData));
      { Single-step past it }
      ptrace(PTRACE_SINGLESTEP, FTid, nil, nil);
      WaitThread(FTid, Status);
      WriteDebugRegister(6, 0);
      { Re-insert the breakpoint }
      ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(StoppedAddr)),
             Pointer(FBreakpoints[BpIdx].OriginalData and cLong($FFFFFFFFFFFFFF00) or $CC));
    end
    else
    begin
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] InjectCall: unexpected stop at $',
                IntToHex(StoppedAddr, 16), ' signal=', WSTOPSIG(Status));
      { Unknown stop — try continuing (might be a signal) }
    end;

    Inc(Iterations);
  until Iterations >= MAX_ITERATIONS;

  if Iterations >= MAX_ITERATIONS then
    WriteLn(StdErr, '[ERROR] InjectCall: timeout — iteration limit reached');

  { 9. Restore original byte at sentinel }
  ptrace(PTRACE_POKEDATA, FTid, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));

  { 10. Restore all saved registers }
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

function TLinuxPtraceAdapter.SendInterrupt: Boolean;
begin
  Result := False;
  if (FPID <= 0) or (not FAttached) then
    Exit;
  gUserInterrupted := True;
  FpKill(FPID, SIGSTOP);
  Result := True;
end;

function TLinuxPtraceAdapter.GetLoadBase(const BinaryPath: String): QWord;
var
  MapsFile: TextFile;
  Line, BinaryBaseName: String;
  DashPos, SpacePos, I: Integer;
  AddrStr: String;
begin
  Result := 0;

  if FPID <= 0 then
    Exit;

  BinaryBaseName := ExtractFileName(BinaryPath);

  {$PUSH}{$I-}
  AssignFile(MapsFile, '/proc/' + IntToStr(FPID) + '/maps');
  Reset(MapsFile);
  if IOResult <> 0 then
    Exit;

  while not EOF(MapsFile) do
  begin
    ReadLn(MapsFile, Line);
    if IOResult <> 0 then
      Break;

    { Each line: start-end perms offset dev inode pathname
      e.g. 55a3b4c00000-55a3b4c01000 r--p 00000000 08:01 1234 /path/to/binary

      The load base is the mapping of the binary with FILE OFFSET 0 — the
      lowest mapping, which holds the ELF header.  Do NOT use the r-xp
      (executable) mapping: with the modern multi-segment link layout the
      executable segment starts at a non-zero vaddr (e.g. 0x3000), so its
      start address is base + vaddr, not the base — every slid address
      would be off by that vaddr.  /proc/maps is sorted by address, so the
      first offset-0 entry backed by the binary is the load base. }
    if Pos(BinaryBaseName, Line) > 0 then
    begin
      DashPos := Pos('-', Line);
      SpacePos := Pos(' ', Line);
      if (DashPos > 1) and (SpacePos > DashPos) then
      begin
        { Field 3 is the file offset: 'start-end perms offset ...' }
        AddrStr := Copy(Line, SpacePos + 1, Length(Line) - SpacePos);
        I := Pos(' ', AddrStr);                  { skip perms }
        AddrStr := Copy(AddrStr, I + 1, Length(AddrStr) - I);
        I := Pos(' ', AddrStr);                  { offset field }
        if I > 1 then
          AddrStr := Copy(AddrStr, 1, I - 1);
        if StrToQWordDef('$' + AddrStr, 1) = 0 then
        begin
          AddrStr := Copy(Line, 1, DashPos - 1);
          Result := StrToQWord('$' + AddrStr);
          Break;
        end;
      end;
    end;
  end;

  CloseFile(MapsFile);
  {$POP}

  if gVerbose and (Result <> 0) then
    WriteLn(StdErr, '[DEBUG] Load base from /proc/maps: $', IntToHex(Result, 16));
end;

function TLinuxPtraceAdapter.GetTLSBase: QWord;
{$IFDEF CPUX86_64}
const
  FS_BASE_OFFSET = 21 * 8; { offset of fs_base in user_regs_struct }
{$ENDIF}
begin
  Result := 0;
  if FPID <= 0 then
    Exit;
  {$IFDEF CPUX86_64}
  Result := QWord(ptrace(PTRACE_PEEKUSER, FTid,
    Pointer(PtrUInt(FS_BASE_OFFSET)), nil));
  if gVerbose then
    WriteLn(StdErr, '[DEBUG] TLS base (fs_base): $', IntToHex(Result, 16));
  {$ENDIF}
  {$IFDEF CPUI386}
  { i386: TLS base is in GS segment; reading it requires get_thread_area
    or parsing /proc/<pid>/status — not yet implemented }
  {$ENDIF}
end;

{$ENDIF} { LINUX }

end.
