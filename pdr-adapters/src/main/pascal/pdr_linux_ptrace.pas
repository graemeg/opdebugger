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

  { Watchpoint slot info }
  TWatchSlotInfo = record
    Address: QWord;
    Size: Byte;
    Active: Boolean;
  end;

  { Linux ptrace implementation of IProcessController }
  TLinuxPtraceAdapter = class(TInterfacedObject, IProcessController)
  private
    FPID: Integer;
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
    function Continue: Boolean;
    function Step: Boolean;
    function ReadMemory(Address: QWord; Size: Cardinal; out Buffer): Boolean;
    function WriteMemory(Address: QWord; Size: Cardinal; const Buffer): Boolean;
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

{ External setpgid function }
function c_setpgid(pid: TPid; pgid: TPid): cInt; cdecl; external 'c' name 'setpgid';

var
  { Ctrl+C support: unit-level state for SIGINT handler }
  gWaitingPID: TPid = -1;           { PID of tracee we are blocked waiting on; -1 = not waiting }
  gUserInterrupted: Boolean = False; { Set True by SIGINT handler }

procedure HandleSIGINT(Sig: cInt); cdecl;
begin
  if gWaitingPID > 0 then
    FpKill(gWaitingPID, SIGSTOP);
  gUserInterrupted := True;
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
begin
  Result := False;

  if FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Already attached to PID ', FPID);
    Exit;
  end;

  FPID := PID;

  // Attach to the process
  if ptrace(PTRACE_ATTACH, FPID, nil, nil) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to attach to process ', PID, ': ', SysErrorMessage(fpgeterrno));
    FPID := -1;
    Exit;
  end;

  // Wait for the process to stop
  if FpWaitPid(FPID, @Status, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to wait for process: ', SysErrorMessage(fpgeterrno));
    ptrace(PTRACE_DETACH, FPID, nil, nil);
    FPID := -1;
    Exit;
  end;

  FAttached := True;
  WriteLn(StdErr, '[INFO] Successfully attached to PID ', FPID);
  Result := True;
end;

function TLinuxPtraceAdapter.Detach: Boolean;
var
  I: Integer;
begin
  Result := False;

  if not FAttached then
  begin
    WriteLn(StdErr, '[WARN] Not attached to any process');
    Exit(True);
  end;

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

  if ptrace(PTRACE_DETACH, FPID, nil, nil) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to detach from process: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[INFO] Detached from PID ', FPID);
  FAttached := False;
  FPID := -1;
  Result := True;
end;

function TLinuxPtraceAdapter.Continue: Boolean;
var
  Status: cInt;
  WaitResult: TPid;
  DR6: QWord;
  Regs: TRegisters;
  WatchSlot: Integer;
  Sig: Integer;
  SignalToDeliver: Pointer;
  Stepped: Boolean;
  BpIdx: Integer;
begin
  Result := False;
  FLastFiredWatchpoint := -1;

  if not FAttached then
  begin
    WriteLn(StdErr, '[ERROR] Not attached to any process');
    Exit;
  end;

  // Deliver any pending signal from a previous stop, otherwise no signal
  if FPendingSignal <> 0 then
  begin
    SignalToDeliver := Pointer(PtrUInt(FPendingSignal));
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] Delivering pending signal ', SignalName(FPendingSignal),
              ' to process');
    FPendingSignal := 0;
  end
  else
  begin
    SignalToDeliver := nil;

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
        SignalToDeliver := Pointer(PtrUInt(Sig));
      end
      else if GetRegisters(Regs) then
      begin
        { The step landed on another active breakpoint: that is a hit }
        {$IFDEF CPUX86_64}
        BpIdx := FindBreakpoint(Regs.RIP);
        {$ENDIF}
        {$IFDEF CPUI386}
        BpIdx := FindBreakpoint(Regs.EIP);
        {$ENDIF}
        if (BpIdx >= 0) and FBreakpoints[BpIdx].Active then
        begin
          FLastBreakpointAddr := FBreakpoints[BpIdx].Address;
          {$IFDEF CPUX86_64}
          FLastBreakpointRBP := Regs.RBP;
          {$ENDIF}
          {$IFDEF CPUI386}
          FLastBreakpointRBP := Regs.EBP;
          {$ENDIF}
          if gVerbose then
            WriteLn(StdErr, '[INFO] Hit breakpoint at 0x', IntToHex(FLastBreakpointAddr, 16));
          Exit(True);
        end;
      end;
    end;
  end;

  // Continue + wait loop: re-injects benign signals automatically
  while True do
  begin
    if ptrace(PTRACE_CONT, FPID, nil, SignalToDeliver) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to continue process: ', SysErrorMessage(fpgeterrno));
      Exit;
    end;

    // After the first continue, clear the signal for subsequent iterations
    SignalToDeliver := nil;

    // Wait for process to stop (breakpoint, signal, or exit)
    gWaitingPID := FPID;
    gUserInterrupted := False;
    WaitResult := FpWaitPid(FPID, @Status, 0);
    gWaitingPID := -1;
    if WaitResult = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to wait for process: ', SysErrorMessage(fpgeterrno));
      Exit;
    end;

    // Check why the process stopped
    if WIFSTOPPED(Status) then
    begin
      Sig := WSTOPSIG(Status);

      if Sig = SIGTRAP then
      begin
        // Check DR6 to distinguish watchpoint from software breakpoint
        DR6 := ReadDebugRegister(6);
        // Clear DR6 status to prevent stale triggers
        WriteDebugRegister(6, 0);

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
            FLastBreakpointAddr := Regs.RIP;
            FLastBreakpointRBP := Regs.RBP;
            {$ENDIF}
            {$IFDEF CPUI386}
            FLastBreakpointAddr := Regs.EIP;
            FLastBreakpointRBP := Regs.EBP;
            {$ENDIF}
          end;

          if gVerbose then
            WriteLn(StdErr, '[DEBUG] Hardware watchpoint hit: slot ', WatchSlot);
        end
        else
        begin
          // Software breakpoint (INT3)
          if not HandleBreakpointHit then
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
        // User pressed Ctrl+C or external SIGSTOP — return to prompt
        gUserInterrupted := False;
        WriteLn('');
        WriteLn(StdErr, '[INFO] Interrupted');
        Result := True;
        Exit;
      end
      else if IsStopSignal(Sig) then
      begin
        // Serious signal — stop and report to user
        WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig), ' (signal ', Sig, ')');
        FPendingSignal := Sig;
        Result := True;
        Exit;
      end
      else
      begin
        // Benign signal — re-inject and continue waiting
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Passing through ', SignalName(Sig), ' to process');
        SignalToDeliver := Pointer(PtrUInt(Sig));
        // Loop continues: PTRACE_CONT with signal re-injection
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
  end; { while True }
end;

function TLinuxPtraceAdapter.Step: Boolean;
var
  Regs: TRegisters;
  Status: cInt;
  WaitResult: TPid;
  Sig: Integer;
  SignalToDeliver: Pointer;
  HaveStatus: Boolean;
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

  // Step + wait loop: re-injects benign signals and re-steps automatically
  while True do
  begin
    if not HaveStatus then
    begin
      if ptrace(PTRACE_SINGLESTEP, FPID, nil, SignalToDeliver) = -1 then
      begin
        WriteLn(StdErr, '[ERROR] Failed to single step: ', SysErrorMessage(fpgeterrno));
        Exit;
      end;

      SignalToDeliver := nil;

      // Wait for step to complete
      gWaitingPID := FPID;
      gUserInterrupted := False;
      WaitResult := FpWaitPid(FPID, @Status, 0);
      gWaitingPID := -1;
      if WaitResult = -1 then
      begin
        WriteLn(StdErr, '[ERROR] Failed to wait for step: ', SysErrorMessage(fpgeterrno));
        Exit;
      end;
    end;
    HaveStatus := False;

    // Check step result
    if WIFSTOPPED(Status) then
    begin
      Sig := WSTOPSIG(Status);

      if Sig = SIGTRAP then
      begin
        // Normal single-step completion
        if gVerbose then WriteLn(StdErr, '[INFO] Step complete');
        { The program now stops here: locals, evaluation and the next step
          anchor on this address, not on the breakpoint hit before the step. }
        if GetRegisters(Regs) then
        begin
          {$IFDEF CPUX86_64}
          FLastBreakpointAddr := Regs.RIP;
          FLastBreakpointRBP := Regs.RBP;
          {$ENDIF}
          {$IFDEF CPUI386}
          FLastBreakpointAddr := Regs.EIP;
          FLastBreakpointRBP := Regs.EBP;
          {$ENDIF}
        end;
        Result := True;
        Exit;
      end
      else if Sig = SIGSTOP then
      begin
        // User pressed Ctrl+C during step — return to prompt
        gUserInterrupted := False;
        WriteLn('');
        WriteLn(StdErr, '[INFO] Interrupted');
        Result := True;
        Exit;
      end
      else if IsStopSignal(Sig) then
      begin
        // Serious signal during step — stop and report
        WriteLn(StdErr, '[INFO] Process received ', SignalName(Sig),
                ' (signal ', Sig, ') during step');
        FPendingSignal := Sig;
        Result := True;
        Exit;
      end
      else
      begin
        // Benign signal during step — re-inject and re-step
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Passing through ', SignalName(Sig),
                  ' during step');
        SignalToDeliver := Pointer(PtrUInt(Sig));
        // Loop continues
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
  end; { while True }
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
    Data := ptrace(PTRACE_PEEKDATA, FPID, Pointer(PtrUInt(Address + Offset)), nil);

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
      Data := ptrace(PTRACE_PEEKDATA, FPID, Pointer(PtrUInt(Address + Offset)), nil);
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
    if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(Address + Offset)), Pointer(Data)) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] Failed to write memory at $', IntToHex(Address + Offset, 16),
              ': ', SysErrorMessage(__errno_location^));
      Exit;
    end;

    Inc(Offset, SizeOf(cLong));
  end;

  Result := True;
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

  if ptrace(PTRACE_GETREGS, FPID, nil, @KernelRegs) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get registers: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  {$IFDEF CPUX86_64}
  Regs.RAX := KernelRegs.rax;
  Regs.RBX := KernelRegs.rbx;
  Regs.RCX := KernelRegs.rcx;
  Regs.RDX := KernelRegs.rdx;
  Regs.RSI := KernelRegs.rsi;
  Regs.RDI := KernelRegs.rdi;
  Regs.RBP := KernelRegs.rbp;
  Regs.RSP := KernelRegs.rsp;
  Regs.R8 := KernelRegs.r8;
  Regs.R9 := KernelRegs.r9;
  Regs.R10 := KernelRegs.r10;
  Regs.R11 := KernelRegs.r11;
  Regs.R12 := KernelRegs.r12;
  Regs.R13 := KernelRegs.r13;
  Regs.R14 := KernelRegs.r14;
  Regs.R15 := KernelRegs.r15;
  Regs.RIP := KernelRegs.rip;
  Regs.RFLAGS := KernelRegs.eflags;
  {$ENDIF}

  {$IFDEF CPUI386}
  Regs.EAX := KernelRegs.eax;
  Regs.EBX := KernelRegs.ebx;
  Regs.ECX := KernelRegs.ecx;
  Regs.EDX := KernelRegs.edx;
  Regs.ESI := KernelRegs.esi;
  Regs.EDI := KernelRegs.edi;
  Regs.EBP := KernelRegs.ebp;
  Regs.ESP := KernelRegs.esp;
  Regs.EIP := KernelRegs.eip;
  Regs.EFLAGS := KernelRegs.eflags;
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

  if ptrace(PTRACE_GETREGS, FPID, nil, @KernelRegs) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to get current registers: ', SysErrorMessage(fpgeterrno));
    Exit;
  end;

  // Update with new values
  {$IFDEF CPUX86_64}
  KernelRegs.rax := Regs.RAX;
  KernelRegs.rbx := Regs.RBX;
  KernelRegs.rcx := Regs.RCX;
  KernelRegs.rdx := Regs.RDX;
  KernelRegs.rsi := Regs.RSI;
  KernelRegs.rdi := Regs.RDI;
  KernelRegs.rbp := Regs.RBP;
  KernelRegs.rsp := Regs.RSP;
  KernelRegs.r8 := Regs.R8;
  KernelRegs.r9 := Regs.R9;
  KernelRegs.r10 := Regs.R10;
  KernelRegs.r11 := Regs.R11;
  KernelRegs.r12 := Regs.R12;
  KernelRegs.r13 := Regs.R13;
  KernelRegs.r14 := Regs.R14;
  KernelRegs.r15 := Regs.R15;
  KernelRegs.rip := Regs.RIP;
  KernelRegs.eflags := Regs.RFLAGS;
  {$ENDIF}

  {$IFDEF CPUI386}
  KernelRegs.eax := Regs.EAX;
  KernelRegs.ebx := Regs.EBX;
  KernelRegs.ecx := Regs.ECX;
  KernelRegs.edx := Regs.EDX;
  KernelRegs.esi := Regs.ESI;
  KernelRegs.edi := Regs.EDI;
  KernelRegs.ebp := Regs.EBP;
  KernelRegs.esp := Regs.ESP;
  KernelRegs.eip := Regs.EIP;
  KernelRegs.eflags := Regs.EFLAGS;
  {$ENDIF}

  // Set the registers
  if ptrace(PTRACE_SETREGS, FPID, nil, @KernelRegs) = -1 then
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
  BreakpointAddr := Regs.RIP - 1;
  {$ENDIF}
  {$IFDEF CPUI386}
  BreakpointAddr := Regs.EIP - 1;
  {$ENDIF}

  // Store the breakpoint address and frame pointer for scope-aware variable evaluation
  FLastBreakpointAddr := BreakpointAddr;
  {$IFDEF CPUX86_64}
  FLastBreakpointRBP := Regs.RBP;
  {$ENDIF}
  {$IFDEF CPUI386}
  FLastBreakpointRBP := Regs.EBP;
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
  Regs.RIP := BreakpointAddr;
  {$ENDIF}
  {$IFDEF CPUI386}
  Regs.EIP := BreakpointAddr;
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
begin
  Result := False;
  Stepped := False;
  Status := 0;
  if not GetRegisters(Regs) then
    Exit;
  {$IFDEF CPUX86_64}
  PC := Regs.RIP;
  {$ENDIF}
  {$IFDEF CPUI386}
  PC := Regs.EIP;
  {$ENDIF}
  Idx := FindBreakpoint(PC);
  if (Idx < 0) or not FBreakpoints[Idx].Active then
    Exit(True);

  if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(PC)),
            Pointer(FBreakpoints[Idx].OriginalData)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to restore original instruction');
    Exit;
  end;
  if ptrace(PTRACE_SINGLESTEP, FPID, nil, nil) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to single-step over breakpoint');
    Exit;
  end;
  if FpWaitPid(FPID, @Status, 0) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] Failed to wait for single-step');
    Exit;
  end;
  Stepped := True;
  if not WIFSTOPPED(Status) then
    Exit(True);  { the process ended: there is nothing to re-insert into }

  { Clear DR6 in case the stepped instruction triggered a watchpoint }
  WriteDebugRegister(6, 0);
  if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(PC)),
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

      if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(Address)), Pointer(ModifiedData)) = -1 then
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
  Data := ptrace(PTRACE_PEEKDATA, FPID, Pointer(PtrUInt(Address)), nil);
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
  if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(Address)), Pointer(ModifiedData)) = -1 then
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
  if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(Address)),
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
  Result := Regs.RIP;
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := Regs.EIP;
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
  Result := Regs.RBP;
  {$ENDIF}
  {$IFDEF CPUI386}
  Result := Regs.EBP;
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

const
  { Offset of u_debugreg[0] in struct user (x86_64 Linux) }
  DR_OFFSET_BASE = 848;

function TLinuxPtraceAdapter.ReadDebugRegister(RegIndex: Integer): QWord;
begin
  Result := QWord(ptrace(PTRACE_PEEKUSER, FPID,
    Pointer(PtrUInt(DR_OFFSET_BASE + RegIndex * 8)), nil));
end;

function TLinuxPtraceAdapter.WriteDebugRegister(RegIndex: Integer; Value: QWord): Boolean;
begin
  Result := ptrace(PTRACE_POKEUSER, FPID,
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
  if not WriteDebugRegister(Slot, Address) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write watchpoint address to DR', Slot);
    Result := -1;
    Exit;
  end;

  { Read current DR7, set bits for this slot }
  DR7 := ReadDebugRegister(7);

  EnableBit := QWord(1) shl (2 * Slot);
  CondBits := CondCode shl (16 + 4 * Slot);
  LenBits := LenCode shl (18 + 4 * Slot);

  DR7 := DR7 or EnableBit or CondBits or LenBits;

  if not WriteDebugRegister(7, DR7) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to write DR7 control register');
    Result := -1;
    Exit;
  end;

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
  DR7 := ReadDebugRegister(7);
  Mask := not (QWord($3) shl (2 * Slot) or QWord($F) shl (16 + 4 * Slot));
  DR7 := DR7 and Mask;

  if not WriteDebugRegister(7, DR7) then
  begin
    WriteLn(StdErr, '[ERROR] Failed to clear DR7 for slot ', Slot);
    Exit;
  end;

  { Clear address register }
  WriteDebugRegister(Slot, 0);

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

  SentinelAddr := SavedRegs.RIP;

  { 2. Save original byte at sentinel address }
  OrigData := ptrace(PTRACE_PEEKDATA, FPID, Pointer(PtrUInt(SentinelAddr)), nil);
  if (OrigData = -1) and (fpgeterrno <> 0) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to read memory at sentinel');
    Exit;
  end;
  OrigByte := Byte(OrigData and $FF);

  { 3. Write INT3 at sentinel address }
  if ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(SentinelAddr)),
            Pointer(OrigData and cLong($FFFFFFFFFFFFFF00) or $CC)) = -1 then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to write INT3 sentinel');
    Exit;
  end;

  { 4. Compute new RSP — skip red zone (128 bytes), align to 16 bytes }
  NewRSP := (SavedRegs.RSP - 128 - 8) and QWord($FFFFFFFFFFFFFFF0);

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
      ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));
      Exit;
    end;
  end;

  { 6. Write return address (sentinel) at [NewRSP] }
  ReturnAddr := SentinelAddr;
  if not WriteMemory(NewRSP, 8, ReturnAddr) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to write return address');
    ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));
    Exit;
  end;

  { 7. Set up registers for call }
  NewRegs := SavedRegs;
  NewRegs.RIP := MethodAddr;
  NewRegs.RSP := NewRSP;
  NewRegs.RDI := SelfPtr;
  if ManagedReturn then
    NewRegs.RSI := ResultBufAddr;

  if not SetRegisters(NewRegs) then
  begin
    WriteLn(StdErr, '[ERROR] InjectCall: failed to set registers');
    ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] InjectCall: calling $', IntToHex(MethodAddr, 16),
            ' Self=$', IntToHex(SelfPtr, 16),
            ' RSP=$', IntToHex(NewRSP, 16));

  { 8. Continue execution — method runs and returns to INT3 sentinel }
  Iterations := 0;
  repeat
    if ptrace(PTRACE_CONT, FPID, nil, nil) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to continue');
      Break;
    end;

    if FpWaitPid(FPID, @Status, 0) = -1 then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: failed to wait');
      Break;
    end;

    { Check if process exited }
    if WIFEXITED(Status) or WIFSIGNALED(Status) then
    begin
      WriteLn(StdErr, '[ERROR] InjectCall: process terminated during injection');
      FAttached := False;
      FPID := -1;
      Exit;
    end;

    if not WIFSTOPPED(Status) then
      Break;

    { Check if we hit our sentinel INT3 }
    if not GetRegisters(RetRegs) then
      Break;
    StoppedAddr := RetRegs.RIP - 1;  { RIP points after INT3 }

    if StoppedAddr = SentinelAddr then
    begin
      { We hit the sentinel — method returned successfully }
      RetValue := RetRegs.RAX;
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
      RetRegs.RIP := StoppedAddr;
      SetRegisters(RetRegs);
      { Restore original instruction }
      ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(StoppedAddr)),
             Pointer(FBreakpoints[BpIdx].OriginalData));
      { Single-step past it }
      ptrace(PTRACE_SINGLESTEP, FPID, nil, nil);
      FpWaitPid(FPID, @Status, 0);
      WriteDebugRegister(6, 0);
      { Re-insert the breakpoint }
      ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(StoppedAddr)),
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
  ptrace(PTRACE_POKEDATA, FPID, Pointer(PtrUInt(SentinelAddr)), Pointer(OrigData));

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
  Result := QWord(ptrace(PTRACE_PEEKUSER, FPID,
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
