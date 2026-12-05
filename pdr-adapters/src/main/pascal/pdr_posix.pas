{
  PDR Debugger - POSIX process-control calls

  Copyright (c) 2025-2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  The C library routines the ptrace-based process controllers call (macOS,
  Linux and FreeBSD), bound with external 'c', plus the wait-status macros
  as functions.  It stands in for the part of FPC's BaseUnix that pdr used;
  the names keep BaseUnix's Fp prefix so the controllers read as before.

  Signal numbers and ptrace requests differ between the systems and stay
  in each controller.  Only the layouts that differ are chosen here: the
  sigaction record and the errno accessor.
}
unit pdr_posix;

interface

type
  TPid = Int32;
  PInt32 = ^Int32;
  PPChar = ^PChar;

  TTimeSpec = record
    tv_sec: Int64;
    tv_nsec: Int64;
  end;
  PTimeSpec = ^TTimeSpec;

  { A signal handler as the C library calls it }
  SigActionHandler = procedure(Sig: Int32); cdecl;

{$IFDEF LINUX}
  { glibc struct sigaction: the 1024-bit kernel-independent sigset_t }
  SigActionRec = record
    sa_handler: SigActionHandler;
    sa_mask: array[0..15] of UInt64;
    sa_flags: Int32;
    sa_restorer: Pointer;
  end;
{$ENDIF}
{$IFDEF FREEBSD}
  SigActionRec = record
    sa_handler: SigActionHandler;
    sa_flags: Int32;
    sa_mask: array[0..3] of UInt32;
  end;
{$ENDIF}
{$IFDEF DARWIN}
  SigActionRec = record
    sa_handler: SigActionHandler;
    sa_mask: UInt32;
    sa_flags: Int32;
  end;
{$ENDIF}
  PSigActionRec = ^SigActionRec;

const
  O_RDWR = 2;
  { fcntl commands and flags; the same on Linux, FreeBSD and macOS }
  F_SETFD = 2;
  FD_CLOEXEC = 1;
{$IFDEF LINUX}
  SA_RESTART = $10000000;
{$ELSE}
  SA_RESTART = $0002;
{$ENDIF}

function FpFork(): TPid;
function FpExecV(APath: PChar; AArgv: PPChar): Int32;
function FpWaitPid(APid: TPid; AStatus: PInt32; AOptions: Int32): TPid;
function FpKill(APid: TPid; ASig: Int32): Int32;
function FpSigAction(ASig: Int32; AAct, AOldAct: PSigActionRec): Int32;
function FpOpen(const APath: string; AFlags: Int32): Int32;
function FpClose(AFd: Int32): Int32;
function FpDup(AFd: Int32): Int32;
function FpDup2(AOldFd, ANewFd: Int32): Int32;
function FpFcntl(AFd, ACmd, AArg: Int32): Int32;
function FpNanoSleep(AReq, ARem: PTimeSpec): Int32;
{ Ends the process at once, without running exit handlers: the forked
  child's way out when exec fails }
procedure FpExit(AStatus: Int32);
function FpGetErrno(): Int32;

{ Wait-status decoding; the encoding is the same on all three systems }
function WIFEXITED(AStatus: Int32): Boolean;
function WEXITSTATUS(AStatus: Int32): Int32;
function WIFSIGNALED(AStatus: Int32): Boolean;
function WTERMSIG(AStatus: Int32): Int32;
function WIFSTOPPED(AStatus: Int32): Boolean;
function WSTOPSIG(AStatus: Int32): Int32;

implementation

function c_fork(): Int32; cdecl; external 'c' name 'fork';
function c_execv(APath: PChar; AArgv: PPChar): Int32; cdecl;
  external 'c' name 'execv';
function c_waitpid(APid: Int32; AStatus: PInt32; AOptions: Int32): Int32;
  cdecl; external 'c' name 'waitpid';
function c_kill(APid: Int32; ASig: Int32): Int32; cdecl; external 'c' name 'kill';
function c_sigaction(ASig: Int32; AAct, AOldAct: PSigActionRec): Int32; cdecl;
  external 'c' name 'sigaction';
function c_open(APath: PChar; AFlags: Int32): Int32; cdecl; external 'c' name 'open';
function c_close(AFd: Int32): Int32; cdecl; external 'c' name 'close';
function c_dup(AFd: Int32): Int32; cdecl; external 'c' name 'dup';
function c_dup2(AOldFd, ANewFd: Int32): Int32; cdecl; external 'c' name 'dup2';
{ fcntl is variadic: its third argument goes where the C rules put an
  extra argument (on the stack on Apple arm64) }
function c_fcntl(AFd, ACmd: Int32): Int32; cdecl; varargs;
  external 'c' name 'fcntl';
function c_nanosleep(AReq, ARem: PTimeSpec): Int32; cdecl;
  external 'c' name 'nanosleep';
procedure c_exit(AStatus: Int32); cdecl; external 'c' name '_exit';
{$IFDEF LINUX}
function c_errno_ptr(): PInt32; cdecl; external 'c' name '__errno_location';
{$ELSE}
function c_errno_ptr(): PInt32; cdecl; external 'c' name '__error';
{$ENDIF}

function FpFork(): TPid;
begin
  Result := c_fork();
end;

function FpExecV(APath: PChar; AArgv: PPChar): Int32;
begin
  Result := c_execv(APath, AArgv);
end;

function FpWaitPid(APid: TPid; AStatus: PInt32; AOptions: Int32): TPid;
begin
  Result := c_waitpid(APid, AStatus, AOptions);
end;

function FpKill(APid: TPid; ASig: Int32): Int32;
begin
  Result := c_kill(APid, ASig);
end;

function FpSigAction(ASig: Int32; AAct, AOldAct: PSigActionRec): Int32;
begin
  Result := c_sigaction(ASig, AAct, AOldAct);
end;

function FpOpen(const APath: string; AFlags: Int32): Int32;
begin
  Result := c_open(PChar(APath), AFlags);
end;

function FpClose(AFd: Int32): Int32;
begin
  Result := c_close(AFd);
end;

function FpDup(AFd: Int32): Int32;
begin
  Result := c_dup(AFd);
end;

function FpFcntl(AFd, ACmd, AArg: Int32): Int32;
begin
  Result := c_fcntl(AFd, ACmd, AArg);
end;

function FpDup2(AOldFd, ANewFd: Int32): Int32;
begin
  Result := c_dup2(AOldFd, ANewFd);
end;

function FpNanoSleep(AReq, ARem: PTimeSpec): Int32;
begin
  Result := c_nanosleep(AReq, ARem);
end;

procedure FpExit(AStatus: Int32);
begin
  c_exit(AStatus);
end;

function FpGetErrno(): Int32;
begin
  Result := c_errno_ptr()^;
end;

function WIFEXITED(AStatus: Int32): Boolean;
begin
  Result := (AStatus and $7F) = 0;
end;

function WEXITSTATUS(AStatus: Int32): Int32;
begin
  Result := (AStatus shr 8) and $FF;
end;

function WIFSIGNALED(AStatus: Int32): Boolean;
begin
  Result := ((AStatus and $7F) <> 0) and ((AStatus and $7F) <> $7F);
end;

function WTERMSIG(AStatus: Int32): Int32;
begin
  Result := AStatus and $7F;
end;

function WIFSTOPPED(AStatus: Int32): Boolean;
begin
  Result := (AStatus and $FF) = $7F;
end;

function WSTOPSIG(AStatus: Int32): Int32;
begin
  Result := (AStatus shr 8) and $FF;
end;

end.
