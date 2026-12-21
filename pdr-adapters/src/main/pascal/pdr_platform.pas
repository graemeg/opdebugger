{
  PDR Debugger - Platform selection

  Copyright (c) 2025-2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  The one place pdr chooses code by the operating system it is built for.
  Each OS adapter speaks to its own kernel interface (Mach on macOS, ptrace
  on Linux and FreeBSD, the Win32 debugging API on Windows), so exactly one
  is compiled in; everything above this
  unit sees only IProcessController.  The CPU is not chosen here or anywhere
  at compile time: the controller reports the debuggee's (GetCpuArch) and
  CreateArchAdapter picks the matching IArchAdapter from it.

  Cross-compiling selects the target's adapter, as --target defines the
  target's OS symbol.
}
unit pdr_platform;

interface

uses
  pdr_ports;

{ The process controller for this OS.  ARedirectChildIO gives the debuggee
  its own pipes for standard input and output, for when pdr's own standard
  input is not a terminal. }
function CreatePlatformController(ARedirectChildIO: Boolean): IProcessController;

{ Whether pdr's standard input is a terminal }
function StdInIsTerminal(): Boolean;

{ Takes standard input and output for a protocol, as pdr-dap does: AInFd
  and AOutFd become private descriptors for them that a debuggee does not
  inherit, standard input then reads the null device and standard output
  writes to standard error, so pdr's messages and a debuggee's output stay
  off the protocol channel. }
procedure ClaimStdioForProtocol(out AInFd, AOutFd: Int32);

implementation

uses
{$IFDEF DARWIN}
  pdr_macos_mach,
{$ENDIF}
{$IFDEF LINUX}
  pdr_linux_ptrace,
{$ENDIF}
{$IFDEF FREEBSD}
  pdr_freebsd_ptrace,
{$ENDIF}
{$IFDEF WINDOWS}
  pdr_windows_debug;
{$ELSE}
  pdr_posix;
{$ENDIF}

{$IFDEF WINDOWS}
const
  STD_INPUT_HANDLE = UInt32(-10);
  STD_OUTPUT_HANDLE = UInt32(-11);
  STD_ERROR_HANDLE = UInt32(-12);
  FILE_TYPE_CHAR = 2;
  DUPLICATE_CLOSE_SOURCE = 1;
  DUPLICATE_SAME_ACCESS = 2;
  GENERIC_READ = UInt32($80000000);
  GENERIC_WRITE = $40000000;
  FILE_SHARE_READ = 1;
  FILE_SHARE_WRITE = 2;
  OPEN_EXISTING = 3;

function W32GetStdHandle(AWhich: UInt32): Pointer;
  external 'kernel32' name 'GetStdHandle';
function W32SetStdHandle(AWhich: UInt32; AHandle: Pointer): Int32;
  external 'kernel32' name 'SetStdHandle';
function W32GetFileType(AHandle: Pointer): UInt32;
  external 'kernel32' name 'GetFileType';
function W32GetCurrentProcess(): Pointer;
  external 'kernel32' name 'GetCurrentProcess';
function W32DuplicateHandle(ASourceProcess, ASource, ATargetProcess: Pointer;
  ATarget: Pointer; AAccess: UInt32; AInherit: Int32;
  AOptions: UInt32): Int32; external 'kernel32' name 'DuplicateHandle';
function W32CreateFileW(AName: Pointer; AAccess, AShare: UInt32;
  ASecurity: Pointer; ADisposition, AFlags: UInt32;
  ATemplate: Pointer): Pointer; external 'kernel32' name 'CreateFileW';
{ The RTL's descriptor for a Win32 handle }
function _WinFdAdd(AHandle: Pointer): Int32; external name '_WinFdAdd';
{$ELSE}
function c_isatty(fd: Int32): Int32; cdecl; external 'c' name 'isatty';
{$ENDIF}

function CreatePlatformController(ARedirectChildIO: Boolean): IProcessController;
{$IFDEF DARWIN}
var
  Adapter: TMacOSMachAdapter;
begin
  Adapter := TMacOSMachAdapter.Create();
{$ENDIF}
{$IFDEF LINUX}
var
  Adapter: TLinuxPtraceAdapter;
begin
  Adapter := TLinuxPtraceAdapter.Create();
{$ENDIF}
{$IFDEF FREEBSD}
var
  Adapter: TFreeBSDPtraceAdapter;
begin
  Adapter := TFreeBSDPtraceAdapter.Create();
{$ENDIF}
{$IFDEF WINDOWS}
var
  Adapter: TWindowsDebugAdapter;
begin
  Adapter := TWindowsDebugAdapter.Create();
{$ENDIF}
  Adapter.RedirectChildIO := ARedirectChildIO;
  Result := Adapter;
end;

function StdInIsTerminal(): Boolean;
begin
{$IFDEF WINDOWS}
  Result := W32GetFileType(W32GetStdHandle(STD_INPUT_HANDLE)) = FILE_TYPE_CHAR;
{$ELSE}
  Result := c_isatty(0) <> 0;
{$ENDIF}
end;

{$IFDEF WINDOWS}
{ A descriptor for the standard handle AWhich, moved to a handle a child
  does not inherit: the original, which pdr's parent made inheritable, is
  closed, as dup2 over fd 0 or 1 closes it on POSIX. }
function MoveStdHandleToFd(AWhich: UInt32): Int32;
var
  H: Pointer;
begin
  Result := -1;
  H := nil;
  if W32DuplicateHandle(W32GetCurrentProcess(), W32GetStdHandle(AWhich),
       W32GetCurrentProcess(), @H, 0, 0,
       DUPLICATE_SAME_ACCESS or DUPLICATE_CLOSE_SOURCE) <> 0 then
    Result := _WinFdAdd(H);
end;

procedure ClaimStdioForProtocol(out AInFd, AOutFd: Int32);
var
  Name: array[0..3] of UInt16;
  Nul: Pointer;
begin
  AInFd := MoveStdHandleToFd(STD_INPUT_HANDLE);
  AOutFd := MoveStdHandleToFd(STD_OUTPUT_HANDLE);
  Name[0] := Ord('N');
  Name[1] := Ord('U');
  Name[2] := Ord('L');
  Name[3] := 0;
  Nul := W32CreateFileW(@Name[0], GENERIC_READ or GENERIC_WRITE,
    FILE_SHARE_READ or FILE_SHARE_WRITE, nil, OPEN_EXISTING, 0, nil);
  if Nul = Pointer(-1) then
    Nul := nil;
  W32SetStdHandle(STD_INPUT_HANDLE, Nul);
  W32SetStdHandle(STD_OUTPUT_HANDLE, W32GetStdHandle(STD_ERROR_HANDLE));
end;
{$ELSE}
{ A private copy of AFd that children do not inherit. }
function PrivateCopy(AFd: Int32): Int32;
begin
  Result := FpDup(AFd);
  FpFcntl(Result, F_SETFD, FD_CLOEXEC);
end;

procedure ClaimStdioForProtocol(out AInFd, AOutFd: Int32);
var
  NullFd: Int32;
begin
  AInFd := PrivateCopy(0);
  AOutFd := PrivateCopy(1);
  NullFd := FpOpen('/dev/null', O_RDWR);
  if NullFd >= 0 then
  begin
    FpDup2(NullFd, 0);
    if NullFd > 2 then
      FpClose(NullFd);
  end;
  FpDup2(2, 1);
end;
{$ENDIF}

end.
