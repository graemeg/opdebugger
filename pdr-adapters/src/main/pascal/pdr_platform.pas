{
  PDR Debugger - Platform selection

  Copyright (c) 2025-2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  The one place pdr chooses code by the operating system it is built for.
  Each OS adapter speaks to its own kernel interface (Mach on macOS, ptrace
  on Linux and FreeBSD), so exactly one is compiled in; everything above this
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

implementation

uses
{$IFDEF DARWIN}
  pdr_macos_mach;
{$ENDIF}
{$IFDEF LINUX}
  pdr_linux_ptrace;
{$ENDIF}
{$IFDEF FREEBSD}
  pdr_freebsd_ptrace;
{$ENDIF}

function c_isatty(fd: Int32): Int32; cdecl; external 'c' name 'isatty';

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
  Adapter.RedirectChildIO := ARedirectChildIO;
  Result := Adapter;
end;

function StdInIsTerminal(): Boolean;
begin
  Result := c_isatty(0) <> 0;
end;

end.
