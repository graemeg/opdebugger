{
  PDR Debugger - Debug Adapter Protocol server

  Copyright (c) 2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Speaks the Debug Adapter Protocol on stdin and stdout, for IDEs such as
  Hexagram and VS Code:

    pdr-dap

  stdin and stdout carry only the protocol.  Before anything else runs,
  the adapter keeps private copies of them and points fd 1 at stderr, so
  the engine's messages and the debuggee's output (which inherits fd 1
  and 2) go to stderr; the debuggee's stdin is /dev/null.
}
program pdr_dap;

uses
  Classes, SysUtils, Generics.Collections, Streams, pdr_posix,
  dap_wire, dap_backend, dap_session, dap_engine_backend;

type
  TServer = class
  private
    FOut: TFileOutputStream;
  public
    constructor Create(AOutFd: Int32);
    procedure Send(const AJson: string);
  end;

constructor TServer.Create(AOutFd: Int32);
begin
  FOut := TFileOutputStream.FromHandle(AOutFd);
end;

procedure TServer.Send(const AJson: string);
begin
  WriteDapMessage(FOut, AJson);
end;

type
  { Reads requests on its own thread so a pause can interrupt a blocked
    continue: pause is handled at once, the rest are queued for the main
    thread in order.  An empty entry marks the end of the input.

    The thread frees itself: it may be blocked reading when the session
    ends, and the process exit ends it, where releasing the last reference
    to a running thread would wait for it. }
  TReader = class(TThread)
  private
    FInput: TInputStream;
    FSession: TDapSession;
    FQueue: TQueue<string>;
    FLock: TCriticalSection;
    FReady: TEvent;
    procedure Push(const ABody: string);
  protected
    procedure Execute; override;
  public
    constructor Create(AInput: TInputStream; ASession: TDapSession);
    { The next request, waiting for one; False at the end of the input. }
    function Next(out ABody: string): Boolean;
  end;

constructor TReader.Create(AInput: TInputStream; ASession: TDapSession);
begin
  inherited Create(False);
  FInput := AInput;
  FSession := ASession;
  FQueue := TQueue<string>.Create();
  FLock := TCriticalSection.Create();
  FReady := TEvent.Create(False, False);
  FreeOnTerminate := True;
end;

procedure TReader.Push(const ABody: string);
begin
  FLock.Enter();
  try
    FQueue.Enqueue(ABody);
  finally
    FLock.Leave();
  end;
  FReady.SetEvent();
end;

procedure TReader.Execute;
var
  Body: string;
begin
  try
    while ReadDapMessage(FInput, Body) do
      if (Body <> '') and not FSession.HandleWhileRunning(Body) then
        Push(Body);
  except
    on E: Exception do
      { a failed read ends the input as the end of the stream does };
  end;
  Push('');
end;

function TReader.Next(out ABody: string): Boolean;
begin
  repeat
    FLock.Enter();
    try
      if FQueue.Count > 0 then
      begin
        ABody := FQueue.Dequeue();
        Exit(ABody <> '');
      end;
    finally
      FLock.Leave();
    end;
    FReady.WaitFor(INFINITE);
  until False;
end;

{ A private copy of AFd that children do not inherit. }
function PrivateCopy(AFd: Int32): Int32;
begin
  Result := FpDup(AFd);
  FpFcntl(Result, F_SETFD, FD_CLOEXEC);
end;

var
  InFd, OutFd, NullFd: Int32;
  Server: TServer;
  Session: TDapSession;
  Reader: TReader;
  Body: string;
begin
  InFd := PrivateCopy(0);
  OutFd := PrivateCopy(1);
  NullFd := FpOpen('/dev/null', O_RDWR);
  if NullFd >= 0 then
  begin
    FpDup2(NullFd, 0);
    if NullFd > 2 then
      FpClose(NullFd);
  end;
  FpDup2(2, 1);

  Server := TServer.Create(OutFd);
  Session := TDapSession.Create(TEngineBackend.Create(), @Server.Send);
  Reader := TReader.Create(TFileInputStream.FromHandle(InFd), Session);
  while Reader.Next(Body) do
  begin
    Session.Handle(Body);
    if Session.Finished then
      Break;
  end;
end.
