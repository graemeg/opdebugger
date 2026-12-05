{
  PDR Debugger - Debug Adapter Protocol framing

  Copyright (c) 2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  DAP messages are JSON bodies preceded by a "Content-Length: N" header
  and a blank line (CRLF CRLF).  Other headers are ignored.
}
unit dap_wire;

interface

uses
  SysUtils, Streams, opdf_streams;

{ Read one message body; False at end of stream (or a malformed header). }
function ReadDapMessage(AStream: TInputStream; out ABody: string): Boolean;
procedure WriteDapMessage(AStream: TOutputStream; const ABody: string);

implementation

{ One header line without its line end; False at the end of the stream.
  Headers are ASCII, so each byte is one character. }
function ReadHeaderLine(AStream: TInputStream; out ALine: string): Boolean;
var
  B: Byte;
begin
  ALine := '';
  Result := False;
  while AStream.Read(@B, 1) = 1 do
  begin
    if B = 10 then
    begin
      if (Length(ALine) > 0) and (OrdAt(ALine, Length(ALine) - 1) = 13) then
        SetLength(ALine, Length(ALine) - 1);
      Exit(True);
    end;
    ALine := ALine + Chr(B);
  end;
end;

function ReadDapMessage(AStream: TInputStream; out ABody: string): Boolean;
var
  Line: string;
  Len, Got, N: Int;
begin
  ABody := '';
  Len := -1;
  repeat
    if not ReadHeaderLine(AStream, Line) then
      Exit(False);
    if SameText(Copy(Line, 0, 15), 'Content-Length:') then
      Len := StrToIntDef(Trim(Copy(Line, 15, Length(Line))), -1);
  until Line = '';
  if Len < 0 then
    Exit(False);
  SetLength(ABody, Len);
  Got := 0;
  while Got < Len do
  begin
    N := AStream.Read(Pointer(ABody) + Got, Len - Got);
    if N <= 0 then
      Exit(False);
    Got := Got + N;
  end;
  Result := True;
end;

procedure WriteDapMessage(AStream: TOutputStream; const ABody: string);
var
  Msg: string;
begin
  Msg := 'Content-Length: ' + IntToStr(Length(ABody)) + #13#10#13#10 + ABody;
  WriteExact(AStream, Pointer(Msg), Length(Msg));
end;

end.
