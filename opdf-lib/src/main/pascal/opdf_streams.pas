{
  OPDF Library - stream helpers

  Copyright (c) 2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  What FPC's TStream.ReadBuffer gave the readers: a read that either
  fills the whole buffer or raises.  Blaise's IInputStream.Read may
  return fewer bytes than asked for, as a POSIX read does.
}
unit opdf_streams;

interface

uses
  SysUtils, Streams;

{ Read exactly ACount bytes from AStream into ABuf; raise EStreamError
  when the stream ends first. }
procedure ReadExact(AStream: TInputStream; ABuf: Pointer; ACount: Int);

{ The next ACount bytes of AStream, as a string; raise EStreamError when
  the stream ends first. }
function ReadBytes(AStream: TInputStream; ACount: Int): string;

{ Write ACount bytes from ABuf to AStream; raise EStreamError when the
  stream takes fewer. }
procedure WriteExact(AStream: TOutputStream; ABuf: Pointer; ACount: Int);

implementation

procedure WriteExact(AStream: TOutputStream; ABuf: Pointer; ACount: Int);
begin
  if ACount <= 0 then
    Exit;
  if AStream.Write(ABuf, ACount) <> ACount then
    raise EStreamError.Create(Format('short write: %d bytes', [ACount]));
end;

procedure ReadExact(AStream: TInputStream; ABuf: Pointer; ACount: Int);
var
  Got, N: Int;
begin
  Got := 0;
  while Got < ACount do
  begin
    N := AStream.Read(ABuf + Got, ACount - Got);
    if N <= 0 then
      raise EStreamError.Create(Format('stream ended after %d of %d bytes',
        [Got, ACount]));
    Got := Got + N;
  end;
end;

function ReadBytes(AStream: TInputStream; ACount: Int): string;
begin
  Result := '';
  if ACount <= 0 then
    Exit;
  SetLength(Result, ACount);
  ReadExact(AStream, Pointer(Result), ACount);
end;

end.
