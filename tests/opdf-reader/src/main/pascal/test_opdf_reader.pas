{
  OPDF Reader Unit Tests

  Copyright (c) 2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Builds OPDF headers in memory and checks that TOPDFReader accepts the
  format version it reads, and that it reports a header of another
  version by name (both the first header and a later unit's header)
  instead of misreading the records that follow.
}
program test_opdf_reader;

uses
  SysUtils, Streams, opdf_types, opdf_io, opdf_demangle;

var
  Passed: Int = 0;
  Failed: Int = 0;

procedure Check(const AName: String; ACondition: Boolean; const ADetail: String = '');
begin
  if ACondition then
  begin
    Inc(Passed);
    WriteLn('  PASS  ', AName);
  end
  else
  begin
    Inc(Failed);
    WriteLn('  FAIL  ', AName);
    if ADetail <> '' then
      WriteLn('        ', ADetail);
  end;
end;

procedure WriteHeader(AStream: TMemoryOutputStream; AVersion: UInt16; const AMagic: String = OPDF_MAGIC);
var
  H: TOPDFHeader;
  I: Int;
begin
  FillByte(H, SizeOf(H), 0);
  for I := 0 to 3 do
    H.Magic[I] := OrdAt(AMagic, I);
  H.Version := AVersion;
  H.TargetArch := Ord(archX86_64);
  H.PointerSize := 8;
  AStream.Write(@H, SizeOf(H));
end;

procedure WritePadding(AStream: TMemoryOutputStream; ACount: Int);
var
  Zero: Byte;
  I: Int;
begin
  Zero := 0;
  for I := 1 to ACount do
    AStream.Write(@Zero, 1);
end;

{ A reader over the bytes written to AStream so far. }
function NewReader(AStream: TMemoryOutputStream): TOPDFReader;
begin
  Result := TOPDFReader.Create(TMemoryInputStream.Create(AStream.ToString()));
end;

procedure TestCurrentVersionIsAccepted;
var
  S: TMemoryOutputStream;
  R: TOPDFReader;
begin
  S := TMemoryOutputStream.Create();
  try
    WriteHeader(S, OPDF_VERSION);
    R := NewReader(S);
    try
      Check('current version: header accepted', R.ReadHeader());
      Check('current version: no error', R.Error = '', R.Error);
    finally
      R.Free();
    end;
  finally
    S.Free();
  end;
end;

procedure TestOlderVersionIsReported;
var
  S: TMemoryOutputStream;
  R: TOPDFReader;
begin
  S := TMemoryOutputStream.Create();
  try
    WriteHeader(S, OPDF_VERSION - 1);
    R := NewReader(S);
    try
      Check('older version: header refused', not R.ReadHeader());
      Check('older version: names both versions',
        (Pos('version ' + IntToStr(OPDF_VERSION - 1), R.Error) >= 0) and
        (Pos('version ' + IntToStr(OPDF_VERSION), R.Error) >= 0), R.Error);
      Check('older version: says to rebuild the program',
        Pos('rebuild the program', R.Error) >= 0, R.Error);
    finally
      R.Free();
    end;
  finally
    S.Free();
  end;
end;

procedure TestNewerVersionIsReported;
var
  S: TMemoryOutputStream;
  R: TOPDFReader;
begin
  S := TMemoryOutputStream.Create();
  try
    WriteHeader(S, OPDF_VERSION + 1);
    R := NewReader(S);
    try
      Check('newer version: header refused', not R.ReadHeader());
      Check('newer version: names both versions',
        (Pos('version ' + IntToStr(OPDF_VERSION + 1), R.Error) >= 0) and
        (Pos('version ' + IntToStr(OPDF_VERSION), R.Error) >= 0), R.Error);
      Check('newer version: says to update pdr',
        Pos('update pdr', R.Error) >= 0, R.Error);
    finally
      R.Free();
    end;
  finally
    S.Free();
  end;
end;

procedure TestNotOPDF;
var
  S: TMemoryOutputStream;
  R: TOPDFReader;
begin
  S := TMemoryOutputStream.Create();
  try
    WriteHeader(S, OPDF_VERSION, 'XXXX');
    R := NewReader(S);
    try
      Check('bad magic: header refused', not R.ReadHeader());
      Check('bad magic: reported as not OPDF',
        Pos('not OPDF', R.Error) >= 0, R.Error);
    finally
      R.Free();
    end;
  finally
    S.Free();
  end;
end;

procedure TestNextUnitHeader;
var
  S: TMemoryOutputStream;
  R: TOPDFReader;
begin
  { Two units, the second after linker padding, both current. }
  S := TMemoryOutputStream.Create();
  try
    WriteHeader(S, OPDF_VERSION);
    WritePadding(S, 8);
    WriteHeader(S, OPDF_VERSION);
    R := NewReader(S);
    try
      R.ReadHeader();
      Check('next unit, current version: found', R.TryReadNextHeader());
      Check('next unit, current version: no error', R.Error = '', R.Error);
    finally
      R.Free();
    end;
  finally
    S.Free();
  end;
end;

procedure TestNextUnitHeaderOfAnotherVersion;
var
  S: TMemoryOutputStream;
  R: TOPDFReader;
begin
  { A unit compiled by another compiler, linked into the same program. }
  S := TMemoryOutputStream.Create();
  try
    WriteHeader(S, OPDF_VERSION);
    WritePadding(S, 8);
    WriteHeader(S, OPDF_VERSION - 1);
    R := NewReader(S);
    try
      R.ReadHeader();
      Check('next unit, older version: not taken as a header', not R.TryReadNextHeader());
      Check('next unit, older version: reported',
        Pos('version ' + IntToStr(OPDF_VERSION - 1), R.Error) >= 0, R.Error);
    finally
      R.Free();
    end;
  finally
    S.Free();
  end;
end;

{ One demangler input against what the FPC build returned for it. }
procedure CheckDemangle(const AInput: String; AMangled: Boolean;
  const ADemangled, ASymbol, AMixed, AGeneric: String);
var
  Got: String;
begin
  Check('IsMangledName(' + AInput + ')',
    TFPCDemangler.IsMangledName(AInput) = AMangled);
  Got := TFPCDemangler.Demangle(AInput);
  Check('Demangle(' + AInput + ')', Got = ADemangled, 'got ' + Got);
  Got := TFPCDemangler.ExtractSymbolName(AInput);
  Check('ExtractSymbolName(' + AInput + ')', Got = ASymbol, 'got ' + Got);
  Got := TFPCDemangler.ToMixedCase(AInput);
  Check('ToMixedCase(' + AInput + ')', Got = AMixed, 'got ' + Got);
  Got := TFPCDemangler.DemangleGenericName(AInput);
  Check('DemangleGenericName(' + AInput + ')', Got = AGeneric, 'got ' + Got);
end;

{ Every OPDF record has the size the FPC build gives it (the sizes are
  the on-disk format: a renamed field type must not change one). }
procedure CheckSize(const AName: String; AGot, AWant: Int);
begin
  Check('SizeOf(' + AName + ') = ' + IntToStr(AWant), AGot = AWant,
    'got ' + IntToStr(AGot));
end;

procedure TestRecordSizes;
begin
  CheckSize('TOPDFHeader', SizeOf(TOPDFHeader), 32);
  CheckSize('TOPDFRecordHeader', SizeOf(TOPDFRecordHeader), 5);
  CheckSize('TDefPrimitive', SizeOf(TDefPrimitive), 9);
  CheckSize('TDefGlobalVar', SizeOf(TDefGlobalVar), 14);
  CheckSize('TDefShortString', SizeOf(TDefShortString), 7);
  CheckSize('TDefAnsiString', SizeOf(TDefAnsiString), 14);
  CheckSize('TDefUnicodeString', SizeOf(TDefUnicodeString), 14);
  CheckSize('TDefUtf8String', SizeOf(TDefUtf8String), 12);
  CheckSize('TDefPointer', SizeOf(TDefPointer), 10);
  CheckSize('TFieldDescriptor', SizeOf(TFieldDescriptor), 10);
  CheckSize('TDefArray', SizeOf(TDefArray), 12);
  CheckSize('TDefRecord', SizeOf(TDefRecord), 14);
  CheckSize('TDefClass', SizeOf(TDefClass), 26);
  CheckSize('TDefProperty', SizeOf(TDefProperty), 32);
  CheckSize('TDefMethod', SizeOf(TDefMethod), 24);
  CheckSize('TDefLocalVar', SizeOf(TDefLocalVar), 13);
  CheckSize('TDefParameter', SizeOf(TDefParameter), 9);
  CheckSize('TDefLineInfo', SizeOf(TDefLineInfo), 16);
  CheckSize('TDefFunctionScope', SizeOf(TDefFunctionScope), 24);
  CheckSize('TDefEnum', SizeOf(TDefEnum), 11);
  CheckSize('TEnumMember', SizeOf(TEnumMember), 10);
  CheckSize('TDefInterface', SizeOf(TDefInterface), 31);
  CheckSize('TInterfaceMethodDescriptor', SizeOf(TInterfaceMethodDescriptor), 7);
  CheckSize('TDefSet', SizeOf(TDefSet), 15);
  CheckSize('TUnitEntry', SizeOf(TUnitEntry), 6);
  CheckSize('TDefUnitDirectory', SizeOf(TDefUnitDirectory), 2);
  CheckSize('TDefConstant', SizeOf(TDefConstant), 11);
  CheckSize('TDefClassVar', SizeOf(TDefClassVar), 18);
  CheckSize('TDefClassConst', SizeOf(TDefClassConst), 15);
  CheckSize('TUnwindRule', SizeOf(TUnwindRule), 7);
  CheckSize('TDefUnwindInfo', SizeOf(TDefUnwindInfo), 18);
  CheckSize('TDefRuntimeHelper', SizeOf(TDefRuntimeHelper), 9);
  CheckSize('TDefWeakRef', SizeOf(TDefWeakRef), 10);
end;

procedure TestDemangler;
begin
  { Expected values come from the FPC build of opdf_demangle (master). }
  CheckDemangle('U_$P$PROG_$$_COUNTER', True, 'Counter', 'COUNTER', 'U$p$prog$$Counter', 'U_$P$PROG_$$_COUNTER');
  CheckDemangle('U_$SYSTEM_$$_INPUT', True, 'Input', 'INPUT', 'U$system$$Input', 'U_$SYSTEM_$$_INPUT');
  CheckDemangle('U_$P$X_$$_FOO$indirect', True, 'Foo', 'FOO', 'U$p$x$$Foo$indirect', 'U_$P$X_$$_FOO$indirect');
  CheckDemangle('U_$FOO', True, 'Foo', 'FOO', 'U$foo', 'U_$FOO');
  CheckDemangle('VMT_$UNIT_$$_TFOO', True, 'Tfoo', 'TFOO', 'Vmt$unit$$Tfoo', 'VMT_$UNIT_$$_TFOO');
  CheckDemangle('INIT_$X', True, 'X', 'X', 'Init$x', 'INIT_$X');
  CheckDemangle('IIDSTR_$ABC', True, 'Abc', 'ABC', 'Iidstr$abc', 'IIDSTR_$ABC');
  CheckDemangle('IID_$ABC', True, 'Abc', 'ABC', 'Iid$abc', 'IID_$ABC');
  CheckDemangle('RTTI_$ABC', True, 'Abc', 'ABC', 'Rtti$abc', 'RTTI_$ABC');
  CheckDemangle('TC_$P$PROG_$$_K', True, 'K', 'K', 'Tc$p$prog$$K', 'TC_$P$PROG_$$_K');
  CheckDemangle('plainName', False, 'plainName', 'plainName', 'Plainname', 'plainName');
  CheckDemangle('', False, '', '', '', '');
  CheckDemangle('MY_VAR_NAME', False, 'MY_VAR_NAME', 'MY_VAR_NAME', 'MyVarName', 'MY_VAR_NAME');
  CheckDemangle('A', False, 'A', 'A', 'A', 'A');
  CheckDemangle('_LEADING', False, '_LEADING', '_LEADING', 'Leading', '_LEADING');
  CheckDemangle('TFOO$1$TBAR', False, 'TFOO$1$TBAR', 'TFOO$1$TBAR', 'Tfoo$1$tbar', 'Tfoo<Tbar>');
  CheckDemangle('TFOO$2$TBAR$TBAZ', False, 'TFOO$2$TBAR$TBAZ', 'TFOO$2$TBAR$TBAZ', 'Tfoo$2$tbar$tbaz', 'Tfoo<Tbar, Tbaz>');
  CheckDemangle('TList<Int>', False, 'TList<Int>', 'TList<Int>', 'Tlist<int>', 'TList<Int>');
  CheckDemangle('$1$X', False, '$1$X', '$1$X', '$1$x', '$1$X');
  CheckDemangle('TFOO$X', False, 'TFOO$X', 'TFOO$X', 'Tfoo$x', 'TFOO$X');
  CheckDemangle('TFOO$12$A$B', False, 'TFOO$12$A$B', 'TFOO$12$A$B', 'Tfoo$12$a$b', 'Tfoo<A, B>');
  CheckDemangle('TFOO$1$', False, 'TFOO$1$', 'TFOO$1$', 'Tfoo$1$', 'TFOO$1$');
  CheckDemangle('TFOO$1', False, 'TFOO$1', 'TFOO$1', 'Tfoo$1', 'TFOO$1');
  CheckDemangle('A__B_', False, 'A__B_', 'A__B_', 'AB', 'A__B_');
end;

begin
  WriteLn('OPDF reader tests (format version ', OPDF_VERSION, ')');
  TestCurrentVersionIsAccepted();
  TestOlderVersionIsReported();
  TestNewerVersionIsReported();
  TestNotOPDF();
  TestNextUnitHeader();
  TestNextUnitHeaderOfAnotherVersion();
  TestDemangler();
  TestRecordSizes();
  WriteLn();
  WriteLn('Passed: ', Passed, '  Failed: ', Failed);
  if Failed > 0 then
    Halt(1);
end.
