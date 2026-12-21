{
  OPDF Reader Adapter Unit Tests

  Copyright (c) 2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Writes a small OPDF file, loads it through TOPDFReaderAdapter and checks
  that SetSlide moves every link-time address the adapter holds to where
  a position-independent executable was loaded: a class's VMT and its
  class variables (recClassVar, which FPC emits) as well as globals.
}
program test_opdf_adapter;

uses
  SysUtils, Streams, opdf_types, opdf_streams, pdr_ports, pdr_opdf_adapter;

const
  CLASS_TYPE_ID = 100;
  LINK_VMT = $1000;
  LINK_CLASS_VAR = $2000;
  LINK_GLOBAL = $3000;

var
  Passed: Int = 0;
  Failed: Int = 0;
  GTempDir: String;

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

procedure WriteRecordHeader(S: TOutputStream; ARecType: TOPDFRecordType; APayloadSize: UInt32);
var
  H: TOPDFRecordHeader;
begin
  H.RecType := Ord(ARecType);
  H.RecSize := APayloadSize;
  WriteExact(S, @H, SizeOf(H));
end;

procedure WriteName(S: TOutputStream; const AName: String);
begin
  if Length(AName) > 0 then
    WriteExact(S, Pointer(AName), Length(AName));
end;

{ An OPDF file holding class TCounter (VMT at LINK_VMT) with class variable
  FCount (at LINK_CLASS_VAR), and a global GTotal (at LINK_GLOBAL). }
procedure WriteFixture(const APath: String);
var
  F: TFileOutputStream;
  H: TOPDFHeader;
  C: TDefClass;
  CV: TDefClassVar;
  G: TDefGlobalVar;
  I: Int;
const
  CLASS_NAME = 'TCounter';
  VAR_NAME = 'FCount';
  GLOBAL_NAME = 'GTotal';
begin
  F := TFileOutputStream.Create(APath);

  FillByte(H, SizeOf(H), 0);
  for I := 0 to 3 do
    H.Magic[I] := OrdAt(OPDF_MAGIC, I);
  H.Version := OPDF_VERSION;
  H.TargetArch := Ord(archX86_64);
  H.PointerSize := 8;
  H.TotalRecords := 3;
  WriteExact(F, @H, SizeOf(H));

  FillByte(C, SizeOf(C), 0);
  C.TypeID := CLASS_TYPE_ID;
  C.VMTAddress := LINK_VMT;
  C.InstanceSize := 8;
  C.NameLen := Length(CLASS_NAME);
  WriteRecordHeader(F, recClass, SizeOf(C) + Length(CLASS_NAME));
  WriteExact(F, @C, SizeOf(C));
  WriteName(F, CLASS_NAME);

  FillByte(CV, SizeOf(CV), 0);
  CV.ClassTypeID := CLASS_TYPE_ID;
  CV.Address := LINK_CLASS_VAR;
  CV.NameLen := Length(VAR_NAME);
  WriteRecordHeader(F, recClassVar, SizeOf(CV) + Length(VAR_NAME));
  WriteExact(F, @CV, SizeOf(CV));
  WriteName(F, VAR_NAME);

  FillByte(G, SizeOf(G), 0);
  G.Address := LINK_GLOBAL;
  G.NameLen := Length(GLOBAL_NAME);
  WriteRecordHeader(F, recGlobalVar, SizeOf(G) + Length(GLOBAL_NAME));
  WriteExact(F, @G, SizeOf(G));
  WriteName(F, GLOBAL_NAME);

  F.Close();
end;

procedure CheckAddresses(Adapter: TOPDFReaderAdapter; ASlide: UInt64; const AWhen: String);
var
  TypeInfo: TTypeInfo;
  VarInfo: TVariableInfo;
begin
  if not Adapter.FindTypeByName('TCounter', TypeInfo) or (TypeInfo.ClassInfo = nil) then
  begin
    Check('TCounter found ' + AWhen, False);
    Exit;
  end;
  Check('VMT address ' + AWhen,
    TypeInfo.ClassInfo^.VMTAddress = LINK_VMT + ASlide,
    'got $' + IntToHex(TypeInfo.ClassInfo^.VMTAddress, 1) +
    ', expected $' + IntToHex(LINK_VMT + ASlide, 1));
  if Length(TypeInfo.ClassInfo^.ClassVars) <> 1 then
  begin
    Check('one class variable ' + AWhen, False,
      'got ' + IntToStr(Length(TypeInfo.ClassInfo^.ClassVars)));
    Exit;
  end;
  Check('class variable address ' + AWhen,
    TypeInfo.ClassInfo^.ClassVars[0].Address = LINK_CLASS_VAR + ASlide,
    'got $' + IntToHex(TypeInfo.ClassInfo^.ClassVars[0].Address, 1) +
    ', expected $' + IntToHex(LINK_CLASS_VAR + ASlide, 1));
  Check('global address ' + AWhen,
    Adapter.FindVariable('GTotal', VarInfo) and (VarInfo.Address = LINK_GLOBAL + ASlide),
    'got $' + IntToHex(VarInfo.Address, 1) +
    ', expected $' + IntToHex(LINK_GLOBAL + ASlide, 1));
end;

procedure TestSlideMovesAddresses;
var
  Adapter: TOPDFReaderAdapter;
  Binary: String;
begin
  WriteLn('=== SetSlide moves link-time addresses ===');
  Binary := GTempDir + 'fixture';
  WriteFixture(Binary + '.opdf');
  Adapter := TOPDFReaderAdapter.Create();
  if not Adapter.Load(Binary) then
  begin
    Check('fixture loads', False);
    Exit;
  end;
  CheckAddresses(Adapter, 0, 'before a slide');
  Adapter.SetSlide($10000);
  CheckAddresses(Adapter, $10000, 'after a slide');
  { A later slide moves by the difference from the current one }
  Adapter.SetSlide($30000);
  CheckAddresses(Adapter, $30000, 'after a second slide');
end;

begin
  GTempDir := GetTempDir() + 'pdr_opdf_adapter_test_' + IntToStr(GetProcessID()) + DirectorySeparator;
  ForceDirectories(GTempDir);

  TestSlideMovesAddresses();

  DeleteFile(GTempDir + 'fixture.opdf');
  RemoveDir(GTempDir);
  WriteLn();
  WriteLn('Passed: ', Passed, '  Failed: ', Failed);
  if Failed > 0 then
    Halt(1);
end.
