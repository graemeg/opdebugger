{
  Object Pascal Debug Format - I/O Operations

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit provides reading and writing capabilities for OPDF format.
}
unit opdf_io;

interface

uses
  SysUtils, Streams, opdf_types;

type
  { Array dimension bounds - Int64 for future-proofing }
  TArrayBound = record
    LowerBound: Int64;
    UpperBound: Int64;
  end;

  TArrayBounds = array of TArrayBound;
  { OPDF Writer - Generates OPDF binary output }
  TOPDFWriter = class
  private
    FStream: TMemoryOutputStream;
    FBuildID: TOPDFGuid;
    FTargetArch: TTargetArch;
    FPointerSize: Byte;
    FRecordCount: UInt32;
    FHeaderWritten: Boolean;
    FHeader: TOPDFHeader;      // as written, for Finalize to rewrite

    procedure WriteString(const S: String);
  public
    constructor Create(AStream: TMemoryOutputStream; AArch: TTargetArch; APointerSize: Byte);
    destructor Destroy; override;

    { Write header to stream }
    procedure WriteHeader;

    { Write type definitions }
    procedure WritePrimitive(TypeID: TTypeID; const Name: String;
                            Size: Byte; IsSigned: Boolean;
                            SubKind: TOPDFPrimitiveSubKind = skInteger);
    procedure WriteShortString(TypeID: TTypeID; const Name: String;
                              MaxLen: Byte);
    procedure WriteAnsiString(TypeID: TTypeID; const Name: String;
      LengthOffset, RefCountOffset, CodePageOffset, ElementSizeOffset: Int16);
    procedure WriteUnicodeString(TypeID: TTypeID; const Name: String;
      LengthOffset, RefCountOffset, CodePageOffset, ElementSizeOffset: Int16);
    procedure WriteUtf8String(TypeID: TTypeID; const Name: String;
      RefCountOffset, LengthOffset, CapacityOffset: Int16);
    procedure WritePointer(TypeID: TTypeID; TargetTypeID: TTypeID;
                          const Name: String);

    { Write symbol definitions }
    procedure WriteGlobalVar(const VarName: String; TypeID: TTypeID;
                           Address: UInt64);
    procedure WriteLocalVar(const VarName: String; TypeID: TTypeID;
                          ScopeID: UInt32; LocationExpr: Byte;
                          LocationData: Int32);

    { Write class definition }
    procedure WriteClass(TypeID: TTypeID; ParentTypeID: TTypeID;
                        const Name: String; VMTAddr: UInt64;
                        InstSize: UInt32; const Fields: array of TFieldDescriptor;
                        const FieldNames: array of String);

    { Write property definition }
    procedure WriteProperty(ClassTypeID: TTypeID; PropTypeID: TTypeID;
                           const Name: String; ReadType, WriteType: TPropertyAccessType;
                           ReadAddr, WriteAddr: UInt64;
                           const ReadMethodName: String = '';
                           const WriteMethodName: String = '');

    { Write source line information }
    procedure WriteLineInfo(Address: UInt64; const FileName: String;
                           LineNumber: UInt32; ColumnNumber: UInt16 = 0);

    { Write array type definition }
    procedure WriteArray(TypeID: TTypeID; ElementTypeID: TTypeID;
                        const Name: String; Dimensions: Byte;
                        IsDynamic: Boolean; const Bounds: TArrayBounds);

    { Write function scope information }
    procedure WriteFunctionScope(ScopeID: UInt32; LowPC, HighPC: UInt64;
                                const FunctionName: String);

    { Write record type definition }
    procedure WriteRecord(TypeID: TTypeID; const Name: String;
                         TotalSize: UInt32;
                         const Fields: array of TFieldDescriptor;
                         const FieldNames: array of String);

    { Write enum type definition }
    procedure WriteEnum(TypeID: TTypeID; const Name: String;
                       SizeInBytes: Byte;
                       const Members: array of TEnumMember;
                       const MemberNames: array of String);

    { Write set type definition }
    procedure WriteSet(TypeID: TTypeID; BaseTypeID: TTypeID;
                      const Name: String; SizeInBytes: Byte; LowerBound: Int32);

    { Write interface type definition }
    procedure WriteInterface(TypeID: TTypeID; ParentTypeID: TTypeID;
                            const Name: String; IntfType: TInterfaceType;
                            const GUID: TOPDFGuid; const Methods: array of TInterfaceMethodDescriptor;
                            const MethodNames: array of String);

    { Write compile-time constant }
    procedure WriteConstant(const ConstName: String; TypeID: TTypeID;
                           ConstKind: TConstantKind;
                           const ValueBytes: array of Byte);

    { Write parameter definition }
    procedure WriteParameter(const ParamName: String; TypeID: TTypeID;
                            IsVar, IsConst, IsOut: Boolean);

    { Write per-function unwind info }
    procedure WriteUnwindInfo(LowPC, HighPC: UInt64;
                             const Rules: array of TUnwindRule);

    { Finalize - update header with final record count }
    procedure Finalize;

    property BuildID: TOPDFGuid read FBuildID;
    property TargetArch: TTargetArch read FTargetArch;
    property RecordCount: UInt32 read FRecordCount;
  end;

  { OPDF Reader - Parses OPDF binary input }
  TOPDFReader = class
  private
    FStream: TMemoryInputStream;
    FHeader: TOPDFHeader;
    FHeaderRead: Boolean;
    FError: String;
  public
    constructor Create(AStream: TMemoryInputStream);
    destructor Destroy; override;

    { Read and validate header }
    function ReadHeader: Boolean;

    { Read next record header }
    function ReadRecordHeader(out RecHeader: TOPDFRecordHeader): Boolean;

    { Read specific record types }
    function ReadPrimitive(out Def: TDefPrimitive; out Name: String): Boolean;
    function ReadGlobalVar(out Def: TDefGlobalVar; out Name: String): Boolean;
    function ReadLocalVar(out Def: TDefLocalVar; out LocationData: Int32; out CompanionData: Int32; out Name: String): Boolean;
    function ReadShortString(out Def: TDefShortString; out Name: String): Boolean;
    function ReadAnsiString(out Def: TDefAnsiString; out Name: String): Boolean;
    function ReadUnicodeString(out Def: TDefUnicodeString; out Name: String): Boolean;
    function ReadUtf8String(out Def: TDefUtf8String; out Name: String): Boolean;
    function ReadPointer(out Def: TDefPointer; out Name: String): Boolean;
    function ReadWeakRef(out Def: TDefWeakRef; out Name: String): Boolean;
    function ReadArray(out Def: TDefArray; out Name: String): Boolean;
    function ReadLineInfo(out Def: TDefLineInfo; out FileName: String): Boolean;
    function ReadFunctionScope(out Def: TDefFunctionScope; out FunctionName: String): Boolean;
    function ReadClass(out Def: TDefClass; out Name: String; out Fields: TFieldDescriptorArray; out FieldNames: TStringArray): Boolean;
    function ReadProperty(out Def: TDefProperty; out Name: String;
                          out ReadMethodName, WriteMethodName: String): Boolean;
    function ReadRecord(out Def: TDefRecord; out Name: String;
                       out Fields: TFieldDescriptorArray; out FieldNames: TStringArray): Boolean;
    function ReadSet(out Def: TDefSet; out Name: String): Boolean;
    function ReadEnum(out Def: TDefEnum; out Name: String;
                     out Members: TEnumMemberArray; out MemberNames: TStringArray): Boolean;
    function ReadInterface(out Def: TDefInterface; out Name: String;
                          out Methods: TInterfaceMethodDescriptorArray;
                          out MethodNames: TStringArray): Boolean;
    function ReadParameter(out Def: TDefParameter; out Name: String): Boolean;
    function ReadConstant(out Def: TDefConstant; out ValueBytes: TBytes;
                         out Name: String): Boolean;
    function ReadClassVar(out Def: TDefClassVar; out Name: String): Boolean;
    function ReadClassConst(out Def: TDefClassConst; out ValueBytes: TBytes;
                            out Name: String): Boolean;
    function ReadUnwindInfo(out Def: TDefUnwindInfo;
                            out Rules: TUnwindRuleArray): Boolean;
    function ReadRuntimeHelper(out Def: TDefRuntimeHelper): Boolean;

    { Skip current record (for unsupported types) }
    procedure SkipRecord(const RecHeader: TOPDFRecordHeader);

    { Try to read an OPDF header at the current stream position.
      Returns True if a valid header was found and consumed (32 bytes).
      Returns False if not at a header boundary — stream position unchanged. }
    function TryReadNextHeader: Boolean;

    { Check if at end of stream }
    function AtEnd: Boolean;

    property Header: TOPDFHeader read FHeader;
    { Why the last header could not be read: not OPDF, or another format
      version.  '' after a header that was read. }
    property Error: String read FError;
  end;

implementation

uses
  UUID;

{ TOPDFWriter }

constructor TOPDFWriter.Create(AStream: TMemoryOutputStream; AArch: TTargetArch; APointerSize: Byte);
var
  RawId: string;
  I: Int;
begin
  inherited Create();
  FStream := AStream;
  FTargetArch := AArch;
  FPointerSize := APointerSize;
  FRecordCount := 0;
  FHeaderWritten := False;
  RawId := TUuid.RandomUuid().ToBytes();
  for I := 0 to 15 do
    FBuildID[I] := RawId[I];
end;

destructor TOPDFWriter.Destroy;
begin
  inherited Destroy();
end;

procedure TOPDFWriter.WriteString(const S: String);
begin
  if Length(S) > 0 then
    FStream.Write(Pointer(S), Length(S));
end;

procedure TOPDFWriter.WriteHeader;
var
  Header: TOPDFHeader;
begin
  if FHeaderWritten then
    raise Exception.Create('Header already written');

  SetOPDFMagic(Header);
  Header.Version := OPDF_VERSION;
  Header.BuildID := FBuildID;
  Header.TargetArch := Ord(FTargetArch);
  Header.PointerSize := FPointerSize;
  Header.TotalRecords := 0;  // Will be updated in Finalize
  Header.Flags := 0;

  FStream.Write(@Header, SizeOf(Header));
  FHeader := Header;
  FHeaderWritten := True;
end;

procedure TOPDFWriter.WritePrimitive(TypeID: TTypeID; const Name: String;
                                    Size: Byte; IsSigned: Boolean;
                                    SubKind: TOPDFPrimitiveSubKind = skInteger);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefPrimitive;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.SizeInBytes := Size;
  if IsSigned then
    Payload.IsSigned := 1
  else
    Payload.IsSigned := 0;
  Payload.SubKind := Ord(SubKind);
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recPrimitive);
  RecHeader.RecSize := SizeOf(TDefPrimitive) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteShortString(TypeID: TTypeID; const Name: String;
                                      MaxLen: Byte);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefShortString;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.MaxLength := MaxLen;
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recShortStr);
  RecHeader.RecSize := SizeOf(TDefShortString) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteAnsiString(TypeID: TTypeID; const Name: String;
  LengthOffset, RefCountOffset, CodePageOffset, ElementSizeOffset: Int16);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefAnsiString;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.LengthOffset := LengthOffset;
  Payload.RefCountOffset := RefCountOffset;
  Payload.CodePageOffset := CodePageOffset;
  Payload.ElementSizeOffset := ElementSizeOffset;
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recAnsiStr);
  RecHeader.RecSize := SizeOf(TDefAnsiString) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteUnicodeString(TypeID: TTypeID; const Name: String;
  LengthOffset, RefCountOffset, CodePageOffset, ElementSizeOffset: Int16);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefUnicodeString;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.LengthOffset := LengthOffset;
  Payload.RefCountOffset := RefCountOffset;
  Payload.CodePageOffset := CodePageOffset;
  Payload.ElementSizeOffset := ElementSizeOffset;
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recUnicodeStr);
  RecHeader.RecSize := SizeOf(TDefUnicodeString) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteUtf8String(TypeID: TTypeID; const Name: String;
  RefCountOffset, LengthOffset, CapacityOffset: Int16);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefUtf8String;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID         := TypeID;
  Payload.RefCountOffset := RefCountOffset;
  Payload.LengthOffset   := LengthOffset;
  Payload.CapacityOffset := CapacityOffset;
  Payload.NameLen        := Length(Name);

  RecHeader.RecType := Ord(recUtf8Str);
  RecHeader.RecSize := SizeOf(TDefUtf8String) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WritePointer(TypeID: TTypeID; TargetTypeID: TTypeID;
                                  const Name: String);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefPointer;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.TargetTypeID := TargetTypeID;
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recPointer);
  RecHeader.RecSize := SizeOf(TDefPointer) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteArray(TypeID: TTypeID; ElementTypeID: TTypeID;
                                const Name: String; Dimensions: Byte;
                                IsDynamic: Boolean; const Bounds: TArrayBounds);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefArray;
  I: Int;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.ElementTypeID := ElementTypeID;
  Payload.Dimensions := Dimensions;
  Payload.NameLen := Length(Name);

  if IsDynamic then
    Payload.IsDynamic := 1
  else
    Payload.IsDynamic := 0;

  RecHeader.RecType := Ord(recArray);
  RecHeader.RecSize := SizeOf(TDefArray) + Length(Name);

  { Add bounds information for static arrays }
  if not IsDynamic and (Length(Bounds) > 0) then
    RecHeader.RecSize := RecHeader.RecSize + (Length(Bounds) * SizeOf(TArrayBound));

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  { Write bounds for static arrays }
  if not IsDynamic and (Length(Bounds) > 0) then
  begin
    for I := 0 to High(Bounds) do
      FStream.Write(@Bounds[I], SizeOf(TArrayBound));
  end;

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteGlobalVar(const VarName: String; TypeID: TTypeID;
                                   Address: UInt64);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefGlobalVar;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.Address := Address;
  Payload.NameLen := Length(VarName);

  RecHeader.RecType := Ord(recGlobalVar);
  RecHeader.RecSize := SizeOf(TDefGlobalVar) + Length(VarName);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(VarName);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteLocalVar(const VarName: String; TypeID: TTypeID;
                                  ScopeID: UInt32; LocationExpr: Byte;
                                  LocationData: Int32);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefLocalVar;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.ScopeID := ScopeID;
  Payload.LocationExpr := LocationExpr;
  Payload.DeclIndex := 0;
  Payload.NameLen := Length(VarName);

  RecHeader.RecType := Ord(recLocalVar);
  RecHeader.RecSize := SizeOf(TDefLocalVar) + SizeOf(Int32) + Length(VarName);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  FStream.Write(@LocationData, SizeOf(Int32));
  WriteString(VarName);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteClass(TypeID: TTypeID; ParentTypeID: TTypeID;
                                const Name: String; VMTAddr: UInt64;
                                InstSize: UInt32; const Fields: array of TFieldDescriptor;
                                const FieldNames: array of String);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefClass;
  I: Int;
begin
  if Length(Fields) <> Length(FieldNames) then
    raise Exception.Create('WriteClass: Fields and FieldNames array lengths must match');

  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.ParentTypeID := ParentTypeID;
  Payload.VMTAddress := VMTAddr;
  Payload.InstanceSize := InstSize;
  Payload.FieldCount := Length(Fields);
  Payload.NameLen := Length(Name);

  // Calculate total record size
  RecHeader.RecType := Ord(recClass);
  RecHeader.RecSize := SizeOf(TDefClass) + Length(Name);
  for I := 0 to High(Fields) do
    RecHeader.RecSize := RecHeader.RecSize + SizeOf(TFieldDescriptor) + Length(FieldNames[I]);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  // Write field descriptors and their names
  for I := 0 to High(Fields) do
  begin
    // Make sure NameLen in descriptor matches the actual name length
    if Fields[I].NameLen <> Length(FieldNames[I]) then
      raise Exception.Create('WriteClass: Field name length mismatch');
      
    FStream.Write(@Fields[I], SizeOf(TFieldDescriptor));
    WriteString(FieldNames[I]);
  end;

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteProperty(ClassTypeID: TTypeID; PropTypeID: TTypeID;
                                   const Name: String; ReadType, WriteType: TPropertyAccessType;
                                   ReadAddr, WriteAddr: UInt64;
                                   const ReadMethodName: String = '';
                                   const WriteMethodName: String = '');
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefProperty;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.ClassTypeID := ClassTypeID;
  Payload.PropertyTypeID := PropTypeID;
  Payload.ReadType := Ord(ReadType);
  Payload.WriteType := Ord(WriteType);
  Payload.ReadAddr := ReadAddr;
  Payload.WriteAddr := WriteAddr;
  Payload.ReadMethodNameLen := Length(ReadMethodName);
  Payload.WriteMethodNameLen := Length(WriteMethodName);
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recProperty);
  RecHeader.RecSize := SizeOf(TDefProperty) + Length(ReadMethodName) +
                       Length(WriteMethodName) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(ReadMethodName);
  WriteString(WriteMethodName);
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteLineInfo(Address: UInt64; const FileName: String;
                                    LineNumber: UInt32; ColumnNumber: UInt16 = 0);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefLineInfo;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.Address := Address;
  Payload.LineNumber := LineNumber;
  Payload.ColumnNumber := ColumnNumber;
  Payload.FileNameLen := Length(FileName);

  RecHeader.RecType := Ord(recLineInfo);
  RecHeader.RecSize := SizeOf(TDefLineInfo) + Length(FileName);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(FileName);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteFunctionScope(ScopeID: UInt32; LowPC, HighPC: UInt64;
                                        const FunctionName: String);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefFunctionScope;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.ScopeID := ScopeID;
  Payload.LowPC := LowPC;
  Payload.HighPC := HighPC;
  Payload.DeclIndex := 0;
  Payload.NameLen := Length(FunctionName);

  RecHeader.RecType := Ord(recFunctionScope);
  RecHeader.RecSize := SizeOf(TDefFunctionScope) + Length(FunctionName);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(FunctionName);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteRecord(TypeID: TTypeID; const Name: String;
                                  TotalSize: UInt32;
                                  const Fields: array of TFieldDescriptor;
                                  const FieldNames: array of String);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefRecord;
  I: Int;
begin
  if Length(Fields) <> Length(FieldNames) then
    raise Exception.Create('WriteRecord: Fields and FieldNames array lengths must match');

  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.FieldCount := Length(Fields);
  Payload.TotalSize := TotalSize;
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recRecord);
  RecHeader.RecSize := SizeOf(TDefRecord) + Length(Name);
  for I := 0 to High(Fields) do
    RecHeader.RecSize := RecHeader.RecSize + SizeOf(TFieldDescriptor) + Length(FieldNames[I]);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  for I := 0 to High(Fields) do
  begin
    FStream.Write(@Fields[I], SizeOf(TFieldDescriptor));
    WriteString(FieldNames[I]);
  end;

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteEnum(TypeID: TTypeID; const Name: String;
                                SizeInBytes: Byte;
                                const Members: array of TEnumMember;
                                const MemberNames: array of String);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefEnum;
  I: Int;
begin
  if Length(Members) <> Length(MemberNames) then
    raise Exception.Create('WriteEnum: Members and MemberNames array lengths must match');

  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.SizeInBytes := SizeInBytes;
  Payload.MemberCount := Length(Members);
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recEnum);
  RecHeader.RecSize := SizeOf(TDefEnum) + Length(Name);
  for I := 0 to High(Members) do
    RecHeader.RecSize := RecHeader.RecSize + SizeOf(TEnumMember) + Length(MemberNames[I]);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  for I := 0 to High(Members) do
  begin
    FStream.Write(@Members[I], SizeOf(TEnumMember));
    WriteString(MemberNames[I]);
  end;

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteSet(TypeID: TTypeID; BaseTypeID: TTypeID;
                              const Name: String; SizeInBytes: Byte; LowerBound: Int32);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefSet;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.BaseTypeID := BaseTypeID;
  Payload.SizeInBytes := SizeInBytes;
  Payload.LowerBound := LowerBound;
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recSet);
  RecHeader.RecSize := SizeOf(TDefSet) + Length(Name);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteInterface(TypeID: TTypeID; ParentTypeID: TTypeID;
                                    const Name: String; IntfType: TInterfaceType;
                                    const GUID: TOPDFGuid;
                                    const Methods: array of TInterfaceMethodDescriptor;
                                    const MethodNames: array of String);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefInterface;
  I: Int;
begin
  if Length(Methods) <> Length(MethodNames) then
    raise Exception.Create('WriteInterface: Methods and MethodNames array lengths must match');

  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  Payload.ParentTypeID := ParentTypeID;
  Payload.IntfType := Ord(IntfType);
  Payload.GUID := GUID;
  Payload.MethodCount := Length(Methods);
  Payload.NameLen := Length(Name);

  RecHeader.RecType := Ord(recInterface);
  RecHeader.RecSize := SizeOf(TDefInterface) + Length(Name);
  for I := 0 to High(Methods) do
    RecHeader.RecSize := RecHeader.RecSize + SizeOf(TInterfaceMethodDescriptor) + Length(MethodNames[I]);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(Name);

  for I := 0 to High(Methods) do
  begin
    FStream.Write(@Methods[I], SizeOf(TInterfaceMethodDescriptor));
    WriteString(MethodNames[I]);
  end;

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteParameter(const ParamName: String; TypeID: TTypeID;
                                    IsVar, IsConst, IsOut: Boolean);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefParameter;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID := TypeID;
  if IsVar then Payload.IsVar := 1 else Payload.IsVar := 0;
  if IsConst then Payload.IsConst := 1 else Payload.IsConst := 0;
  if IsOut then Payload.IsOut := 1 else Payload.IsOut := 0;
  Payload.NameLen := Length(ParamName);

  RecHeader.RecType := Ord(recParameter);
  RecHeader.RecSize := SizeOf(TDefParameter) + Length(ParamName);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  WriteString(ParamName);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteConstant(const ConstName: String; TypeID: TTypeID;
                                    ConstKind: TConstantKind;
                                    const ValueBytes: array of Byte);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefConstant;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.TypeID    := TypeID;
  Payload.ConstKind := Ord(ConstKind);
  Payload.ValueLen  := Length(ValueBytes);
  Payload.NameLen   := Length(ConstName);

  RecHeader.RecType := Ord(recConstant);
  RecHeader.RecSize := SizeOf(TDefConstant) + Payload.ValueLen + Payload.NameLen;

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  if Payload.ValueLen > 0 then
    FStream.Write(@ValueBytes[0], Payload.ValueLen);
  WriteString(ConstName);

  Inc(FRecordCount);
end;

procedure TOPDFWriter.WriteUnwindInfo(LowPC, HighPC: UInt64;
                                     const Rules: array of TUnwindRule);
var
  RecHeader: TOPDFRecordHeader;
  Payload: TDefUnwindInfo;
  I: Int;
begin
  if not FHeaderWritten then
    WriteHeader();

  Payload.LowPC := LowPC;
  Payload.HighPC := HighPC;
  Payload.RuleCount := Length(Rules);

  RecHeader.RecType := Ord(recUnwindInfo);
  RecHeader.RecSize := SizeOf(TDefUnwindInfo) + UInt32(Length(Rules)) * SizeOf(TUnwindRule);

  FStream.Write(@RecHeader, SizeOf(RecHeader));
  FStream.Write(@Payload, SizeOf(Payload));
  for I := 0 to High(Rules) do
    FStream.Write(@Rules[I], SizeOf(TUnwindRule));

  Inc(FRecordCount);
end;

procedure TOPDFWriter.Finalize;
var
  Header: TOPDFHeader;
begin
  if not FHeaderWritten then
    raise Exception.Create('Cannot finalize: header not written');

  // Update header with final record count
  Header := FHeader;
  Header.TotalRecords := FRecordCount;
  FStream.Seek(0, soBeginning);
  FStream.Write(@Header, SizeOf(Header));
  FStream.Seek(FStream.Size(), soBeginning);
end;

{ TOPDFReader }

constructor TOPDFReader.Create(AStream: TMemoryInputStream);
begin
  inherited Create();
  FStream := AStream;
  FHeaderRead := False;
end;

destructor TOPDFReader.Destroy;
begin
  inherited Destroy();
end;

function TOPDFReader.ReadHeader: Boolean;
begin
  Result := False;
  if FHeaderRead then
    Exit(True);

  if FStream.Size() < SizeOf(TOPDFHeader) then
  begin
    FError := 'not OPDF debug information (too short for a header)';
    Exit;
  end;

  FStream.Seek(0, soBeginning);
  FStream.Read(@FHeader, SizeOf(FHeader));

  FError := OPDFHeaderProblem(FHeader);
  Result := FError = '';
  FHeaderRead := Result;
end;

function TOPDFReader.ReadRecordHeader(out RecHeader: TOPDFRecordHeader): Boolean;
begin
  Result := False;
  if not FHeaderRead then
    if not ReadHeader() then
      Exit;

  if FStream.Position() + SizeOf(TOPDFRecordHeader) > FStream.Size() then
    Exit;

  FStream.Read(@RecHeader, SizeOf(RecHeader));
  Result := True;
end;

function TOPDFReader.ReadPrimitive(out Def: TDefPrimitive; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefPrimitive) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadGlobalVar(out Def: TDefGlobalVar; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefGlobalVar) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadLocalVar(out Def: TDefLocalVar; out LocationData: Int32; out CompanionData: Int32; out Name: String): Boolean;
begin
  Result := False;
  CompanionData := 0;

  if FStream.Position() + SizeOf(TDefLocalVar) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + SizeOf(Int32) > FStream.Size() then
    Exit;

  FStream.Read(@LocationData, SizeOf(Int32));

  { LocationExpr=5 (open-array): a trailing LongInt holds the companion
    '_high' slot RBP offset, from which the element count is read at
    runtime.  Consume it so the stream stays aligned. }
  if Def.LocationExpr = 5 then
  begin
    if FStream.Position() + SizeOf(Int32) > FStream.Size() then
      Exit;
    FStream.Read(@CompanionData, SizeOf(Int32));
  end;

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadShortString(out Def: TDefShortString; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefShortString) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadAnsiString(out Def: TDefAnsiString; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefAnsiString) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadUnicodeString(out Def: TDefUnicodeString; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefUnicodeString) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadUtf8String(out Def: TDefUtf8String; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefUtf8String) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadPointer(out Def: TDefPointer; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefPointer) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadWeakRef(out Def: TDefWeakRef; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefWeakRef) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadArray(out Def: TDefArray; out Name: String): Boolean;
begin
  Result := False;
  SetLength(Name, 0);

  if FStream.Position() + SizeOf(TDefArray) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadLineInfo(out Def: TDefLineInfo; out FileName: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefLineInfo) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.FileNameLen > FStream.Size() then
    Exit;

  SetLength(FileName, Def.FileNameLen);
  if Def.FileNameLen > 0 then
    FStream.Read(Pointer(FileName), Def.FileNameLen);

  Result := True;
end;

function TOPDFReader.ReadFunctionScope(out Def: TDefFunctionScope; out FunctionName: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefFunctionScope) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(FunctionName, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(FunctionName), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadClass(out Def: TDefClass; out Name: String; out Fields: TFieldDescriptorArray; out FieldNames: TStringArray): Boolean;
var
  I: Int32;
  FieldDef: TFieldDescriptor;
  FieldName: String;
begin
  Result := False;
  SetLength(Fields, 0); // Initialize Fields to empty array
  SetLength(FieldNames, 0); // Initialize FieldNames to empty array

  if FStream.Position() + SizeOf(TDefClass) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  // Read field descriptors and names
  if Def.FieldCount > 10000 then
    Exit;
  SetLength(Fields, Def.FieldCount);
  SetLength(FieldNames, Def.FieldCount);
  for I := 0 to Def.FieldCount - 1 do
  begin
    if FStream.Position() + SizeOf(TFieldDescriptor) > FStream.Size() then
      Exit; // Incomplete record

    FStream.Read(@FieldDef, SizeOf(TFieldDescriptor));

    if FStream.Position() + FieldDef.NameLen > FStream.Size() then
      Exit; // Incomplete field descriptor

    SetLength(FieldName, FieldDef.NameLen);
    if FieldDef.NameLen > 0 then
      FStream.Read(Pointer(FieldName), FieldDef.NameLen);

    Fields[I] := FieldDef;
    FieldNames[I] := FieldName;  // Store the field name
  end;

  Result := True;
end;

function TOPDFReader.ReadProperty(out Def: TDefProperty; out Name: String;
                                  out ReadMethodName, WriteMethodName: String): Boolean;
begin
  Result := False;
  ReadMethodName := '';
  WriteMethodName := '';

  if FStream.Position() + SizeOf(TDefProperty) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.ReadMethodNameLen + Def.WriteMethodNameLen +
     Def.NameLen > FStream.Size() then
    Exit;

  SetLength(ReadMethodName, Def.ReadMethodNameLen);
  if Def.ReadMethodNameLen > 0 then
    FStream.Read(Pointer(ReadMethodName), Def.ReadMethodNameLen);

  SetLength(WriteMethodName, Def.WriteMethodNameLen);
  if Def.WriteMethodNameLen > 0 then
    FStream.Read(Pointer(WriteMethodName), Def.WriteMethodNameLen);

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadRecord(out Def: TDefRecord; out Name: String;
                               out Fields: TFieldDescriptorArray; out FieldNames: TStringArray): Boolean;
var
  I: Int32;
  FieldDef: TFieldDescriptor;
  FieldName: String;
begin
  Result := False;
  SetLength(Fields, 0);
  SetLength(FieldNames, 0);

  if FStream.Position() + SizeOf(TDefRecord) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  { Sanity check field count }
  if Def.FieldCount > 10000 then
    Exit;

  SetLength(Fields, Def.FieldCount);
  SetLength(FieldNames, Def.FieldCount);
  for I := 0 to Def.FieldCount - 1 do
  begin
    if FStream.Position() + SizeOf(TFieldDescriptor) > FStream.Size() then
      Exit;

    FStream.Read(@FieldDef, SizeOf(TFieldDescriptor));

    if FStream.Position() + FieldDef.NameLen > FStream.Size() then
      Exit;

    SetLength(FieldName, FieldDef.NameLen);
    if FieldDef.NameLen > 0 then
      FStream.Read(Pointer(FieldName), FieldDef.NameLen);

    Fields[I] := FieldDef;
    FieldNames[I] := FieldName;
  end;

  Result := True;
end;

function TOPDFReader.ReadSet(out Def: TDefSet; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefSet) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadEnum(out Def: TDefEnum; out Name: String;
                             out Members: TEnumMemberArray; out MemberNames: TStringArray): Boolean;
var
  I: Int32;
  Member: TEnumMember;
  MemberName: String;
begin
  Result := False;
  SetLength(Members, 0);
  SetLength(MemberNames, 0);

  if FStream.Position() + SizeOf(TDefEnum) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  SetLength(Members, Def.MemberCount);
  SetLength(MemberNames, Def.MemberCount);
  for I := 0 to Def.MemberCount - 1 do
  begin
    if FStream.Position() + SizeOf(TEnumMember) > FStream.Size() then
      Exit;

    FStream.Read(@Member, SizeOf(TEnumMember));

    if FStream.Position() + Member.NameLen > FStream.Size() then
      Exit;

    SetLength(MemberName, Member.NameLen);
    if Member.NameLen > 0 then
      FStream.Read(Pointer(MemberName), Member.NameLen);

    Members[I] := Member;
    MemberNames[I] := MemberName;
  end;

  Result := True;
end;

function TOPDFReader.ReadInterface(out Def: TDefInterface; out Name: String;
                                  out Methods: TInterfaceMethodDescriptorArray;
                                  out MethodNames: TStringArray): Boolean;
var
  I: Int32;
  MtdDef: TInterfaceMethodDescriptor;
  MtdName: String;
begin
  Result := False;
  SetLength(Methods, 0);
  SetLength(MethodNames, 0);

  if FStream.Position() + SizeOf(TDefInterface) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  SetLength(Methods, Def.MethodCount);
  SetLength(MethodNames, Def.MethodCount);
  for I := 0 to Def.MethodCount - 1 do
  begin
    if FStream.Position() + SizeOf(TInterfaceMethodDescriptor) > FStream.Size() then
      Exit;

    FStream.Read(@MtdDef, SizeOf(TInterfaceMethodDescriptor));

    if FStream.Position() + MtdDef.NameLen > FStream.Size() then
      Exit;

    SetLength(MtdName, MtdDef.NameLen);
    if MtdDef.NameLen > 0 then
      FStream.Read(Pointer(MtdName), MtdDef.NameLen);

    Methods[I] := MtdDef;
    MethodNames[I] := MtdName;
  end;

  Result := True;
end;

function TOPDFReader.ReadParameter(out Def: TDefParameter; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefParameter) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadConstant(out Def: TDefConstant; out ValueBytes: TBytes;
                                  out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefConstant) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.ValueLen + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(ValueBytes, Def.ValueLen);
  if Def.ValueLen > 0 then
    FStream.Read(@ValueBytes[0], Def.ValueLen);

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadClassVar(out Def: TDefClassVar; out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefClassVar) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadClassConst(out Def: TDefClassConst; out ValueBytes: TBytes;
                                    out Name: String): Boolean;
begin
  Result := False;

  if FStream.Position() + SizeOf(TDefClassConst) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if FStream.Position() + Def.ValueLen + Def.NameLen > FStream.Size() then
    Exit;

  SetLength(ValueBytes, Def.ValueLen);
  if Def.ValueLen > 0 then
    FStream.Read(@ValueBytes[0], Def.ValueLen);

  SetLength(Name, Def.NameLen);
  if Def.NameLen > 0 then
    FStream.Read(Pointer(Name), Def.NameLen);

  Result := True;
end;

function TOPDFReader.ReadUnwindInfo(out Def: TDefUnwindInfo;
                                    out Rules: TUnwindRuleArray): Boolean;
var
  I: Int;
begin
  Result := False;
  SetLength(Rules, 0);

  if FStream.Position() + SizeOf(TDefUnwindInfo) > FStream.Size() then
    Exit;

  FStream.Read(@Def, SizeOf(Def));

  if Def.RuleCount > 10000 then
    Exit;

  if FStream.Position() + Int64(Def.RuleCount) * SizeOf(TUnwindRule) > FStream.Size() then
    Exit;

  SetLength(Rules, Def.RuleCount);
  for I := 0 to Def.RuleCount - 1 do
    FStream.Read(@Rules[I], SizeOf(TUnwindRule));

  Result := True;
end;

function TOPDFReader.ReadRuntimeHelper(out Def: TDefRuntimeHelper): Boolean;
begin
  Result := False;
  if FStream.Position() + SizeOf(TDefRuntimeHelper) > FStream.Size() then
    Exit;
  FStream.Read(@Def, SizeOf(Def));
  Result := True;
end;

procedure TOPDFReader.SkipRecord(const RecHeader: TOPDFRecordHeader);
begin
  FStream.Seek(FStream.Position() + RecHeader.RecSize, soBeginning);
end;

function TOPDFReader.TryReadNextHeader: Boolean;

  { An OPDF header of a version this reader does not read: a unit built
    by another compiler.  Its records cannot be read, so record why. }
  function OtherVersion(const AHeader: TOPDFHeader): Boolean;
  begin
    Result := HasOPDFMagic(AHeader);
    if Result then
      FError := OPDFHeaderProblem(AHeader);
  end;

var
  SavedPos: Int64;
  ScanPos: Int64;
  TempHeader: TOPDFHeader;
  B: Byte;
begin
  Result := False;
  SavedPos := FStream.Position();

  { Try reading header at current position first }
  if FStream.Position() + SizeOf(TOPDFHeader) <= FStream.Size() then
  begin
    FStream.Read(@TempHeader, SizeOf(TempHeader));
    if IsValidOPDFHeader(TempHeader) then
    begin
      FHeader := TempHeader;
      Result := True;
      Exit;
    end;
    FStream.Seek(SavedPos, soBeginning);
    if OtherVersion(TempHeader) then
      Exit;
  end;

  { Scan forward past padding bytes (zeros) inserted by linker alignment.
    Look for 'O' (first byte of OPDF magic) within a reasonable range. }
  ScanPos := SavedPos;
  while ScanPos + SizeOf(TOPDFHeader) <= FStream.Size() do
  begin
    FStream.Seek(ScanPos, soBeginning);
    FStream.Read(@B, 1);
    if B = Ord('O') then
    begin
      { Potential header — try reading full header }
      FStream.Seek(ScanPos, soBeginning);
      FStream.Read(@TempHeader, SizeOf(TempHeader));
      if IsValidOPDFHeader(TempHeader) then
      begin
        FHeader := TempHeader;
        Result := True;
        Exit;
      end;
      if OtherVersion(TempHeader) then
      begin
        FStream.Seek(SavedPos, soBeginning);
        Exit;
      end;
    end
    else if B <> 0 then
    begin
      { Non-zero, non-'O' byte — this is real record data, not padding }
      Break;
    end;
    Inc(ScanPos);
  end;

  { No header found — restore position }
  FStream.Seek(SavedPos, soBeginning);
end;

function TOPDFReader.AtEnd: Boolean;
begin
  Result := FStream.Position() >= FStream.Size();
end;

end.
