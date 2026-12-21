{
  PDR Debugger - OPDF Reader Adapter

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit implements the IDebugInfoReader interface for OPDF format.
}
unit pdr_opdf_adapter;

interface

uses
  Streams,
  Classes, SysUtils, Contnrs, Generics.Collections, opdf_types, opdf_streams, opdf_io, opdf_demangle, pdr_binary, pdr_ports;

type
  { Pointer types for caching }
  PTypeInfo = ^TTypeInfo;
  PVariableInfo = ^TVariableInfo;
  PConstantInfo = ^TConstantInfo;
  PLineInfo = ^TLineInfo;

  { Cached unwind info — one per function that has unwind rules }
  TUnwindInfoEntry = record
    LowPC: UInt64;
    HighPC: UInt64;
    Rules: TUnwindRuleArray;
  end;
  PUnwindInfoEntry = ^TUnwindInfoEntry;

  { A list addressed by index that also finds an item by name, as FPC's
    TFPHashList does: Find gives the first item added under a name, and a
    later item with the same name is kept in the list. }
  TNamedList<T> = class
  private
    FItems: TList<T>;
    FIndex: TDictionary<string, T>;
    function GetItem(AIndex: Int): T;
    function GetCount(): Int;
  public
    constructor Create();
    procedure Add(const AName: string; AItem: T);
    { The first item added under AName; nil (zero) when there is none }
    function Find(const AName: string): T;
    procedure Clear();
    property Count: Int read GetCount;
    property Items[AIndex: Int]: T read GetItem; default;
  end;

  { Function scope information }
  TFunctionScope = record
    ScopeID: UInt32;      // low_pc address of function (unique identifier)
    LowPC: UInt64;           // Start address of function
    HighPC: UInt64;          // End address of function
    Name: String;           // Function name
    DeclIndex: UInt16;        // Declaration order in parent scope
    { OPDF_FLAG_SCOPE_PARENT producers link a nested routine to its
      enclosing one; Linked is False for files without the flag, where
      ParentScopeID is unknown and the DeclIndex heuristic applies. }
    Linked: Boolean;
    ParentScopeID: UInt32; // enclosing routine's ScopeID; 0 = top-level
  end;
  PFunctionScope = ^TFunctionScope;

  { Local variable information }
  TLocalVariableInfo = record
    Name: String;           // Variable name
    TypeID: TTypeID;        // Type identifier
    ScopeID: UInt32;      // Function scope ID
    LocationExpr: Byte;     // Location expression type (1=RBP-relative, 5=open-array)
    LocationData: Int32;  // RBP offset (signed)
    CompanionData: Int32; // Open-array (LocationExpr=5): companion _high slot offset
    DeclIndex: UInt16;        // Declaration order in parent scope
    IsParameter: Boolean;   // Named by a recParameter of the same scope
  end;
  PLocalVariableInfo = ^TLocalVariableInfo;
  TLocalVariableArray = array of TLocalVariableInfo;
  TLocalVariableList = TList<PLocalVariableInfo>;

  { Open-addressing hash table for TypeID -> PTypeInfo mapping.
    Uses linear probing with power-of-two capacity. Supports hash-based
    TypeIDs spanning the full 32-bit range. }
  TTypeMap = class
  private
    type
      TSlot = record
        TypeID: TTypeID;
        PType: PTypeInfo;
        Occupied: Boolean;
      end;
    var
      FSlots: array of TSlot;
      FCapacity: Int;
      FCount: Int;
      FAllItems: TList<PTypeInfo>;
      procedure Grow;
      function GetCount: Int;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Add(TypeID: TTypeID; PType: PTypeInfo);
    function Find(TypeID: TTypeID): PTypeInfo;
    property Count: Int read GetCount;
    function GetItem(Index: Int): PTypeInfo;
    procedure Clear;
  end;

  { OPDF Reader Adapter - implements IDebugInfoReader }
  { One collision remap: a type ID that hashed to an ID already in use,
    and the synthetic ID it was given instead }
  TCollisionRemapEntry = record
    OrigTypeID: TTypeID;
    SyntheticTypeID: TTypeID;
  end;

  TOPDFReaderAdapter = class(TObject, IDebugInfoReader)
  private
    FBinaryPath: String;
    FOPDFPath: String;
    FReader: TOPDFReader;
    FStream: TMemoryInputStream;
    FHeader: TOPDFHeader;

    { Internal dictionaries for fast lookup }
    FTypes: TTypeMap;               // TypeID -> TTypeInfo
    FVariables: TNamedList<PVariableInfo>;
    FLineInfo: TList<PLineInfo>;
    FFunctionScopes: TList<PFunctionScope>;
    FLocalVariables: TNamedList<TLocalVariableList>; // by ScopeID
    FParameterKeys: TStringList;    // 'ScopeID:name' of each routine parameter (while loading)
    FConstants: TNamedList<PConstantInfo>;
    FUnwindInfos: TList<PUnwindInfoEntry>; // sorted by LowPC
    { RTL-helper address table, indexed by Ord(TRuntimeHelperKind).  A small
      fixed set keyed by ordinal — the producer emits at most one record per
      kind.  FRuntimeHelperSet[k] is True once a recRuntimeHelper for kind k
      has been loaded; the address is slide-adjusted in SetSlide. }
    FRuntimeHelperAddr: array[TRuntimeHelperKind] of UInt64;
    FRuntimeHelperSet: array[TRuntimeHelperKind] of Boolean;
    FLoaded: Boolean;
    FSlide: UInt64;

    { Collision remap — maps original TypeID to synthetic TypeID for the
      extremely rare case where two different types hash to the same value.
      Expected size: 0 in virtually all cases. }
    FCollisionRemap: array of TCollisionRemapEntry;
    FCollisionCount: Int;
    FNextSyntheticTypeID: TTypeID;

    { Helper methods }
    procedure ClearCache;
    function FindOPDFFile(const BinaryPath: String): String;
    function GetCurrentFunctionScope(RIP: UInt64): UInt32;
    function FindScope(ScopeID: UInt32): PFunctionScope;
    function FindLocalVariablesInScope(ScopeID: UInt32): TLocalVariableArray;
    function CollisionRemap(TypeID: TTypeID): TTypeID;
    function ResolveTypeCollision(OrigTypeID: TTypeID; const TypeName: String;
      out GlobalTypeID: TTypeID): Byte;
  public
    constructor Create;
    destructor Destroy; override;

    { IDebugInfoReader implementation }
    function Load(const BinaryPath: String): Boolean;
    function FindVariable(const Name: String; out VarInfo: TVariableInfo): Boolean;
    function FindVariableWithScope(const Name: String; RIP: UInt64;
                                   out VarInfo: TVariableInfo): Boolean;
    function FindType(TypeID: TTypeID; out TypeInfo: TTypeInfo): Boolean;
    function GetGlobalVariables: TStringArray;
    function GetTargetArch: TTargetArch;
    function GetPointerSize: Byte;
    function DynArrayLen32: Boolean;
    function DynArrayLen64: Boolean;
    function FindAddressByLine(const FileName: String; LineNum: UInt32;
                              out Address: UInt64): Boolean;
    function FindLineByAddress(Address: UInt64; out LineInfo: TLineInfo): Boolean;
    function GetFileLineEntries(const FileName: String): TLineInfoArray;
    function FindFunctionByAddress(Address: UInt64; out FuncInfo: TFunctionInfo): Boolean;
    function GetScopeLocals(RIP: UInt64): TVariableInfoArray;
    function GetScopeLocalsWithParents(RIP: UInt64): TVariableInfoArray;
    function FindFunctionByName(const Name: String;
      out FuncInfo: TFunctionInfo): Boolean;
    function FindConstant(const Name: String; out ConstInfo: TConstantInfo): Boolean;
    function FindTypeByName(const Name: String; out TypeInfo: TTypeInfo): Boolean;
    procedure SetSlide(ASlide: UInt64);
    function FindUnwindEntry(Address: UInt64; out Entry: TUnwindEntry): Boolean;
    function FindRuntimeHelper(Kind: TRuntimeHelperKind;
      out Address: UInt64): Boolean;
  end;

implementation

{ TNamedList<T> }

constructor TNamedList<T>.Create();
begin
  inherited Create();
  FItems := TList<T>.Create();
  FIndex := TDictionary<string, T>.Create();
end;

function TNamedList<T>.GetItem(AIndex: Int): T;
begin
  Result := FItems[AIndex];
end;

function TNamedList<T>.GetCount(): Int;
begin
  Result := FItems.Count;
end;

procedure TNamedList<T>.Add(const AName: string; AItem: T);
begin
  FItems.Add(AItem);
  if not FIndex.ContainsKey(AName) then
    FIndex.Add(AName, AItem);
end;

function TNamedList<T>.Find(const AName: string): T;
begin
  { a miss leaves Result zero, which TryGetValue stores }
  FIndex.TryGetValue(AName, Result);
end;

procedure TNamedList<T>.Clear();
begin
  FItems.Clear();
  FIndex.Clear();
end;

{ TTypeMap — open-addressing hash table with linear probing }

const
  TYPEMAP_INITIAL_CAPACITY = 4096;
  TYPEMAP_LOAD_FACTOR_PCT  = 70;

constructor TTypeMap.Create;
begin
  inherited Create();
  FCapacity := TYPEMAP_INITIAL_CAPACITY;
  SetLength(FSlots, FCapacity);
  FillByte(FSlots[0], FCapacity * SizeOf(TSlot), 0);
  FCount := 0;
  FAllItems := TList<PTypeInfo>.Create();
end;

destructor TTypeMap.Destroy;
begin
  FAllItems.Free();
  inherited Destroy();
end;

procedure TTypeMap.Grow;
var
  OldSlots: array of TSlot;
  OldCapacity, I, Idx: Int;
begin
  OldSlots := FSlots;
  OldCapacity := FCapacity;
  FCapacity := FCapacity * 2;
  SetLength(FSlots, FCapacity);
  FillByte(FSlots[0], FCapacity * SizeOf(TSlot), 0);
  for I := 0 to OldCapacity - 1 do
    if OldSlots[I].Occupied then
    begin
      Idx := Int(OldSlots[I].TypeID) and (FCapacity - 1);
      while FSlots[Idx].Occupied do
        Idx := (Idx + 1) and (FCapacity - 1);
      FSlots[Idx] := OldSlots[I];
    end;
end;

procedure TTypeMap.Add(TypeID: TTypeID; PType: PTypeInfo);
var
  Idx: Int;
begin
  if FCount * 100 >= FCapacity * TYPEMAP_LOAD_FACTOR_PCT then
    Grow();
  Idx := Int(TypeID) and (FCapacity - 1);
  while FSlots[Idx].Occupied do
  begin
    if FSlots[Idx].TypeID = TypeID then
    begin
      { Update existing entry }
      FSlots[Idx].PType := PType;
      FAllItems.Add(PType);
      Exit;
    end;
    Idx := (Idx + 1) and (FCapacity - 1);
  end;
  FSlots[Idx].TypeID := TypeID;
  FSlots[Idx].PType := PType;
  FSlots[Idx].Occupied := True;
  Inc(FCount);
  FAllItems.Add(PType);
end;

function TTypeMap.Find(TypeID: TTypeID): PTypeInfo;
var
  Idx: Int;
begin
  Result := nil;
  Idx := Int(TypeID) and (FCapacity - 1);
  while FSlots[Idx].Occupied do
  begin
    if FSlots[Idx].TypeID = TypeID then
    begin
      Result := FSlots[Idx].PType;
      Exit;
    end;
    Idx := (Idx + 1) and (FCapacity - 1);
  end;
end;

function TTypeMap.GetCount: Int;
begin
  Result := FAllItems.Count;
end;

function TTypeMap.GetItem(Index: Int): PTypeInfo;
begin
  Result := PTypeInfo(FAllItems[Index]);
end;

procedure TTypeMap.Clear;
begin
  if FCapacity > 0 then
    FillByte(FSlots[0], FCapacity * SizeOf(TSlot), 0);
  FCount := 0;
  FAllItems.Clear();
end;

{ TOPDFReaderAdapter }

constructor TOPDFReaderAdapter.Create;
begin
  inherited Create();
  FTypes := TTypeMap.Create();
  FVariables := TNamedList<PVariableInfo>.Create();
  FLineInfo := TList<PLineInfo>.Create();
  FFunctionScopes := TList<PFunctionScope>.Create();
  FLocalVariables := TNamedList<TLocalVariableList>.Create();
  FParameterKeys := TStringList.Create();
  FConstants := TNamedList<PConstantInfo>.Create();
  FUnwindInfos := TList<PUnwindInfoEntry>.Create();
  SetLength(FCollisionRemap, 0);
  FCollisionCount := 0;
  FReader := nil;
  FStream := nil;
  FLoaded := False;
  FSlide := 0;
end;

destructor TOPDFReaderAdapter.Destroy;
begin
  ClearCache();
  FTypes.Free();
  FVariables.Free();
  FConstants.Free();
  FUnwindInfos.Free();
  SetLength(FCollisionRemap, 0);
  FLineInfo.Free();
  FFunctionScopes.Free();
  FLocalVariables.Free();
  FParameterKeys.Free();
  inherited Destroy();
end;

procedure TOPDFReaderAdapter.ClearCache;
var
  I, J: Int;
  TypeInfo: TTypeInfo;
  VarInfo: TVariableInfo;
  LocalList: TLocalVariableList;
begin
  // Free cached type info
  for I := 0 to FTypes.Count - 1 do
  begin
    TypeInfo := FTypes.GetItem(I)^;
    // Free ClassInfo if it's a class type
    if (TypeInfo.Category = tcClass) and (TypeInfo.ClassInfo <> nil) then
      Dispose(TypeInfo.ClassInfo);
    // Free RecordInfo if it's a record type
    if (TypeInfo.Category = tcRecord) and (TypeInfo.RecordInfo <> nil) then
      Dispose(TypeInfo.RecordInfo);
    // Free InterfaceInfo if it's an interface type
    if (TypeInfo.Category = tcInterface) and (TypeInfo.InterfaceInfo <> nil) then
      Dispose(TypeInfo.InterfaceInfo);
    Dispose(FTypes.GetItem(I));
  end;
  FTypes.Clear();

  // Free cached variable info
  for I := 0 to FVariables.Count - 1 do
  begin
    VarInfo := TVariableInfo(FVariables[I]^);
    Dispose(PVariableInfo(FVariables[I]));
  end;
  FVariables.Clear();

  // Free cached constant info
  for I := 0 to FConstants.Count - 1 do
    Dispose(PConstantInfo(FConstants[I]));
  FConstants.Clear();

  // Free cached line info
  for I := 0 to FLineInfo.Count - 1 do
  begin
    Dispose(PLineInfo(FLineInfo[I]));
  end;
  FLineInfo.Clear();

  // Free function scopes
  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    Dispose(PFunctionScope(FFunctionScopes[I]));
  end;
  FFunctionScopes.Clear();

  // Free local variables (stored in lists)
  for I := 0 to FLocalVariables.Count - 1 do
  begin
    LocalList := FLocalVariables[I];
    for J := 0 to LocalList.Count - 1 do
      Dispose(PLocalVariableInfo(LocalList[J]));
    LocalList.Free();
  end;
  FLocalVariables.Clear();

  // Free unwind info entries
  for I := 0 to FUnwindInfos.Count - 1 do
    Dispose(PUnwindInfoEntry(FUnwindInfos[I]));
  FUnwindInfos.Clear();

  // Reset RTL-helper table
  FillByte(FRuntimeHelperAddr, SizeOf(FRuntimeHelperAddr), 0);
  FillByte(FRuntimeHelperSet, SizeOf(FRuntimeHelperSet), 0);

  SetLength(FCollisionRemap, 0);
  FCollisionCount := 0;

  // Free reader and stream
  FReader := nil;
  FStream := nil;

  FLoaded := False;
end;

function TOPDFReaderAdapter.FindOPDFFile(const BinaryPath: String): String;
var
  BaseDir: String;
  BaseName: String;
begin
  Result := '';

  // Try .opdf file with same basename
  Result := ChangeFileExt(BinaryPath, '.opdf');
  if FileExists(Result) then
    Exit;

  // Try in same directory with .debug extension
  BaseDir := ExtractFilePath(BinaryPath);
  BaseName := ExtractFileName(BinaryPath);
  Result := BaseDir + BaseName + '.debug.opdf';
  if FileExists(Result) then
    Exit;

  // Try in .debug subdirectory
  Result := BaseDir + '.debug/' + BaseName + '.opdf';
  if FileExists(Result) then
    Exit;

  // Not found
  Result := '';
end;

{ The bytes of a string constant as a string }
function BytesToStr(const ABytes: TBytes): String;
var
  I: Int;
begin
  SetLength(Result, Length(ABytes));
  for I := 0 to High(ABytes) do
    Result[I] := ABytes[I];
end;

function FormatConstantValue(ConstKind: Byte; const ValueBytes: TBytes): String;
var
  IVal: Int64;
  DVal: Float64;
  B: Byte;
  I: Int;
  InStr: Boolean;
begin
  case ConstKind of
    Ord(ckOrd):
      begin
        if Length(ValueBytes) >= 8 then
          IVal := PInt64(@ValueBytes[0])^
        else
          IVal := 0;
        Result := IntToStr(IVal);
      end;

    Ord(ckString):
      begin
        Result := '';
        InStr := False;
        for I := 0 to Length(ValueBytes) - 1 do
        begin
          B := ValueBytes[I];
          if (B >= 32) and (B <= 126) and (B <> Ord('''')) then
          begin
            if not InStr then
            begin
              Result := Result + '''';
              InStr := True;
            end;
            Result := Result + Chr(B);
          end
          else if B = Ord('''') then
          begin
            if not InStr then
            begin
              Result := Result + '''';
              InStr := True;
            end;
            Result := Result + '''''';
          end
          else
          begin
            if InStr then
            begin
              Result := Result + '''';
              InStr := False;
            end;
            Result := Result + '#$' + IntToHex(B, 2);
          end;
        end;
        if InStr then
          Result := Result + '''';
        if Result = '' then
          Result := '''''';
      end;

    Ord(ckReal):
      begin
        if Length(ValueBytes) >= 8 then
          DVal := PFloat64(@ValueBytes[0])^
        else
          DVal := 0;
        Result := FloatToStr(DVal);
      end;

    Ord(ckNil):
      Result := 'nil';

    Ord(ckWideStr):
      begin
        { Display as UTF-16LE hex pairs }
        Result := '';
        InStr := False;
        I := 0;
        while I + 1 < Length(ValueBytes) do
        begin
          B := ValueBytes[I] or (ValueBytes[I + 1] shl 8);
          if InStr then
          begin
            Result := Result + '''';
            InStr := False;
          end;
          Result := Result + '#$' + IntToHex(ValueBytes[I], 2);
          Result := Result + '#$' + IntToHex(ValueBytes[I + 1], 2);
          Inc(I, 2);
        end;
        if InStr then
          Result := Result + '''';
        if Result = '' then
          Result := '''''';
      end;
  else
    Result := '<unknown const kind>';
  end;
end;

const
  TR_NEW_TYPE  = 0;
  TR_DUPLICATE = 1;
  TR_COLLISION = 2;

function TOPDFReaderAdapter.CollisionRemap(TypeID: TTypeID): TTypeID;
var
  I: Int;
begin
  Result := TypeID;
  for I := 0 to FCollisionCount - 1 do
    if FCollisionRemap[I].OrigTypeID = TypeID then
    begin
      Result := FCollisionRemap[I].SyntheticTypeID;
      Exit;
    end;
end;

function TOPDFReaderAdapter.ResolveTypeCollision(OrigTypeID: TTypeID;
  const TypeName: String; out GlobalTypeID: TTypeID): Byte;
var
  ExistingType: PTypeInfo;
  NewTypeID: TTypeID;
begin
  ExistingType := FTypes.Find(OrigTypeID);
  if ExistingType = nil then
  begin
    { No collision — first time seeing this TypeID }
    GlobalTypeID := OrigTypeID;
    Result := TR_NEW_TYPE;
  end
  else if ExistingType^.Name = TypeName then
  begin
    { Duplicate — same TypeID + same name from different compilation (common dedup case) }
    GlobalTypeID := ExistingType^.TypeID;
    Result := TR_DUPLICATE;
  end
  else
  begin
    { Hash collision — same TypeID + different name (extremely rare).
      Allocate a synthetic TypeID and record the mapping. }
    NewTypeID := FNextSyntheticTypeID;
    Inc(FNextSyntheticTypeID);
    GlobalTypeID := NewTypeID;
    if FCollisionCount >= Length(FCollisionRemap) then
      SetLength(FCollisionRemap, FCollisionCount + 16);
    FCollisionRemap[FCollisionCount].OrigTypeID := OrigTypeID;
    FCollisionRemap[FCollisionCount].SyntheticTypeID := NewTypeID;
    Inc(FCollisionCount);
    if gVerbose then
      WriteLn(StdErr, '[DEBUG] Hash collision: TypeID ', OrigTypeID, ' "', ExistingType^.Name,
              '" vs "', TypeName, '" -> synthetic ', NewTypeID);
    Result := TR_COLLISION;
  end;
end;

function TOPDFReaderAdapter.Load(const BinaryPath: String): Boolean;
var
  RecType: TOPDFRecordType;
  RecHeader: TOPDFRecordHeader;
  DefPrimitive: TDefPrimitive;
  DefShortString: TDefShortString;
  DefAnsiString: TDefAnsiString;
  DefUnicodeString: TDefUnicodeString;
  DefUtf8String: TDefUtf8String;
  DefGlobalVar: TDefGlobalVar;
  DefArray: TDefArray;
  DefLineInfo: TDefLineInfo;
  DefFunctionScope: TDefFunctionScope;
  DefLocalVar: TDefLocalVar;
  DefClass: TDefClass;
  DefPointer: TDefPointer;
  DefWeakRef: TDefWeakRef;
  DefRecord: TDefRecord;
  DefEnum: TDefEnum;
  DefSet: TDefSet;
  DefParameter: TDefParameter;
  DefInterface: TDefInterface;
  DefProperty: TDefProperty;
  DefConstant: TDefConstant;
  DefClassVar: TDefClassVar;
  DefClassConst: TDefClassConst;
  DefUnwindInfo: TDefUnwindInfo;
  UnwindRules: TUnwindRuleArray;
  PUnwind: PUnwindInfoEntry;
  DefRuntimeHelper: TDefRuntimeHelper;
  ConstBytes: TBytes;
  ConstName: String;
  NewIdx: Int;
  PConst: PConstantInfo;
  ClassFields: TFieldDescriptorArray;
  ClassFieldNames: array of String;
  RecordFields: TFieldDescriptorArray;
  RecordFieldNames: TStringArray;
  EnumMembers: TEnumMemberArray;
  EnumMemberNames: TStringArray;
  IntfMethods: TInterfaceMethodDescriptorArray;
  IntfMethodNames: TStringArray;
  TypeName: String;
  VarName: String;
  ReadMethName: String;
  WriteMethName: String;
  FileName: String;
  FunctionName: String;
  LocationData: Int32;
  CompanionData: Int32;
  PType: PTypeInfo;
  PVar: PVariableInfo;
  PLine: PLineInfo;
  PLocal: PLocalVariableInfo;
  PScope: PFunctionScope;
  LocalList: TLocalVariableList;
  I: Int;
  ELFStream: TMemoryInputStream;
  OPDFData: string;
  BinaryReader: IBinaryReader;
  RecStartPos: Int64;
  Resolution: Byte;
  GlobalTypeID: TTypeID;
  ScopeBase, MaxScopeID: UInt32;
  BlockLinked: Boolean;
  ParentID: UInt32;
  LastScopeID: UInt32;

  { A block's ScopeIDs restart (each unit's emitter numbers its own), so
    each block's are offset past the previous blocks'. }
  function MapScope(AID: UInt32): UInt32;
  begin
    if AID = 0 then
      Exit(0);
    Result := AID + ScopeBase;
    if Result > MaxScopeID then
      MaxScopeID := Result;
  end;

begin
  Result := False;
  ScopeBase := 0;
  MaxScopeID := 0;
  LastScopeID := 0;
  FParameterKeys.Clear();

  // Clear any previously loaded data
  ClearCache();

  FNextSyntheticTypeID := $80000000;

  FBinaryPath := BinaryPath;

  // Try to extract .opdf section from the binary via format-agnostic reader
  BinaryReader := CreateBinaryReader(BinaryPath);
  if Assigned(BinaryReader) then
  begin
    ELFStream := BinaryReader.ExtractSection('.opdf');
    if Assigned(ELFStream) then
    begin
      if gVerbose then
        WriteLn(StdErr, '[INFO] Loading embedded OPDF section from: ', BinaryPath);
      FStream := ELFStream;
      FOPDFPath := BinaryPath;
      FReader := TOPDFReader.Create(FStream);
    end;
  end;

  // Fall back to external .opdf file
  if not Assigned(FStream) then
  begin
    FOPDFPath := FindOPDFFile(BinaryPath);
    if FOPDFPath = '' then
    begin
      WriteLn(StdErr, '[ERROR] OPDF data not found for binary: ', BinaryPath);
      Exit;
    end;

    WriteLn(StdErr, '[INFO] Loading OPDF file: ', FOPDFPath);

    OPDFData := ReadFile(FOPDFPath);
    if OPDFData = '' then
    begin
      WriteLn(StdErr, '[ERROR] Failed to read OPDF file: ', FOPDFPath);
      Exit;
    end;
    FStream := TMemoryInputStream.Create(OPDFData);
    FReader := TOPDFReader.Create(FStream);
  end;

  // Read and validate header
  if not FReader.ReadHeader() then
  begin
    WriteLn(StdErr, '[ERROR] Cannot load debug information: ', FReader.Error);
    Exit;
  end;

  FHeader := FReader.Header;
  BlockLinked := (FHeader.Flags and OPDF_FLAG_SCOPE_PARENT) <> 0;

  if not IsValidOPDFHeader(FHeader) then
  begin
    WriteLn(StdErr, '[ERROR] Invalid OPDF header');
    Exit;
  end;

  if gVerbose then
  begin
    WriteLn(StdErr, '[INFO] OPDF version: ', FHeader.Version);
    WriteLn(StdErr, '[INFO] Target architecture: ', ArchToString(TTargetArch(FHeader.TargetArch)));
    WriteLn(StdErr, '[INFO] Pointer size: ', FHeader.PointerSize, ' bytes');
    WriteLn(StdErr, '[INFO] Total records: ', FHeader.TotalRecords);
  end;

  // Read all records and cache them.
  // The .opdf section contains one OPDF header per compilation unit (linker-concatenated).
  // When we encounter a header, skip it and continue reading records.
  while not FReader.AtEnd() do
  begin
    { Check if we're at another OPDF header (next compilation unit) }
    if FReader.TryReadNextHeader() then
    begin
      ScopeBase := MaxScopeID;
      BlockLinked := (FReader.Header.Flags and OPDF_FLAG_SCOPE_PARENT) <> 0;
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] New OPDF header at offset 0x', IntToHex(FStream.Position() - SizeOf(TOPDFHeader), 1));
      Continue;
    end;

    { A unit whose OPDF is another format version (linked in from a build
      by another compiler): its records would be misread. }
    if FReader.Error <> '' then
    begin
      WriteLn(StdErr, '[ERROR] Cannot load debug information: ', FReader.Error);
      Exit;
    end;

    if not FReader.ReadRecordHeader(RecHeader) then
      Break;

    { Save position after header so we can ensure correct alignment }
    RecStartPos := FStream.Position();

    RecType := TOPDFRecordType(RecHeader.RecType);

    case RecType of
      recPrimitive:
        begin
          if FReader.ReadPrimitive(DefPrimitive, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefPrimitive.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := DefPrimitive.SizeInBytes;
              PType^.IsSigned := DefPrimitive.IsSigned <> 0;
              PType^.SubKind := DefPrimitive.SubKind;
              PType^.MaxLength := 0;

              { Use SubKind to categorise float vs primitive }
              if DefPrimitive.SubKind in [Ord(skFloat), Ord(skCurrency)] then
                PType^.Category := tcFloat
              else
                PType^.Category := tcPrimitive;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recShortStr:
        begin
          if FReader.ReadShortString(DefShortString, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefShortString.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := DefShortString.MaxLength + 1; // Length byte + data
              PType^.IsSigned := False;
              PType^.Category := tcShortString;
              PType^.MaxLength := DefShortString.MaxLength;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recAnsiStr:
        begin
          if FReader.ReadAnsiString(DefAnsiString, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefAnsiString.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := FHeader.PointerSize;
              PType^.IsSigned := False;
              PType^.Category := tcAnsiString;
              PType^.MaxLength := 0;
              PType^.StrLengthOffset := DefAnsiString.LengthOffset;
              PType^.StrRefCountOffset := DefAnsiString.RefCountOffset;
              PType^.StrCodePageOffset := DefAnsiString.CodePageOffset;
              PType^.StrElementSizeOffset := DefAnsiString.ElementSizeOffset;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recUnicodeStr:
        begin
          if FReader.ReadUnicodeString(DefUnicodeString, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefUnicodeString.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := FHeader.PointerSize;
              PType^.IsSigned := False;
              // Distinguish UnicodeString vs WideString by name
              if Pos('Wide', TypeName) >= 0 then
                PType^.Category := tcWideString
              else
                PType^.Category := tcUnicodeString;
              PType^.MaxLength := 0;
              PType^.StrLengthOffset := DefUnicodeString.LengthOffset;
              PType^.StrRefCountOffset := DefUnicodeString.RefCountOffset;
              PType^.StrCodePageOffset := DefUnicodeString.CodePageOffset;
              PType^.StrElementSizeOffset := DefUnicodeString.ElementSizeOffset;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recUtf8Str:
        begin
          if FReader.ReadUtf8String(DefUtf8String, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefUtf8String.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID            := GlobalTypeID;
              PType^.Name              := TypeName;
              PType^.Size              := FHeader.PointerSize;
              PType^.IsSigned          := False;
              PType^.Category          := tcUtf8String;
              PType^.MaxLength         := 0;
              PType^.StrRefCountOffset := DefUtf8String.RefCountOffset;
              PType^.StrLengthOffset   := DefUtf8String.LengthOffset;
              PType^.StrCapacityOffset := DefUtf8String.CapacityOffset;
              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recGlobalVar:
        begin
          if FReader.ReadGlobalVar(DefGlobalVar, VarName) then
          begin
            New(PVar);
            PVar^.Name := VarName;
            PVar^.TypeID := DefGlobalVar.TypeID;
            PVar^.Address := DefGlobalVar.Address;
            PVar^.LocationExpr := 0;      // Global variables don't have location expressions
            PVar^.LocationData := 0;

            // Store with mangled name for lookup (since OPDF has mangled names)
            FVariables.Add(VarName, PVar);
          end;
        end;

      recLineInfo:
        begin
          if FReader.ReadLineInfo(DefLineInfo, FileName) then
          begin
            New(PLine);
            PLine^.Address := DefLineInfo.Address;
            PLine^.FileName := FileName;
            PLine^.LineNumber := DefLineInfo.LineNumber;
            PLine^.ColumnNumber := DefLineInfo.ColumnNumber;

            FLineInfo.Add(PLine);
          end;
        end;

      recClass:
        begin
          if FReader.ReadClass(DefClass, TypeName, ClassFields, ClassFieldNames) then
          begin
            Resolution := ResolveTypeCollision(DefClass.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := FHeader.PointerSize;  // Classes are pointers
              PType^.IsSigned := False;
              PType^.Category := tcClass;
              PType^.MaxLength := 0;

              // Allocate and populate ClassInfo
              New(PType^.ClassInfo);
              PType^.ClassInfo^.ParentTypeID := DefClass.ParentTypeID;
              PType^.ClassInfo^.VMTAddress := DefClass.VMTAddress;
              PType^.ClassInfo^.InstanceSize := DefClass.InstanceSize;

              // Copy field information with remapped TypeIDs
              SetLength(PType^.ClassInfo^.Fields, DefClass.FieldCount);
              for I := 0 to DefClass.FieldCount - 1 do
              begin
                PType^.ClassInfo^.Fields[I].Name := ClassFieldNames[I];
                PType^.ClassInfo^.Fields[I].TypeID := ClassFields[I].FieldTypeID;
                PType^.ClassInfo^.Fields[I].Offset := ClassFields[I].Offset;
              end;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recLocalVar:
        begin
          if FReader.ReadLocalVar(DefLocalVar, LocationData, CompanionData, VarName) then
          begin
            { Get or create local variables list for this scope }
            DefLocalVar.ScopeID := MapScope(DefLocalVar.ScopeID);
            LocalList := FLocalVariables.Find(IntToStr(DefLocalVar.ScopeID));
            if not Assigned(LocalList) then
            begin
              LocalList := TLocalVariableList.Create();
              FLocalVariables.Add(IntToStr(DefLocalVar.ScopeID), LocalList);
            end;

            { Add local variable to scope's list }
            New(PLocal);
            PLocal^.Name := VarName;
            PLocal^.TypeID := DefLocalVar.TypeID;
            PLocal^.ScopeID := DefLocalVar.ScopeID;
            PLocal^.LocationExpr := DefLocalVar.LocationExpr;
            PLocal^.LocationData := LocationData;
            PLocal^.CompanionData := CompanionData;
            PLocal^.DeclIndex := DefLocalVar.DeclIndex;
            PLocal^.IsParameter :=
              FParameterKeys.IndexOf(IntToStr(DefLocalVar.ScopeID) + ':' + LowerCase(VarName)) >= 0;

            LocalList.Add(PLocal);
          end;
        end;

      recFunctionScope:
        begin
          if FReader.ReadFunctionScope(DefFunctionScope, FunctionName) then
          begin
            { OPDF_FLAG_SCOPE_PARENT: the ParentScopeID after the name }
            ParentID := 0;
            if BlockLinked and
               (FStream.Position() + SizeOf(UInt32) <= RecStartPos + RecHeader.RecSize) then
              FStream.Read(@ParentID, SizeOf(ParentID));
            { Add function scope to cache }
            New(PScope);
            PScope^.ScopeID := MapScope(DefFunctionScope.ScopeID);
            PScope^.Linked := BlockLinked;
            PScope^.ParentScopeID := MapScope(ParentID);
            PScope^.LowPC := DefFunctionScope.LowPC;
            PScope^.HighPC := DefFunctionScope.HighPC;
            PScope^.Name := TFPCDemangler.DemangleGenericName(FunctionName);
            PScope^.DeclIndex := DefFunctionScope.DeclIndex;
            LastScopeID := PScope^.ScopeID;

            FFunctionScopes.Add(PScope);
          end;
        end;

      recArray:
        begin
          if FReader.ReadArray(DefArray, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefArray.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := 0;  // Arrays have variable size
              PType^.IsSigned := False;
              PType^.Category := tcArray;
              PType^.MaxLength := 0;
              PType^.ElementTypeID := DefArray.ElementTypeID;
              { The 'IsDynamic' byte is really an ArrayKind: 0=static, 1=dynamic,
                2=open-array.  Open arrays are pointer-based like dynamic arrays
                but carry no heap header — their length comes from a companion
                slot, handled by TOpenArrayEvaluator. }
              PType^.IsDynamic := DefArray.IsDynamic <> 0;
              PType^.IsOpenArray := DefArray.IsDynamic = 2;
              PType^.Dimensions := DefArray.Dimensions;

              { Read bounds for static arrays }
              if (DefArray.IsDynamic = 0) and (DefArray.Dimensions > 0) then
              begin
                SetLength(PType^.Bounds, DefArray.Dimensions);
                for I := 0 to DefArray.Dimensions - 1 do
                  FStream.Read(@PType^.Bounds[I], SizeOf(TArrayBound));
              end
              else
                SetLength(PType^.Bounds, 0);

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recPointer:
        begin
          if FReader.ReadPointer(DefPointer, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefPointer.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := FHeader.PointerSize;
              PType^.IsSigned := False;
              PType^.Category := tcPointer;
              PType^.MaxLength := 0;
              PType^.PointerTo := DefPointer.TargetTypeID;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recWeakRef:
        begin
          { A [Weak] slot: pointer-sized, holding a weak box whose first word
            is the instance (and, for an interface, whose second word is the
            interface table).  The type system reads through the box. }
          if FReader.ReadWeakRef(DefWeakRef, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefWeakRef.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TypeName;
              PType^.Size := FHeader.PointerSize;
              PType^.IsSigned := False;
              PType^.Category := tcWeakRef;
              PType^.MaxLength := 0;
              PType^.PointerTo := DefWeakRef.TargetTypeID;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recRecord:
        begin
          if FReader.ReadRecord(DefRecord, TypeName, RecordFields, RecordFieldNames) then
          begin
            Resolution := ResolveTypeCollision(DefRecord.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := DefRecord.TotalSize;
              PType^.IsSigned := False;
              PType^.Category := tcRecord;
              PType^.MaxLength := 0;

              { Allocate and populate RecordInfo with remapped field TypeIDs }
              New(PType^.RecordInfo);
              PType^.RecordInfo^.TotalSize := DefRecord.TotalSize;
              SetLength(PType^.RecordInfo^.Fields, DefRecord.FieldCount);
              for I := 0 to DefRecord.FieldCount - 1 do
              begin
                PType^.RecordInfo^.Fields[I].Name := RecordFieldNames[I];
                PType^.RecordInfo^.Fields[I].TypeID := RecordFields[I].FieldTypeID;
                PType^.RecordInfo^.Fields[I].Offset := RecordFields[I].Offset;
              end;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recEnum:
        begin
          if FReader.ReadEnum(DefEnum, TypeName, EnumMembers, EnumMemberNames) then
          begin
            Resolution := ResolveTypeCollision(DefEnum.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := DefEnum.SizeInBytes;
              PType^.IsSigned := False;
              PType^.Category := tcEnum;
              PType^.MaxLength := 0;

              { Store enum members for display }
              SetLength(PType^.EnumMembers, DefEnum.MemberCount);
              for I := 0 to DefEnum.MemberCount - 1 do
              begin
                PType^.EnumMembers[I].Name := EnumMemberNames[I];
                PType^.EnumMembers[I].Value := EnumMembers[I].Value;
              end;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recSet:
        begin
          if FReader.ReadSet(DefSet, TypeName) then
          begin
            Resolution := ResolveTypeCollision(DefSet.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := DefSet.SizeInBytes;
              PType^.IsSigned := False;
              PType^.Category := tcSet;
              PType^.ElementTypeID := DefSet.BaseTypeID;
              PType^.SetLowerBound := DefSet.LowerBound;

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recProperty:
        begin
          if FReader.ReadProperty(DefProperty, VarName, ReadMethName, WriteMethName) then
          begin
            { Find the owning class by remapped ClassTypeID }
            PType := FTypes.Find(DefProperty.ClassTypeID);
            if Assigned(PType) and (PType^.Category = tcClass) and
               Assigned(PType^.ClassInfo) then
            begin
              { Append to Properties array }
              SetLength(PType^.ClassInfo^.Properties,
                        Length(PType^.ClassInfo^.Properties) + 1);
              NewIdx := High(PType^.ClassInfo^.Properties);
              PType^.ClassInfo^.Properties[NewIdx].Name := VarName;
              PType^.ClassInfo^.Properties[NewIdx].TypeID := DefProperty.PropertyTypeID;
              PType^.ClassInfo^.Properties[NewIdx].ReadKind  := TPropertyAccessKind(DefProperty.ReadType);
              PType^.ClassInfo^.Properties[NewIdx].WriteKind := TPropertyAccessKind(DefProperty.WriteType);
              PType^.ClassInfo^.Properties[NewIdx].ReadOffset  := DefProperty.ReadAddr;
              PType^.ClassInfo^.Properties[NewIdx].WriteOffset := DefProperty.WriteAddr;
              PType^.ClassInfo^.Properties[NewIdx].ReadMethodName := ReadMethName;
              PType^.ClassInfo^.Properties[NewIdx].WriteMethodName := WriteMethName;
            end;
          end;
        end;

      recParameter:
        begin
          { A routine's parameters follow its recFunctionScope and precede
            its recLocalVar records (which locate them): remember which of
            the scope's locals are parameters. }
          if FReader.ReadParameter(DefParameter, VarName) then
          begin
            if LastScopeID <> 0 then
              FParameterKeys.Add(IntToStr(LastScopeID) + ':' + LowerCase(VarName));
          end
          else
            FReader.SkipRecord(RecHeader);
        end;

      recInterface:
        begin
          if FReader.ReadInterface(DefInterface, TypeName, IntfMethods, IntfMethodNames) then
          begin
            Resolution := ResolveTypeCollision(DefInterface.TypeID, TypeName, GlobalTypeID);
            if Resolution <> TR_DUPLICATE then
            begin
              New(PType);
              PType^.TypeID := GlobalTypeID;
              PType^.Name := TFPCDemangler.DemangleGenericName(TypeName);
              PType^.Size := FHeader.PointerSize;  // Interface is a pointer
              PType^.IsSigned := False;
              PType^.Category := tcInterface;
              PType^.MaxLength := 0;

              New(PType^.InterfaceInfo);
              PType^.InterfaceInfo^.ParentTypeID := DefInterface.ParentTypeID;
              PType^.InterfaceInfo^.IntfType := DefInterface.IntfType;
              SetLength(PType^.InterfaceInfo^.Methods, Length(IntfMethodNames));
              for I := 0 to High(IntfMethodNames) do
                PType^.InterfaceInfo^.Methods[I] := IntfMethodNames[I];

              FTypes.Add(GlobalTypeID, PType);
            end;
          end;
        end;

      recUnitDirectory:
        begin
          { unit directory is informational - skip via seek below }
          if gVerbose then
            WriteLn(StdErr, '[DEBUG] Skipping UnitDirectory record');
        end;

      recConstant:
        begin
          if FReader.ReadConstant(DefConstant, ConstBytes, ConstName) then
          begin
            New(PConst);
            PConst^.Name := ConstName;
            PConst^.TypeID := DefConstant.TypeID;
            PConst^.FormattedValue := FormatConstantValue(DefConstant.ConstKind, ConstBytes);
            FConstants.Add(LowerCase(ConstName), PConst);
          end;
        end;

      recClassVar:
        begin
          if FReader.ReadClassVar(DefClassVar, VarName) then
          begin
            PType := FTypes.Find(DefClassVar.ClassTypeID);
            if Assigned(PType) and (PType^.Category = tcClass) and
               Assigned(PType^.ClassInfo) then
            begin
              SetLength(PType^.ClassInfo^.ClassVars,
                        Length(PType^.ClassInfo^.ClassVars) + 1);
              NewIdx := High(PType^.ClassInfo^.ClassVars);
              PType^.ClassInfo^.ClassVars[NewIdx].Name    := VarName;
              PType^.ClassInfo^.ClassVars[NewIdx].TypeID  := DefClassVar.VarTypeID;
              PType^.ClassInfo^.ClassVars[NewIdx].Address := DefClassVar.Address;
            end;
          end;
        end;

      recClassConst:
        begin
          if FReader.ReadClassConst(DefClassConst, ConstBytes, ConstName) then
          begin
            PType := FTypes.Find(DefClassConst.ClassTypeID);
            if Assigned(PType) and (PType^.Category = tcClass) and
               Assigned(PType^.ClassInfo) then
            begin
              SetLength(PType^.ClassInfo^.ClassConsts,
                        Length(PType^.ClassInfo^.ClassConsts) + 1);
              NewIdx := High(PType^.ClassInfo^.ClassConsts);
              PType^.ClassInfo^.ClassConsts[NewIdx].Name     := ConstName;
              PType^.ClassInfo^.ClassConsts[NewIdx].TypeID   := DefClassConst.TypeID;
              PType^.ClassInfo^.ClassConsts[NewIdx].Kind     := DefClassConst.ConstKind;
              PType^.ClassInfo^.ClassConsts[NewIdx].OrdValue := 0;
              PType^.ClassInfo^.ClassConsts[NewIdx].DblValue := 0.0;
              PType^.ClassInfo^.ClassConsts[NewIdx].StrValue := '';
              if DefClassConst.ConstKind = Ord(ckOrd) then
              begin
                if Length(ConstBytes) >= 8 then
                  PType^.ClassInfo^.ClassConsts[NewIdx].OrdValue := PInt64(@ConstBytes[0])^;
              end
              else if DefClassConst.ConstKind = Ord(ckReal) then
              begin
                if Length(ConstBytes) >= 8 then
                  PType^.ClassInfo^.ClassConsts[NewIdx].DblValue := PFloat64(@ConstBytes[0])^;
              end
              else if DefClassConst.ConstKind in [Ord(ckString), Ord(ckWideStr)] then
              begin
                PType^.ClassInfo^.ClassConsts[NewIdx].StrValue := BytesToStr(ConstBytes);
              end;
            end;
          end;
        end;

      recUnwindInfo:
        begin
          if FReader.ReadUnwindInfo(DefUnwindInfo, UnwindRules) then
          begin
            New(PUnwind);
            PUnwind^.LowPC := DefUnwindInfo.LowPC;
            PUnwind^.HighPC := DefUnwindInfo.HighPC;
            PUnwind^.Rules := UnwindRules;
            FUnwindInfos.Add(PUnwind);
          end;
        end;

      recRuntimeHelper:
        begin
          if FReader.ReadRuntimeHelper(DefRuntimeHelper) and
             (DefRuntimeHelper.Kind <= Ord(High(TRuntimeHelperKind))) then
          begin
            FRuntimeHelperAddr[TRuntimeHelperKind(DefRuntimeHelper.Kind)] :=
              DefRuntimeHelper.Address;
            FRuntimeHelperSet[TRuntimeHelperKind(DefRuntimeHelper.Kind)] := True;
          end;
        end;

      else
        ; { Unknown record types handled by seek below }
    end;

    { Ensure stream is at correct position for next record.
      Some readers may not consume all payload bytes (e.g. ReadArray
      doesn't read static array bounds). This guarantees alignment. }
    FStream.Seek(RecStartPos + RecHeader.RecSize, soBeginning);
  end;

  WriteLn(StdErr, '[INFO] Loaded ', FTypes.Count, ' type(s), ', FVariables.Count,
          ' variable(s), ', FConstants.Count, ' constant(s), ',
          FFunctionScopes.Count, ' function scope(s), and ',
          FLineInfo.Count, ' line mapping(s)');

  if FCollisionCount > 0 then
    WriteLn(StdErr, '[INFO] Resolved ', FCollisionCount, ' hash collision(s)');

  FLoaded := True;
  Result := True;
end;

function TOPDFReaderAdapter.FindVariable(const Name: String; out VarInfo: TVariableInfo): Boolean;
var
  PVar: PVariableInfo;
  I: Int;
  DemangledName: String;
  SearchName: String;
begin
  Result := False;

  if not FLoaded then
  begin
    WriteLn(StdErr, '[ERROR] OPDF file not loaded');
    Exit;
  end;

  // First try exact match (for mangled names)
  PVar := PVariableInfo(FVariables.Find(Name));
  if Assigned(PVar) then
  begin
    VarInfo := PVar^;
    Result := True;
    Exit;
  end;

  // If not found, try searching by demangled name (case-insensitive)
  SearchName := LowerCase(Name);
  for I := 0 to FVariables.Count - 1 do
  begin
    PVar := PVariableInfo(FVariables[I]);
    if Assigned(PVar) then
    begin
      // Demangle the variable name and compare
      DemangledName := TFPCDemangler.Demangle(PVar^.Name);
      if LowerCase(DemangledName) = SearchName then
      begin
        VarInfo := PVar^;
        Result := True;
        Exit;
      end;
    end;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Variable not found: ', Name);
end;

function TOPDFReaderAdapter.FindScope(ScopeID: UInt32): PFunctionScope;
var
  I: Int;
begin
  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    Result := PFunctionScope(FFunctionScopes[I]);
    if Result^.ScopeID = ScopeID then
      Exit;
  end;
  Result := nil;
end;

{ Find variable with scope awareness - checks local variables first, then globals }
function TOPDFReaderAdapter.FindVariableWithScope(const Name: String; RIP: UInt64;
                                                  out VarInfo: TVariableInfo): Boolean;
var
  ScopeID: UInt32;
  Locals: TLocalVariableArray;
  I, J: Int;
  LocalVar: TLocalVariableInfo;
  SearchName: String;
  DemangledName: String;
  FuncScope: PFunctionScope;
  CurDeclIndex: UInt16;
begin
  Result := False;

  if not FLoaded then
  begin
    WriteLn(StdErr, '[ERROR] OPDF file not loaded');
    Exit;
  end;

  SearchName := LowerCase(Name);

  { Try to find in local variables first (current scope) }
  ScopeID := GetCurrentFunctionScope(RIP);
  if ScopeID <> 0 then
  begin
    Locals := FindLocalVariablesInScope(ScopeID);
    for I := 0 to High(Locals) do
    begin
      LocalVar := Locals[I];
      { Case-insensitive comparison }
      if LowerCase(LocalVar.Name) = SearchName then
      begin
        { Found local variable - convert to VarInfo }
        VarInfo.Name := LocalVar.Name;
        VarInfo.TypeID := LocalVar.TypeID;
        VarInfo.Address := 0; { Will be computed from RBP + LocationData }
        VarInfo.LocationExpr := LocalVar.LocationExpr;
        VarInfo.LocationData := LocalVar.LocationData;
        VarInfo.CompanionData := LocalVar.CompanionData;
        Result := True;
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Found local var: ', LocalVar.Name, ' LocationExpr=', LocalVar.LocationExpr,
                  ' LocationData=', LocalVar.LocationData);
        Exit;
      end;
    end;

    { A linked scope (OPDF_FLAG_SCOPE_PARENT) names its enclosing routine:
      search that routine's locals only.  The parent-frame location reads
      the caller's saved frame pointer, which is the enclosing routine's
      frame for one level of nesting (see the specification), so a
      grandparent's variables are not offered rather than read from the
      wrong frame. }
    FuncScope := FindScope(ScopeID);
    if (FuncScope <> nil) and FuncScope^.Linked then
    begin
      if FuncScope^.ParentScopeID <> 0 then
      begin
        Locals := FindLocalVariablesInScope(FuncScope^.ParentScopeID);
        for J := 0 to High(Locals) do
        begin
          LocalVar := Locals[J];
          if LowerCase(LocalVar.Name) = SearchName then
          begin
            VarInfo.Name := LocalVar.Name;
            VarInfo.TypeID := LocalVar.TypeID;
            VarInfo.Address := 0;
            VarInfo.LocationExpr := 2; { Parent frame RBP-relative }
            VarInfo.LocationData := LocalVar.LocationData;
            Result := True;
            Exit;
          end;
        end;
      end;
      Result := FindVariable(Name, VarInfo);
      Exit;
    end;

    { Not found in current scope — search enclosing scopes (for nested procedures).
      When a nested procedure accesses a variable from an outer procedure, the variable
      is located in the outer frame. We use LocationExpr=2 to signal that the address
      must be computed via the saved RBP chain: parent_RBP = *(current_RBP).
      Only include variables declared before this nested procedure (DeclIndex filter). }
    CurDeclIndex := 0;
    for I := 0 to FFunctionScopes.Count - 1 do
    begin
      FuncScope := PFunctionScope(FFunctionScopes[I]);
      if FuncScope^.ScopeID = ScopeID then
      begin
        CurDeclIndex := FuncScope^.DeclIndex;
        Break;
      end;
    end;

    if CurDeclIndex > 0 then
      for I := 0 to FFunctionScopes.Count - 1 do
      begin
        FuncScope := PFunctionScope(FFunctionScopes[I]);
        if FuncScope^.ScopeID = ScopeID then
          Continue; { Skip current scope — already searched }

        Locals := FindLocalVariablesInScope(FuncScope^.ScopeID);
        for J := 0 to High(Locals) do
        begin
          LocalVar := Locals[J];
          if (LowerCase(LocalVar.Name) = SearchName) and
             (LocalVar.DeclIndex < CurDeclIndex) then
          begin
            VarInfo.Name := LocalVar.Name;
            VarInfo.TypeID := LocalVar.TypeID;
            VarInfo.Address := 0;
            VarInfo.LocationExpr := 2; { Parent frame RBP-relative }
            VarInfo.LocationData := LocalVar.LocationData;
            Result := True;
            if gVerbose then
              WriteLn(StdErr, '[DEBUG] Found enclosing scope var: ', LocalVar.Name,
                      ' in ', FuncScope^.Name, ' LocationData=', LocalVar.LocationData);
            Exit;
          end;
        end;
      end;
  end;

  { Fall back to global variables }
  Result := FindVariable(Name, VarInfo);
end;

function TOPDFReaderAdapter.FindType(TypeID: TTypeID; out TypeInfo: TTypeInfo): Boolean;
var
  PType: PTypeInfo;
begin
  Result := False;

  if not FLoaded then
  begin
    WriteLn(StdErr, '[ERROR] OPDF file not loaded');
    Exit;
  end;

  { Direct lookup — hash-based TypeIDs are consistent across compilations.
    Fall back to collision remap only when hash collisions were detected. }
  PType := FTypes.Find(TypeID);
  if (PType = nil) and (FCollisionCount > 0) then
    PType := FTypes.Find(CollisionRemap(TypeID));
  if Assigned(PType) then
  begin
    TypeInfo := PType^;
    Result := True;
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Type not found: TypeID=', TypeID);
end;

function TOPDFReaderAdapter.GetGlobalVariables: TStringArray;
var
  I: Int;
  PVar: PVariableInfo;
begin
  SetLength(Result, FVariables.Count);

  for I := 0 to FVariables.Count - 1 do
  begin
    PVar := PVariableInfo(FVariables[I]);
    if Assigned(PVar) then
      Result[I] := PVar^.Name;
  end;
end;

function TOPDFReaderAdapter.GetTargetArch: TTargetArch;
begin
  if FLoaded then
    Result := TTargetArch(FHeader.TargetArch)
  else
    Result := archUnknown;
end;

function TOPDFReaderAdapter.GetPointerSize: Byte;
begin
  if FLoaded then
    Result := FHeader.PointerSize
  else
    Result := 0;
end;

function TOPDFReaderAdapter.DynArrayLen32: Boolean;
begin
  Result := FLoaded and ((FHeader.Flags and OPDF_FLAG_DYNARRAY_LEN32) <> 0);
end;

function TOPDFReaderAdapter.DynArrayLen64: Boolean;
begin
  Result := FLoaded and ((FHeader.Flags and OPDF_FLAG_LEN64) <> 0);
end;

function TOPDFReaderAdapter.FindAddressByLine(const FileName: String;
  LineNum: UInt32; out Address: UInt64): Boolean;
var
  I: Int;
  Entry: PLineInfo;
  NormalizedFile, NormalizedEntry: String;
begin
  Result := False;

  if not FLoaded then
    Exit;

  // Normalize file name (compare just the base name, not full path)
  NormalizedFile := ExtractFileName(FileName);

  for I := 0 to FLineInfo.Count - 1 do
  begin
    Entry := PLineInfo(FLineInfo[I]);
    NormalizedEntry := ExtractFileName(Entry^.FileName);

    if (CompareText(NormalizedFile, NormalizedEntry) = 0) and
       (Entry^.LineNumber = LineNum) then
    begin
      Address := Entry^.Address;
      Result := True;
      Exit;
    end;
  end;
end;

function TOPDFReaderAdapter.FindLineByAddress(Address: UInt64;
  out LineInfo: TLineInfo): Boolean;
var
  I: Int;
  Entry: PLineInfo;
  BestEntry: PLineInfo;
  BestDistance: UInt64;
  Distance: UInt64;
begin
  Result := False;
  BestEntry := nil;
  BestDistance := High(UInt64);

  if not FLoaded then
    Exit;

  // Find the closest line info entry with address <= given address
  for I := 0 to FLineInfo.Count - 1 do
  begin
    Entry := PLineInfo(FLineInfo[I]);

    if Entry^.Address <= Address then
    begin
      Distance := Address - Entry^.Address;
      if Distance < BestDistance then
      begin
        BestDistance := Distance;
        BestEntry := Entry;
      end;
    end;
  end;

  if BestEntry <> nil then
  begin
    // Sanity check: if the distance is too large (>1MB), this is probably wrong
    // The address is likely in a different function or library code
    if BestDistance > 1024 * 1024 then
      Exit(False);

    LineInfo := BestEntry^;
    Result := True;
  end;
end;

function TOPDFReaderAdapter.GetFileLineEntries(const FileName: String): TLineInfoArray;
var
  I, Count: Int;
  Entry: PLineInfo;
  NormalizedFile, NormalizedEntry: String;
begin
  SetLength(Result, 0);

  if not FLoaded then
    Exit;

  // Normalize file name
  NormalizedFile := ExtractFileName(FileName);

  // Count matching entries
  Count := 0;
  for I := 0 to FLineInfo.Count - 1 do
  begin
    Entry := PLineInfo(FLineInfo[I]);
    NormalizedEntry := ExtractFileName(Entry^.FileName);

    if CompareText(NormalizedFile, NormalizedEntry) = 0 then
      Inc(Count);
  end;

  // Allocate result array
  SetLength(Result, Count);

  // Fill result array
  Count := 0;
  for I := 0 to FLineInfo.Count - 1 do
  begin
    Entry := PLineInfo(FLineInfo[I]);
    NormalizedEntry := ExtractFileName(Entry^.FileName);

    if CompareText(NormalizedFile, NormalizedEntry) = 0 then
    begin
      Result[Count] := Entry^;
      Inc(Count);
    end;
  end;
end;

{ Find function scope containing a given RIP (instruction pointer) }
function TOPDFReaderAdapter.GetCurrentFunctionScope(RIP: UInt64): UInt32;
var
  I: Int;
  FuncScope: PFunctionScope;
  BestSize, CurSize: UInt64;
begin
  Result := 0;

  if not FLoaded then
    Exit;

  { Search for the most specific (smallest) function scope containing RIP.
    When nested functions exist, the parent scope has a wider [LowPC, HighPC)
    range that also contains the child's code. We need the innermost scope. }
  BestSize := High(UInt64);
  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    FuncScope := PFunctionScope(FFunctionScopes[I]);
    if (RIP >= FuncScope^.LowPC) and (RIP < FuncScope^.HighPC) then
    begin
      CurSize := FuncScope^.HighPC - FuncScope^.LowPC;
      if CurSize < BestSize then
      begin
        BestSize := CurSize;
        Result := FuncScope^.ScopeID;
      end;
    end;
  end;
end;

{ Find all local variables in a given scope }
function TOPDFReaderAdapter.FindLocalVariablesInScope(ScopeID: UInt32): TLocalVariableArray;
var
  LocalList: TLocalVariableList;
  I: Int;
begin
  SetLength(Result, 0);

  if not FLoaded then
    Exit;

  { Get list of locals for this scope }
  LocalList := FLocalVariables.Find(IntToStr(ScopeID));
  if not Assigned(LocalList) then
    Exit;

  { Copy locals to result array }
  SetLength(Result, LocalList.Count);
  for I := 0 to LocalList.Count - 1 do
    Result[I] := PLocalVariableInfo(LocalList[I])^;
end;

{ Return immediate local variables and parameters of the current function }
function TOPDFReaderAdapter.GetScopeLocals(RIP: UInt64): TVariableInfoArray;
var
  ScopeID: UInt32;
  Locals: TLocalVariableArray;
  I: Int;
  FuncScope: PFunctionScope;
  PType: PTypeInfo;
begin
  SetLength(Result, 0);

  if not FLoaded then
    Exit;

  ScopeID := GetCurrentFunctionScope(RIP);
  if ScopeID = 0 then
    Exit;

  if gVerbose then
  begin
    { Show which scope was matched }
    for I := 0 to FFunctionScopes.Count - 1 do
    begin
      FuncScope := PFunctionScope(FFunctionScopes[I]);
      if FuncScope^.ScopeID = ScopeID then
      begin
        WriteLn(StdErr, '[DEBUG] GetScopeLocals: scope=', FuncScope^.Name,
                ' [0x', IntToHex(FuncScope^.LowPC, 1), '..0x', IntToHex(FuncScope^.HighPC, 1), ')');
        Break;
      end;
    end;
  end;

  { Add locals from current scope only — no ancestor traversal }
  Locals := FindLocalVariablesInScope(ScopeID);
  SetLength(Result, Length(Locals));
  for I := 0 to High(Locals) do
  begin
    Result[I].Name := Locals[I].Name;
    Result[I].TypeID := Locals[I].TypeID;
    Result[I].Address := 0;
    Result[I].LocationExpr := Locals[I].LocationExpr;
    Result[I].LocationData := Locals[I].LocationData;
    Result[I].CompanionData := Locals[I].CompanionData;
    Result[I].IsParameter := Locals[I].IsParameter;

    if gVerbose then
    begin
      PType := FTypes.Find(Locals[I].TypeID);
      if Assigned(PType) then
        WriteLn(StdErr, '[DEBUG]   local: ', Locals[I].Name, ' TypeID=', Locals[I].TypeID,
                ' -> ', PType^.Name, ' (', PType^.Size, ' bytes)')
      else
        WriteLn(StdErr, '[DEBUG]   local: ', Locals[I].Name, ' TypeID=', Locals[I].TypeID,
                ' -> <type not found>');
    end;
  end;
end;

{ Return locals including enclosing (parent) scope variables for nested procedures.
  For a nested procedure, this includes variables from the parent function that
  were declared before the nested procedure (Pascal scoping rules).

  Note: FPC emits each procedure as a separate scope with non-overlapping
  LowPC/HighPC ranges, so address-range nesting cannot identify parents.
  Instead we use DeclIndex: for nested procedures, the FPC compiler sets
  DeclIndex to the procsym's position in the parent scope's SymList.
  Top-level procedures have DeclIndex equal to their position in the unit's
  SymList (typically a larger value). This heuristic filters candidates by
  comparing DeclIndex values. }
function TOPDFReaderAdapter.GetScopeLocalsWithParents(RIP: UInt64): TVariableInfoArray;
var
  ScopeID: UInt32;
  Locals: TLocalVariableArray;
  FuncScope, CurScope: PFunctionScope;
  I, J, Count: Int;
  CurDeclIndex: UInt16;
begin
  { Start with the immediate locals }
  Result := GetScopeLocals(RIP);

  if not FLoaded then
    Exit;

  ScopeID := GetCurrentFunctionScope(RIP);
  if ScopeID = 0 then
    Exit;

  { Find the current function scope's DeclIndex }
  CurScope := nil;
  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    FuncScope := PFunctionScope(FFunctionScopes[I]);
    if FuncScope^.ScopeID = ScopeID then
    begin
      CurScope := FuncScope;
      Break;
    end;
  end;
  if CurScope = nil then
    Exit;
  { A linked scope already lists the outer variables the routine uses
    (the producer records them in the nested scope), and its parent is
    named exactly, so the DeclIndex heuristic below must not run. }
  if CurScope^.Linked then
    Exit;
  CurDeclIndex := CurScope^.DeclIndex;

  { Only search parent scopes if this is a nested procedure (DeclIndex > 0) }
  if CurDeclIndex > 0 then
    for I := 0 to FFunctionScopes.Count - 1 do
    begin
      FuncScope := PFunctionScope(FFunctionScopes[I]);
      if FuncScope^.ScopeID <> ScopeID then
      begin
        { Heuristic: an ancestor scope's DeclIndex is typically larger than
          the nested scope's DeclIndex because the parent is declared in a
          higher-level symbol table (unit scope) with more entries. }
        if FuncScope^.DeclIndex > CurScope^.DeclIndex then
        begin
          Locals := FindLocalVariablesInScope(FuncScope^.ScopeID);
          for J := 0 to High(Locals) do
          begin
            { Only include variables declared before this nested procedure }
            if Locals[J].DeclIndex < CurDeclIndex then
            begin
              Count := Length(Result);
              SetLength(Result, Count + 1);
              Result[Count].Name := Locals[J].Name;
              Result[Count].TypeID := Locals[J].TypeID;
              Result[Count].Address := 0;
              Result[Count].LocationExpr := 2; { Parent frame RBP-relative }
              Result[Count].LocationData := Locals[J].LocationData;
            end;
          end;
        end;
      end;
    end;
end;

{ Find function by address }
function TOPDFReaderAdapter.FindFunctionByAddress(Address: UInt64; out FuncInfo: TFunctionInfo): Boolean;
var
  I: Int;
  FuncScope: PFunctionScope;
begin
  Result := False;
  FuncInfo.Name := '';
  FuncInfo.LowPC := 0;
  FuncInfo.HighPC := 0;

  if not FLoaded then
    Exit;

  { Find function scope containing the address }
  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    FuncScope := PFunctionScope(FFunctionScopes[I]);
    if (Address >= FuncScope^.LowPC) and (Address < FuncScope^.HighPC) then
    begin
      FuncInfo.Name := FuncScope^.Name;
      { Strip FPC's leading '$' from internal names (e.g. '$main' -> 'main') }
      if (Length(FuncInfo.Name) > 1) and (FuncInfo.Name[0] = Ord('$')) then
        FuncInfo.Name := Copy(FuncInfo.Name, 2, Length(FuncInfo.Name) - 1);
      FuncInfo.LowPC := FuncScope^.LowPC;
      FuncInfo.HighPC := FuncScope^.HighPC;
      Result := True;
      Exit;
    end;
  end;
end;

{ Find function by name (case-insensitive) }
function TOPDFReaderAdapter.FindFunctionByName(const Name: String;
  out FuncInfo: TFunctionInfo): Boolean;
var
  I: Int;
  FuncScope: PFunctionScope;
begin
  Result := False;
  FuncInfo.Name := '';
  FuncInfo.LowPC := 0;
  FuncInfo.HighPC := 0;

  if not FLoaded then
    Exit;

  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    FuncScope := PFunctionScope(FFunctionScopes[I]);
    if CompareText(FuncScope^.Name, Name) = 0 then
    begin
      FuncInfo.Name := FuncScope^.Name;
      FuncInfo.LowPC := FuncScope^.LowPC;
      FuncInfo.HighPC := FuncScope^.HighPC;
      Result := True;
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] FindFunctionByName: found ', Name, ' at $',
                IntToHex(FuncInfo.LowPC, 16));
      Exit;
    end;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] FindFunctionByName: not found: ', Name);
end;

function TOPDFReaderAdapter.FindConstant(const Name: String;
  out ConstInfo: TConstantInfo): Boolean;
var
  PConst: PConstantInfo;
  SearchName: String;
begin
  Result := False;

  if not FLoaded then
    Exit;

  SearchName := LowerCase(Name);
  PConst := PConstantInfo(FConstants.Find(SearchName));
  if Assigned(PConst) then
  begin
    ConstInfo := PConst^;
    Result := True;
    Exit;
  end;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Constant not found: ', Name);
end;

function TOPDFReaderAdapter.FindTypeByName(const Name: String;
  out TypeInfo: TTypeInfo): Boolean;
var
  PType: PTypeInfo;
  I: Int;
  SearchName: String;
begin
  Result := False;

  if not FLoaded then
    Exit;

  SearchName := LowerCase(Name);
  for I := 0 to FTypes.Count - 1 do
  begin
    PType := FTypes.GetItem(I);
    if Assigned(PType) and (LowerCase(PType^.Name) = SearchName) then
    begin
      TypeInfo := PType^;
      Result := True;
      Exit;
    end;
  end;
end;

procedure TOPDFReaderAdapter.SetSlide(ASlide: UInt64);
var
  I, J: Int;
  PLine: PLineInfo;
  PScope: PFunctionScope;
  PVar: PVariableInfo;
  Delta: UInt64;
  HK: TRuntimeHelperKind;
  PType: PTypeInfo;
begin
  if ASlide = FSlide then
    Exit;

  { Compute the adjustment relative to the current slide }
  Delta := ASlide - FSlide;
  FSlide := ASlide;

  if Delta = 0 then
    Exit;

  if gVerbose then
    WriteLn(StdErr, '[DEBUG] Applying ASLR slide: +$', IntToHex(Delta, 16));

  { Adjust all line info addresses }
  for I := 0 to FLineInfo.Count - 1 do
  begin
    PLine := PLineInfo(FLineInfo[I]);
    PLine^.Address := PLine^.Address + Delta;
  end;

  { Adjust all function scope addresses }
  for I := 0 to FFunctionScopes.Count - 1 do
  begin
    PScope := PFunctionScope(FFunctionScopes[I]);
    PScope^.LowPC := PScope^.LowPC + Delta;
    PScope^.HighPC := PScope^.HighPC + Delta;
  end;

  { Adjust all global variable addresses }
  for I := 0 to FVariables.Count - 1 do
  begin
    PVar := PVariableInfo(FVariables.Items[I]);
    if (PVar <> nil) and (PVar^.LocationExpr = 0) then
      PVar^.Address := PVar^.Address + Delta;
  end;

  { Adjust all unwind info addresses }
  for I := 0 to FUnwindInfos.Count - 1 do
  begin
    PUnwindInfoEntry(FUnwindInfos[I])^.LowPC :=
      PUnwindInfoEntry(FUnwindInfos[I])^.LowPC + Delta;
    PUnwindInfoEntry(FUnwindInfos[I])^.HighPC :=
      PUnwindInfoEntry(FUnwindInfos[I])^.HighPC + Delta;
  end;

  { Adjust RTL-helper addresses }
  for HK := Low(TRuntimeHelperKind) to High(TRuntimeHelperKind) do
    if FRuntimeHelperSet[HK] then
      FRuntimeHelperAddr[HK] := FRuntimeHelperAddr[HK] + Delta;

  { Adjust class VMT addresses (virtual getter dispatch reads them) and
    class variable addresses (recClassVar) }
  for I := 0 to FTypes.Count - 1 do
  begin
    PType := FTypes.GetItem(I);
    if (PType <> nil) and (PType^.Category = tcClass) and
       (PType^.ClassInfo <> nil) then
    begin
      if PType^.ClassInfo^.VMTAddress <> 0 then
        PType^.ClassInfo^.VMTAddress := PType^.ClassInfo^.VMTAddress + Delta;
      for J := 0 to High(PType^.ClassInfo^.ClassVars) do
        if PType^.ClassInfo^.ClassVars[J].Address <> 0 then
          PType^.ClassInfo^.ClassVars[J].Address :=
            PType^.ClassInfo^.ClassVars[J].Address + Delta;
    end;
  end;
end;

function TOPDFReaderAdapter.FindUnwindEntry(Address: UInt64;
  out Entry: TUnwindEntry): Boolean;
var
  I, J: Int;
  PUnwind: PUnwindInfoEntry;
  Offset: UInt32;
  BestIdx: Int;
  Rule: TUnwindRule;
begin
  Result := False;
  Entry.IsValid := False;

  for I := 0 to FUnwindInfos.Count - 1 do
  begin
    PUnwind := PUnwindInfoEntry(FUnwindInfos[I]);
    if (Address >= PUnwind^.LowPC) and (Address < PUnwind^.HighPC) then
    begin
      if Length(PUnwind^.Rules) = 0 then
        Exit;

      Offset := UInt32(Address - PUnwind^.LowPC);

      { Initialise with defaults (classic frame pointer convention) }
      Entry.CFARegister := 0;     { RBP }
      Entry.CFAOffset := 16;      { CFA = RBP + 16 }
      Entry.RetAddrOffset := -Int16(FHeader.PointerSize);
      Entry.SavedBPOffset := -Int16(FHeader.PointerSize * 2);

      { Apply all rules whose CodeOffset <= current offset }
      for J := 0 to High(PUnwind^.Rules) do
      begin
        Rule := PUnwind^.Rules[J];
        if Rule.CodeOffset > Offset then
          Break;

        case TUnwindRuleKind(Rule.RuleKind) of
          uwCFA_RBP_Offset:
            begin
              Entry.CFARegister := 0;
              Entry.CFAOffset := Rule.Operand;
            end;
          uwCFA_RSP_Offset:
            begin
              Entry.CFARegister := 1;
              Entry.CFAOffset := Rule.Operand;
            end;
          uwRetAddr_CFA:
            Entry.RetAddrOffset := Rule.Operand;
          uwRBP_CFA:
            Entry.SavedBPOffset := Rule.Operand;
        end;
      end;

      Entry.IsValid := True;
      Result := True;
      Exit;
    end;
  end;
end;

function TOPDFReaderAdapter.FindRuntimeHelper(Kind: TRuntimeHelperKind;
  out Address: UInt64): Boolean;
begin
  Address := 0;
  Result := FLoaded and FRuntimeHelperSet[Kind];
  if Result then
    Address := FRuntimeHelperAddr[Kind];
end;

end.
