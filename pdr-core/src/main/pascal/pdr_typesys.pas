{
  PDR Debugger - Type System (Strategy Pattern)

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit implements the type evaluation system using the Strategy pattern.
  Type evaluators are responsible for reading and formatting values of specific types.
}
unit pdr_typesys;

interface

uses
  Classes, SysUtils, Generics.Collections, Encoding.Utf16, opdf_types,
  opdf_demangle, pdr_ports;

type
  { Forward declarations }
  TTypeSystem = class;

  { Type Evaluator Interface - Strategy pattern }
  ITypeEvaluator = interface
    { Evaluate a variable value from memory }
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;

    { Check if this evaluator can handle a specific type }
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Primitive Type Evaluator - handles Integer, Boolean, Char, etc. }
  TPrimitiveEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { ShortString Type Evaluator }
  TShortStringEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { AnsiString Type Evaluator }
  TAnsiStringEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { UnicodeString Type Evaluator }
  TUnicodeStringEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Class Type Evaluator }
  TClassEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Static Array Type Evaluator }
  TStaticArrayEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Dynamic Array Type Evaluator }
  TDynamicArrayEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Open Array Type Evaluator - open-array parameters carry no heap header;
    the element count comes from the companion '_high' slot (VarInfo.CompanionAddr)
    and the data pointer is read from VarInfo.Address. }
  TOpenArrayEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Float Type Evaluator - handles Single, Double, Extended }
  TFloatEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Pointer Type Evaluator }
  TPointerEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Record Type Evaluator }
  TRecordEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Enum Type Evaluator }
  TEnumEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Set Type Evaluator - decodes a bitfield using the base enum's member names }
  TSetEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { Interface Type Evaluator - displays interface pointer value }
  TInterfaceEvaluator = class(TObject, ITypeEvaluator)
  public
    function Evaluate(const VarInfo: TVariableInfo; const TypeInfo: TTypeInfo;
      ProcessController: IProcessController; TypeSystem: TTypeSystem): TVariableValue;
    function CanHandle(const TypeInfo: TTypeInfo): Boolean;
  end;

  { A property of a class or of one of its ancestors, with the VMT of the
    class that declares it (needed to dispatch a virtual getter). }
  TClassProperty = record
    Prop: TDebuggerProperty;
    DeclaringVMT: UInt64;
  end;
  TClassPropertyArray = array of TClassProperty;

  { Type System - manages type evaluators }
  TTypeSystem = class
  private
    FEvaluators: TList<ITypeEvaluator>;
    FProcessController: IProcessController;
    FDebugInfoReader: IDebugInfoReader;
    FEvalDepth: Int;
    FOverrideRBP: UInt64;
    FOverrideRIP: UInt64;

    function GetEffectiveRBP: UInt64;
    function GetEffectiveRIP: UInt64;

    { Resolve dot-notation field access (e.g. MyShape.FName) }
    function ResolveFieldAccess(const BaseName, FieldPath: String): TVariableValue;

    { Resolve a property name on a class instance, walking the inheritance chain }
    function ResolveClassProperty(const ClassTypeInfo: TTypeInfo;
      InstancePtr: UInt64; const PropName: String): TVariableValue;

    { Inject a call to the RTL release routine for a +1 transient an injected
      property getter returned (direct-ptr managed return).  Maps the property
      category to a TRuntimeHelperKind, resolves the routine's address from the
      OPDF, and injects release(Ptr).  A no-op when the binary carries no
      matching recRuntimeHelper. }
    procedure ReleaseInjectedTransient(Category: TTypeCategory; Ptr: UInt64);

    { Look through a [Weak] slot.  When ATypeInfo is a tcWeakRef, read the
      weak box the slot at AVarInfo.Address holds: an empty slot sets AIsNil;
      otherwise AVarInfo and ATypeInfo become the target type at the box's
      address, which holds the instance (and, for an interface, its
      interface table) as a strong slot of that type would.  A box whose
      instance has been destroyed holds nil, which the target's evaluator
      shows as nil.  Any other type is left as it is.  False when the slot or
      the target type cannot be read. }
    function UnwrapWeak(var AVarInfo: TVariableInfo; var ATypeInfo: TTypeInfo;
      out AIsNil: Boolean): Boolean;
  public
    constructor Create(AProcessController: IProcessController; ADebugInfoReader: IDebugInfoReader);
    destructor Destroy; override;

    { Byte size of a type's storage when it is an element of an enclosing
      aggregate.  Most types carry a fixed Size; a STATIC array reports
      Size=0 (the recArray record stores no size), so compute it from its
      bounds × element size, recursing for nested static arrays.  Dynamic /
      open arrays are pointer-sized.  Returns 0 for variable/unsized types. }
    function TypeStorageSize(const TypeInfo: TTypeInfo): UInt32;

    { Register a type evaluator }
    procedure RegisterEvaluator(Evaluator: ITypeEvaluator);

    { Evaluate a variable by name }
    function EvaluateVariable(const VarName: String): TVariableValue;

    { Evaluate a variable using provided info }
    function EvaluateVariableInfo(const VarInfo: TVariableInfo): TVariableValue;

    { Resolve a dotted field-access expression (e.g. "r.y", "obj.Field.Sub")
      to the field's own address + TypeID, for writes via `set`.  Mirrors the
      field-walk in ResolveFieldAccess but returns the resolved location
      instead of a formatted value.  Sets Found=False (and ErrorMsg) if any
      segment of the path cannot be resolved. }
    function ResolveFieldAddress(const BaseName, FieldPath: String;
      out FieldInfo: TVariableInfo; out ErrorMsg: String): Boolean;

    { VarInfo at its absolute address in the selected frame.  A frame-,
      parent-frame-, indirect- or TLS-relative location becomes an absolute
      one (LocationExpr 0); an open-array parameter keeps LocationExpr 5,
      with its data slot and CompanionAddr resolved. }
    function ResolveLocation(const VarInfo: TVariableInfo): TVariableInfo;

    { The variable Name visible at the selected frame, else a global, else a
      field of Self, at its absolute location.  False when there is none. }
    function LocateVariable(const Name: String; out Loc: TVariableInfo): Boolean;

    { The field Name of the record or class instance at Base (an absolute
      location, as LocateVariable gives), looking through a [Weak] slot and
      up a class's ancestors.  IsNil is set when Base holds a nil reference.
      False, with ErrorMsg, when there is no such field. }
    function LocateMember(const Base: TVariableInfo; const Name: String;
      out Loc: TVariableInfo; out IsNil: Boolean; out ErrorMsg: String): Boolean;

    { The value of the field or property Name of the record or class
      instance at Base: a property, which has no address, is read as
      ResolveClassProperty reads it. }
    function EvaluateMember(const Base: TVariableInfo;
      const Name: String): TVariableValue;

    { Where the elements of the array at Arr (an absolute location) start,
      and its index bounds.  A nil dynamic array has ElemBase 0 and no
      elements (HighBound < LowBound).  False, with ErrorMsg, when Arr is
      not an array or its length cannot be read. }
    function GetArrayExtent(const Arr: TVariableInfo; out ElemBase: UInt64;
      out LowBound, HighBound: Int64; out ErrorMsg: String): Boolean;

    { Element Index of the array at Arr (an absolute location).  False, with
      ErrorMsg, when Arr is not an array or Index is out of its bounds. }
    function LocateElement(const Arr: TVariableInfo; Index: Int64;
      out Loc: TVariableInfo; out ErrorMsg: String): Boolean;

    { The properties of a class and of its ancestors, ancestors' first.  A
      property a descendant redeclares keeps its ancestor's position but
      takes the descendant's declaration. }
    function CollectClassProperties(const ClassTypeInfo: TTypeInfo): TClassPropertyArray;

    { The routine that reading Prop on the instance at InstancePtr calls.
      A virtual getter dispatches on the instance's runtime class: the
      getter's slot is found in the declaring class's VMT, and the same slot
      of the instance's VMT names the override.  A static getter, or one
      whose slot cannot be found, is the routine Prop names.  False when
      that routine is unknown. }
    function ResolveGetter(const Prop: TDebuggerProperty;
      DeclaringVMT, InstancePtr: UInt64; out FuncInfo: TFunctionInfo): Boolean;

    { The getter name to show for a method-backed property of the instance
      at InstancePtr: the dispatched override when there is one. }
    function GetterDisplayName(const Entry: TClassProperty;
      InstancePtr: UInt64): String;

    property OverrideRBP: UInt64 read FOverrideRBP write FOverrideRBP;
    property OverrideRIP: UInt64 read FOverrideRIP write FOverrideRIP;
  end;

{ Format a class constant value for display }
function FormatClassConst(const C: TDebuggerClassConst): String;

{ Read a pointer-sized value from target memory (used for indirect and
  parent-frame location expressions; shared with the engine). }
function ReadPointerValue(ProcessController: IProcessController;
  Address: UInt64; PtrSize: Byte; out Value: UInt64): Boolean;

implementation

function ReadPointerValue(ProcessController: IProcessController;
  Address: UInt64; PtrSize: Byte; out Value: UInt64): Boolean;
var
  Buf: array[0..7] of Byte;
begin
  Result := False;
  Value := 0;
  FillByte(Buf, SizeOf(Buf), 0);
  if not ProcessController.ReadMemory(Address, PtrSize, @Buf) then
    Exit;
  if PtrSize = 4 then
    Value := PUInt32(@Buf)^
  else
    Value := PUInt64(@Buf)^;
  Result := True;
end;

{ TPrimitiveEvaluator }

function TPrimitiveEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcPrimitive);
end;

function TPrimitiveEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  Buffer: array[0..7] of Byte;
  Value: Int64;
  UValue: UInt64;
begin
  // Use demangled name for display
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  // Read memory at variable address
  FillByte(Buffer, SizeOf(Buffer), 0);

  if not ProcessController.ReadMemory(VarInfo.Address, TypeInfo.Size, @Buffer) then
  begin
    Result.Value := '<error: failed to read memory>';
    Exit;
  end;

  // Parse value based on size and signedness
  if TypeInfo.IsSigned then
  begin
    // Signed integer
    case TypeInfo.Size of
      1: Value := Int8(Buffer[0]);
      2: Value := Int16(PUInt16(@Buffer)^);
      4: Value := Int32(PUInt32(@Buffer)^);
      8: Value := Int64(PUInt64(@Buffer)^);
    else
      Result.Value := '<error: unsupported size>';
      Exit;
    end;

    Result.Value := IntToStr(Value);
  end
  else
  begin
    // Unsigned integer or Boolean
    case TypeInfo.Size of
      1: UValue := Byte(Buffer[0]);
      2: UValue := UInt16(PUInt16(@Buffer)^);
      4: UValue := UInt32(PUInt32(@Buffer)^);
      8: UValue := UInt64(PUInt64(@Buffer)^);
    else
      Result.Value := '<error: unsupported size>';
      Exit;
    end;

    // Use SubKind for type-specific formatting
    case TypeInfo.SubKind of
      Ord(skBoolean):
        begin
          if UValue <> 0 then
            Result.Value := 'True'
          else
            Result.Value := 'False';
        end;
      Ord(skChar):
        begin
          Result.Value := Chr(Byte(UValue));
        end;
    else
      Result.Value := IntToStr(UValue);
    end;
  end;

  Result.IsValid := True;
end;

{ TShortStringEvaluator }

function TShortStringEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcShortString);
end;

function TShortStringEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  Buffer: array[0..255] of Byte;
  Len: Byte;
  Str: String;
  I: Int;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  // ShortString format: [length byte][data bytes]
  // Read length byte + max possible data
  FillByte(Buffer, SizeOf(Buffer), 0);

  if not ProcessController.ReadMemory(VarInfo.Address, TypeInfo.MaxLength + 1, @Buffer) then
  begin
    Result.Value := '<error: failed to read memory>';
    Exit;
  end;

  // First byte is the current length
  Len := Buffer[0];

  // Sanity check
  if Len > TypeInfo.MaxLength then
  begin
    Result.Value := '<error: invalid length>';
    Exit;
  end;

  // Extract string data
  SetLength(Str, Len);
  for I := 0 to Len - 1 do
    Str[I] := Buffer[I + 1];

  Result.Value := '''' + Str + '''';  // Manually add quotes
  Result.IsValid := True;
end;

{ TAnsiStringEvaluator }

function TAnsiStringEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  { Also handles tcUtf8String: same data-pointer evaluation logic, different
    (compiler-supplied) StrLengthOffset value. }
  Result := (TypeInfo.Category = tcAnsiString) or
            (TypeInfo.Category = tcUtf8String);
end;

function TAnsiStringEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  StringPtr: UInt64;
  HeaderBuf: array[0..15] of Byte;
  Len: Int32;
  DataBuf: array of Byte;
  Str: String;
  I: Int;
  PtrSize: Byte;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  if not ReadPointerValue(ProcessController, VarInfo.Address, PtrSize, StringPtr) then
  begin
    Result.Value := '<error: failed to read pointer>';
    Exit;
  end;

  // Nil pointer means empty string
  if StringPtr = 0 then
  begin
    Result.Value := '''''';  // Empty string with quotes
    Result.IsValid := True;
    Exit;
  end;

  // Read length using compiler-supplied offset
  FillByte(HeaderBuf, SizeOf(HeaderBuf), 0);
  if not ProcessController.ReadMemory(UInt64(Int64(StringPtr) + TypeInfo.StrLengthOffset),
       SizeOf(Int32), @HeaderBuf) then
  begin
    Result.Value := '<error: failed to read string header>';
    Exit;
  end;

  Len := PInt32(@HeaderBuf)^;

  // Sanity check (limit to 64KB)
  if (Len < 0) or (Len > 65536) then
  begin
    Result.Value := '<error: invalid string length>';
    Exit;
  end;

  // Read string data
  SetLength(DataBuf, Len);
  if Len > 0 then
  begin
    if not ProcessController.ReadMemory(StringPtr, Len, @DataBuf[0]) then
    begin
      Result.Value := '<error: failed to read string data>';
      Exit;
    end;
  end;

  // Convert to Pascal string
  SetLength(Str, Len);
  for I := 0 to Len - 1 do
    Str[I] := DataBuf[I];

  Result.Value := '''' + Str + '''';  // Manually add quotes
  Result.IsValid := True;
end;

{ TUnicodeStringEvaluator }

function TUnicodeStringEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  // Handle both UnicodeString and WideString (same UTF-16 layout)
  Result := (TypeInfo.Category = tcUnicodeString) or (TypeInfo.Category = tcWideString);
end;

function TUnicodeStringEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  StringPtr: UInt64;
  HeaderBuf: array[0..15] of Byte;
  Len: Int32;
  DataBuf: array of Byte;
  PtrSize: Byte;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  if not ReadPointerValue(ProcessController, VarInfo.Address, PtrSize, StringPtr) then
  begin
    Result.Value := '<error: failed to read pointer>';
    Exit;
  end;

  // Nil pointer means empty string
  if StringPtr = 0 then
  begin
    Result.Value := '''''';  // Empty string with quotes
    Result.IsValid := True;
    Exit;
  end;

  // Read length using compiler-supplied offset
  FillByte(HeaderBuf, SizeOf(HeaderBuf), 0);
  if not ProcessController.ReadMemory(UInt64(Int64(StringPtr) + TypeInfo.StrLengthOffset),
       SizeOf(Int32), @HeaderBuf) then
  begin
    Result.Value := '<error: failed to read string header>';
    Exit;
  end;

  Len := PInt32(@HeaderBuf)^;

  // Sanity check (limit to 32K characters = 64KB)
  if (Len < 0) or (Len > 32768) then
  begin
    Result.Value := '<error: invalid string length>';
    Exit;
  end;

  // Read string data (Len * 2 bytes for WideChar)
  SetLength(DataBuf, Len * 2);
  if Len > 0 then
  begin
    if not ProcessController.ReadMemory(StringPtr, Len * 2, @DataBuf[0]) then
    begin
      Result.Value := '<error: failed to read string data>';
      Exit;
    end;
  end;

  // UTF-16 code units to UTF-8
  if Len > 0 then
    Result.Value := '''' + Utf16Decode(@DataBuf[0], Len) + ''''
  else
    Result.Value := '''''';
  Result.IsValid := True;
end;

{ Helper: Format the return value from an injected method call }
function FormatClassConst(const C: TDebuggerClassConst): String;
begin
  case C.Kind of
    Ord(ckOrd):     Result := IntToStr(C.OrdValue);
    Ord(ckReal):    Result := FloatToStr(C.DblValue);
    Ord(ckString):  Result := '''' + C.StrValue + '''';
    Ord(ckNil):     Result := 'nil';
    Ord(ckWideStr): Result := '''' + C.StrValue + '''';
    else            Result := '<const>';
  end;
end;

function FormatInjectedReturnValue(RetVal: UInt64; TypeID: TTypeID;
  IsManaged: Boolean; RetIsDirectPtr: Boolean;
  ProcessController: IProcessController;
  TypeSystem: TTypeSystem): String;
var
  PropTypeInfo: TTypeInfo;
  StringPtr: UInt64;
  HeaderBuf: array[0..7] of Byte;
  Len: Int32;
  DataBuf: array of Byte;
  I: Int;
  IntVal: Int64;
begin
  Result := '<error>';

  if not TypeSystem.FDebugInfoReader.FindType(TypeID, PropTypeInfo) then
    Exit;

  if IsManaged and (PropTypeInfo.Category in
       [tcAnsiString, tcUtf8String, tcUnicodeString]) then
  begin
    { Resolve the string DATA POINTER.  Two ABIs (see ResolveClassProperty):
        * RetIsDirectPtr (Blaise tcUtf8String): RetVal IS the data pointer
          (returned in %rax) — use it directly.
        * otherwise (FPC AnsiString/UnicodeString sret): RetVal is the address
          of the result buffer; read the pointer FROM it.
      All three categories then share the same header layout (length at the
      compiler-supplied StrLengthOffset). }
    if RetIsDirectPtr then
      StringPtr := RetVal
    else if not ReadPointerValue(ProcessController, RetVal,
         TypeSystem.FDebugInfoReader.GetPointerSize(), StringPtr) then
      Exit;
    if StringPtr = 0 then
    begin
      Result := '''''';
      Exit;
    end;
    { Read AnsiString length using compiler-supplied header offset }
    FillByte(HeaderBuf, SizeOf(HeaderBuf), 0);
    if not ProcessController.ReadMemory(UInt64(Int64(StringPtr) + PropTypeInfo.StrLengthOffset),
         SizeOf(Int32), @HeaderBuf) then
      Exit;
    Len := PInt32(@HeaderBuf)^;
    if (Len < 0) or (Len > 65536) then
      Exit;
    SetLength(DataBuf, Len);
    if Len > 0 then
      if not ProcessController.ReadMemory(StringPtr, Len, @DataBuf[0]) then
        Exit;
    SetLength(Result, Len);
    for I := 0 to Len - 1 do
      Result[I] := DataBuf[I];
    Result := '''' + Result + '''';
  end
  else
  begin
    { Ordinal return in RAX — format based on type }
    if (PropTypeInfo.Category = tcPrimitive) then
    begin
      if PropTypeInfo.SubKind = Ord(skBoolean) then
      begin
        if (RetVal and $FF) <> 0 then Result := 'True'
        else Result := 'False';
      end
      else if PropTypeInfo.IsSigned then
      begin
        case PropTypeInfo.Size of
          1: IntVal := Int8(RetVal and $FF);
          2: IntVal := Int16(RetVal and $FFFF);
          4: IntVal := Int32(RetVal and $FFFFFFFF);
        else
          IntVal := Int64(RetVal);
        end;
        Result := IntToStr(IntVal);
      end
      else
      begin
        case PropTypeInfo.Size of
          1: Result := IntToStr(RetVal and $FF);
          2: Result := IntToStr(RetVal and $FFFF);
          4: Result := IntToStr(RetVal and $FFFFFFFF);
        else
          Result := IntToStr(RetVal);
        end;
      end;
    end
    else if PropTypeInfo.Category = tcEnum then
    begin
      for I := 0 to High(PropTypeInfo.EnumMembers) do
        if PropTypeInfo.EnumMembers[I].Value = Int64(RetVal) then
        begin
          Result := PropTypeInfo.EnumMembers[I].Name + ' (' + IntToStr(RetVal) + ')';
          Exit;
        end;
      Result := IntToStr(RetVal);
    end
    else
      Result := IntToStr(RetVal);
  end;
end;

{ TClassEvaluator }

function TClassEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcClass);
end;

function TClassEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  InstancePtr: UInt64;
  I: Int;
  FieldInfo: TVariableInfo;
  FieldValue: TVariableValue;
  FieldOutput: String;
  Prop: TDebuggerProperty;
  Props: TClassPropertyArray;
  PtrSize: Byte;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  if TypeInfo.ClassInfo = nil then
  begin
    Result.Value := '<error: no class info>';
    Exit;
  end;

  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  if not ReadPointerValue(ProcessController, VarInfo.Address, PtrSize, InstancePtr) then
  begin
    Result.Value := '<error: failed to read instance pointer>';
    Exit;
  end;

  // Check for nil instance
  if InstancePtr = 0 then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;

  // Build field output — class vars first (absolute address, no instance needed)
  FieldOutput := '';
  for I := 0 to High(TypeInfo.ClassInfo^.ClassVars) do
  begin
    FieldInfo := EmptyVariableInfo();
    FieldInfo.Name    := TypeInfo.ClassInfo^.ClassVars[I].Name;
    FieldInfo.TypeID  := TypeInfo.ClassInfo^.ClassVars[I].TypeID;
    FieldInfo.Address := TypeInfo.ClassInfo^.ClassVars[I].Address;
    if FieldOutput <> '' then FieldOutput := FieldOutput + ', ';
    if FieldInfo.TypeID <> 0 then
    begin
      FieldValue := TypeSystem.EvaluateVariableInfo(FieldInfo);
      FieldOutput := FieldOutput + '[class] ' + FieldInfo.Name + ': ' + FieldValue.Value;
    end
    else
      FieldOutput := FieldOutput + '[class] ' + FieldInfo.Name + ': <untyped>';
  end;

  // Class consts (embedded values, no memory read needed)
  for I := 0 to High(TypeInfo.ClassInfo^.ClassConsts) do
  begin
    if FieldOutput <> '' then FieldOutput := FieldOutput + ', ';
    FieldOutput := FieldOutput + '[class const] ' +
                   TypeInfo.ClassInfo^.ClassConsts[I].Name + ': ' +
                   FormatClassConst(TypeInfo.ClassInfo^.ClassConsts[I]);
  end;

  // Instance fields
  for I := 0 to High(TypeInfo.ClassInfo^.Fields) do
  begin
    FieldInfo := EmptyVariableInfo();
    FieldInfo.Name := TypeInfo.ClassInfo^.Fields[I].Name;
    FieldInfo.TypeID := TypeInfo.ClassInfo^.Fields[I].TypeID;
    FieldInfo.Address := InstancePtr + TypeInfo.ClassInfo^.Fields[I].Offset;

    if FieldOutput <> '' then FieldOutput := FieldOutput + ', ';

    // Only evaluate if TypeID is known (not 0)
    if FieldInfo.TypeID <> 0 then
    begin
      // Recursive evaluation
      FieldValue := TypeSystem.EvaluateVariableInfo(FieldInfo);
      FieldOutput := FieldOutput + FieldInfo.Name + ': ' + FieldValue.Value;
    end
    else
    begin
      // TypeID not resolved yet, skip detailed evaluation
      FieldOutput := FieldOutput + FieldInfo.Name + ': <untyped>';
    end;
  end;

  // Properties of the class and its ancestors
  Props := TypeSystem.CollectClassProperties(TypeInfo);

  // Append field-backed properties (readable without calling a method)
  for I := 0 to High(Props) do
  begin
    Prop := Props[I].Prop;
    if Prop.ReadKind = pakField then
    begin
      FieldInfo.Name := Prop.Name;
      FieldInfo.TypeID := Prop.TypeID;
      FieldInfo.Address := InstancePtr + Prop.ReadOffset;
      FieldInfo.LocationExpr := 0;
      FieldInfo.LocationData := 0;
      if FieldOutput <> '' then FieldOutput := FieldOutput + ', ';
      FieldValue := TypeSystem.EvaluateVariableInfo(FieldInfo);
      FieldOutput := FieldOutput + Prop.Name + ': ' + FieldValue.Value;
    end;
  end;

  // List method-backed properties without calling (to avoid side effects).
  // Use "print Obj.PropName" to explicitly evaluate via call injection.
  for I := 0 to High(Props) do
  begin
    Prop := Props[I].Prop;
    if Prop.ReadKind = pakMethod then
    begin
      if FieldOutput <> '' then FieldOutput := FieldOutput + ', ';
      if Prop.ReadMethodName <> '' then
        FieldOutput := FieldOutput + Prop.Name + ': <getter: ' +
          TypeSystem.GetterDisplayName(Props[I], InstancePtr) + '>'
      else
        FieldOutput := FieldOutput + Prop.Name + ': <getter>';
    end;
  end;

  Result.Value := TypeInfo.Name + '(@$' + IntToHex(InstancePtr, 16) +
                  ') { ' + FieldOutput + ' }';
  Result.IsValid := True;
end;

{ TStaticArrayEvaluator }

function TStaticArrayEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcArray) and not TypeInfo.IsDynamic;
end;

function TStaticArrayEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  I, ElementCount, MaxElements: Int;
  ElementSize: UInt32;
  ElementTypeInfo: TTypeInfo;
  ElementVarInfo: TVariableInfo;
  ElementValue: TVariableValue;
  ElementOutput: String;
  BoundsStr: String;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  { Get element type information }
  if not TypeSystem.FDebugInfoReader.FindType(TypeInfo.ElementTypeID, ElementTypeInfo) then
  begin
    Result.Value := '<error: element type not found>';
    Exit;
  end;

  { Calculate number of elements from bounds }
  if (Length(TypeInfo.Bounds) = 0) or (TypeInfo.Dimensions = 0) then
  begin
    Result.Value := '<error: no array bounds>';
    Exit;
  end;

  ElementCount := Int(TypeInfo.Bounds[0].UpperBound - TypeInfo.Bounds[0].LowerBound + 1);
  if ElementCount < 0 then ElementCount := 0;

  { Limit to first 10 elements for display }
  MaxElements := ElementCount;
  if MaxElements > 10 then
    MaxElements := 10;

  { Build bounds string }
  BoundsStr := '[' + IntToStr(TypeInfo.Bounds[0].LowerBound) + '..' +
               IntToStr(TypeInfo.Bounds[0].UpperBound) + ']';

  { Element stride: a static-array element (nested array) reports Size=0, so
    compute its true storage size from bounds × element. }
  ElementSize := TypeSystem.TypeStorageSize(ElementTypeInfo);
  if ElementSize = 0 then ElementSize := 1;

  { Read and format elements }
  ElementOutput := '';
  for I := 0 to MaxElements - 1 do
  begin
    ElementVarInfo.Name := 'Element' + IntToStr(I);
    ElementVarInfo.TypeID := TypeInfo.ElementTypeID;
    ElementVarInfo.Address := VarInfo.Address + UInt64(I * ElementSize);
    ElementVarInfo.LocationExpr := 0;
    ElementVarInfo.LocationData := 0;

    if I > 0 then ElementOutput := ElementOutput + ', ';

    ElementValue := TypeSystem.EvaluateVariableInfo(ElementVarInfo);
    ElementOutput := ElementOutput + ElementValue.Value;
  end;

  if ElementCount > MaxElements then
    ElementOutput := ElementOutput + ', ...';

  Result.Value := 'array' + BoundsStr + ' of ' + ElementTypeInfo.Name +
                  ' = [' + ElementOutput + ']';
  Result.IsValid := True;
end;

{ TDynamicArrayEvaluator }

function TDynamicArrayEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcArray) and TypeInfo.IsDynamic
            and not TypeInfo.IsOpenArray;
end;

function TDynamicArrayEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  PointerBuf: array[0..7] of Byte;
  HighBuf: array[0..7] of Byte;
  ArrayPtr: UInt64;
  ArrayLength: Int32;
  PtrSize: Byte;
  I, MaxElements: Int;
  ElementSize: UInt32;
  ElementTypeInfo: TTypeInfo;
  ElementVarInfo: TVariableInfo;
  ElementValue: TVariableValue;
  ElementOutput: String;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  { Get pointer/SizeInt size from debug info (4 for 32-bit, 8 for 64-bit) }
  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8; { Default to 64-bit }

  { Read pointer to array data }
  FillByte(PointerBuf, SizeOf(PointerBuf), 0);
  if not ProcessController.ReadMemory(VarInfo.Address, PtrSize, @PointerBuf) then
  begin
    Result.Value := '<error: failed to read array pointer>';
    Exit;
  end;

  if PtrSize = 4 then
    ArrayPtr := PUInt32(@PointerBuf)^
  else
    ArrayPtr := PUInt64(@PointerBuf)^;

  { Nil array }
  if ArrayPtr = 0 then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;

  { Read the element count.  Layout depends on the producer (header
    flags — see the OPDF specification):
    OPDF_FLAG_LEN64          → length is the Int64 at ArrayPtr - 8.
    OPDF_FLAG_DYNARRAY_LEN32 → [refcount: Int32][length: Int32] header;
                               length is the Int32 at ArrayPtr - 4.
    neither                  → FPC convention; high index (Length - 1)
                               as SizeInt at ArrayPtr - PtrSize. }
  FillByte(HighBuf, SizeOf(HighBuf), 0);
  if TypeSystem.FDebugInfoReader.DynArrayLen64() then
  begin
    if not ProcessController.ReadMemory(ArrayPtr - 8, 8, @HighBuf) then
    begin
      Result.Value := '<error: failed to read array length>';
      Exit;
    end;
    ArrayLength := Int32(PInt64(@HighBuf)^);
  end
  else if TypeSystem.FDebugInfoReader.DynArrayLen32() then
  begin
    if not ProcessController.ReadMemory(ArrayPtr - 4, 4, @HighBuf) then
    begin
      Result.Value := '<error: failed to read array length>';
      Exit;
    end;
    ArrayLength := PInt32(@HighBuf)^;
  end
  else
  begin
    if not ProcessController.ReadMemory(ArrayPtr - PtrSize, PtrSize, @HighBuf) then
    begin
      Result.Value := '<error: failed to read array length>';
      Exit;
    end;
    if PtrSize = 4 then
      ArrayLength := PInt32(@HighBuf)^ + 1
    else
      ArrayLength := Int32(PInt64(@HighBuf)^ + 1);
  end;
  if ArrayLength < 0 then ArrayLength := 0;

  { Get element type information }
  if not TypeSystem.FDebugInfoReader.FindType(TypeInfo.ElementTypeID, ElementTypeInfo) then
  begin
    Result.Value := '<error: element type not found>';
    Exit;
  end;

  ElementSize := ElementTypeInfo.Size;
  if ElementSize = 0 then ElementSize := 1;

  { Limit to first 10 elements for display }
  MaxElements := 10;
  if ArrayLength < MaxElements then
    MaxElements := ArrayLength;

  { Read and format elements }
  ElementOutput := '';
  for I := 0 to MaxElements - 1 do
  begin
    ElementVarInfo.Name := 'Element' + IntToStr(I);
    ElementVarInfo.TypeID := TypeInfo.ElementTypeID;
    ElementVarInfo.Address := ArrayPtr + UInt64((I * ElementSize));
    ElementVarInfo.LocationExpr := 0;
    ElementVarInfo.LocationData := 0;

    if I > 0 then ElementOutput := ElementOutput + ', ';

    ElementValue := TypeSystem.EvaluateVariableInfo(ElementVarInfo);
    ElementOutput := ElementOutput + ElementValue.Value;
  end;

  if ArrayLength > MaxElements then
    ElementOutput := ElementOutput + ', ...';

  Result.Value := 'array of ' + ElementTypeInfo.Name + ' (Length=' +
                  IntToStr(ArrayLength) + ') = [' + ElementOutput + ']';
  Result.IsValid := True;
end;

{ TOpenArrayEvaluator }

function TOpenArrayEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcArray) and TypeInfo.IsOpenArray;
end;

function TOpenArrayEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  PointerBuf: array[0..7] of Byte;
  HighBuf: array[0..7] of Byte;
  ArrayPtr: UInt64;
  ArrayLength: Int32;
  PtrSize: Byte;
  I, MaxElements: Int;
  ElementSize: UInt32;
  ElementTypeInfo: TTypeInfo;
  ElementVarInfo: TVariableInfo;
  ElementValue: TVariableValue;
  ElementOutput: String;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  { Open-array: the data slot (VarInfo.Address) holds the data pointer.
    There is NO heap header — the element count is High+1, read from the
    companion '_high' slot at VarInfo.CompanionAddr. }
  FillByte(PointerBuf, SizeOf(PointerBuf), 0);
  if not ProcessController.ReadMemory(VarInfo.Address, PtrSize, @PointerBuf) then
  begin
    Result.Value := '<error: failed to read open-array pointer>';
    Exit;
  end;
  if PtrSize = 4 then
    ArrayPtr := PUInt32(@PointerBuf)^
  else
    ArrayPtr := PUInt64(@PointerBuf)^;

  if ArrayPtr = 0 then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;

  { High index from the companion slot. }
  FillByte(HighBuf, SizeOf(HighBuf), 0);
  if (VarInfo.CompanionAddr = 0) or
     (not ProcessController.ReadMemory(VarInfo.CompanionAddr, PtrSize, @HighBuf)) then
  begin
    Result.Value := '<error: failed to read open-array length>';
    Exit;
  end;
  if PtrSize = 4 then
    ArrayLength := PInt32(@HighBuf)^ + 1
  else
    ArrayLength := Int32(PInt64(@HighBuf)^ + 1);
  if ArrayLength < 0 then ArrayLength := 0;

  if not TypeSystem.FDebugInfoReader.FindType(TypeInfo.ElementTypeID, ElementTypeInfo) then
  begin
    Result.Value := '<error: element type not found>';
    Exit;
  end;

  ElementSize := ElementTypeInfo.Size;
  if ElementSize = 0 then ElementSize := 1;

  MaxElements := 10;
  if ArrayLength < MaxElements then
    MaxElements := ArrayLength;

  ElementOutput := '';
  for I := 0 to MaxElements - 1 do
  begin
    ElementVarInfo.Name := 'Element' + IntToStr(I);
    ElementVarInfo.TypeID := TypeInfo.ElementTypeID;
    ElementVarInfo.Address := ArrayPtr + UInt64((I * ElementSize));
    ElementVarInfo.LocationExpr := 0;
    ElementVarInfo.LocationData := 0;

    if I > 0 then ElementOutput := ElementOutput + ', ';
    ElementValue := TypeSystem.EvaluateVariableInfo(ElementVarInfo);
    ElementOutput := ElementOutput + ElementValue.Value;
  end;

  if ArrayLength > MaxElements then
    ElementOutput := ElementOutput + ', ...';

  Result.Value := 'array of ' + ElementTypeInfo.Name + ' (Length=' +
                  IntToStr(ArrayLength) + ') = [' + ElementOutput + ']';
  Result.IsValid := True;
end;

{ TFloatEvaluator }

function TFloatEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcFloat);
end;

function TFloatEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  Buffer: array[0..9] of Byte;
  SingleVal: Float32;
  DoubleVal: Float64;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  FillByte(Buffer, SizeOf(Buffer), 0);
  if not ProcessController.ReadMemory(VarInfo.Address, TypeInfo.Size, @Buffer) then
  begin
    Result.Value := '<error: failed to read memory>';
    Exit;
  end;

  case TypeInfo.Size of
    4: begin  { Single }
         SingleVal := PFloat32(@Buffer)^;
         Result.Value := FloatToStrF(SingleVal, ffGeneral, 7, 0);
       end;
    8: begin  { Double, Currency, Comp }
         DoubleVal := PFloat64(@Buffer)^;
         Result.Value := FloatToStrF(DoubleVal, ffGeneral, 15, 0);
       end;
    10: begin { Extended }
          { Extended is 10 bytes on x86, read as Double approximation }
          DoubleVal := PFloat64(@Buffer)^;
          Result.Value := FloatToStrF(DoubleVal, ffGeneral, 18, 0);
        end;
  else
    Result.Value := '<error: unsupported float size>';
    Exit;
  end;

  Result.IsValid := True;
end;

{ TPointerEvaluator }

function TPointerEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcPointer);
end;

function TPointerEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  PtrValue: UInt64;
  TargetTypeInfo: TTypeInfo;
  TargetVarInfo: TVariableInfo;
  TargetValue: TVariableValue;
  PtrSize: Byte;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  if not ReadPointerValue(ProcessController, VarInfo.Address, PtrSize, PtrValue) then
  begin
    Result.Value := '<error: failed to read pointer>';
    Exit;
  end;

  { Nil pointer }
  if PtrValue = 0 then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;

  { Try to dereference and show target value }
  if (TypeInfo.PointerTo <> 0) and
     TypeSystem.FDebugInfoReader.FindType(TypeInfo.PointerTo, TargetTypeInfo) then
  begin
    TargetVarInfo.Name := VarInfo.Name + '^';
    TargetVarInfo.TypeID := TypeInfo.PointerTo;
    TargetVarInfo.Address := PtrValue;
    TargetVarInfo.LocationExpr := 0;
    TargetVarInfo.LocationData := 0;

    TargetValue := TypeSystem.EvaluateVariableInfo(TargetVarInfo);
    if TargetValue.IsValid then
      Result.Value := '^' + TargetValue.Value + ' (@$' + IntToHex(PtrValue, 16) + ')'
    else
    begin
      Result.Value := '<error: unreadable memory at @$' + IntToHex(PtrValue, 16) + '>';
      Exit;
    end;
  end
  else
    Result.Value := '@$' + IntToHex(PtrValue, 16);

  Result.IsValid := True;
end;

{ TRecordEvaluator }

function TRecordEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcRecord);
end;

function TRecordEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  I: Int;
  FieldInfo: TVariableInfo;
  FieldValue: TVariableValue;
  FieldOutput: String;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  if TypeInfo.RecordInfo = nil then
  begin
    Result.Value := '<error: no record info>';
    Exit;
  end;

  { Build field output }
  FieldOutput := '';
  for I := 0 to High(TypeInfo.RecordInfo^.Fields) do
  begin
    FieldInfo.Name := TypeInfo.RecordInfo^.Fields[I].Name;
    FieldInfo.TypeID := TypeInfo.RecordInfo^.Fields[I].TypeID;
    FieldInfo.Address := VarInfo.Address + TypeInfo.RecordInfo^.Fields[I].Offset;
    FieldInfo.LocationExpr := 0;
    FieldInfo.LocationData := 0;

    if I > 0 then FieldOutput := FieldOutput + ', ';

    if FieldInfo.TypeID <> 0 then
    begin
      FieldValue := TypeSystem.EvaluateVariableInfo(FieldInfo);
      FieldOutput := FieldOutput + FieldInfo.Name + ': ' + FieldValue.Value;
    end
    else
      FieldOutput := FieldOutput + FieldInfo.Name + ': <untyped>';
  end;

  Result.Value := TypeInfo.Name + ' { ' + FieldOutput + ' }';
  Result.IsValid := True;
end;

{ TEnumEvaluator }

function TEnumEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcEnum);
end;

function TEnumEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  Buffer: array[0..7] of Byte;
  OrdValue: Int64;
  I: Int;
  MemberName: String;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  { Read ordinal value }
  FillByte(Buffer, SizeOf(Buffer), 0);
  if not ProcessController.ReadMemory(VarInfo.Address, TypeInfo.Size, @Buffer) then
  begin
    Result.Value := '<error: failed to read memory>';
    Exit;
  end;

  { Extract value based on size }
  case TypeInfo.Size of
    1: OrdValue := Byte(Buffer[0]);
    2: OrdValue := UInt16(PUInt16(@Buffer)^);
    4: OrdValue := UInt32(PUInt32(@Buffer)^);
  else
    OrdValue := Byte(Buffer[0]);
  end;

  { Find matching member name }
  MemberName := '';
  for I := 0 to High(TypeInfo.EnumMembers) do
  begin
    if TypeInfo.EnumMembers[I].Value = OrdValue then
    begin
      MemberName := TypeInfo.EnumMembers[I].Name;
      Break;
    end;
  end;

  if MemberName <> '' then
    Result.Value := MemberName + ' (' + IntToStr(OrdValue) + ')'
  else
    Result.Value := IntToStr(OrdValue);

  Result.IsValid := True;
end;

{ TSetEvaluator }

function TSetEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcSet);
end;

function TSetEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  { Sets are packed into a small machine word (1/2/4/8 bytes) or, for a wider
    element range, a flat byte-array bitmap of up to 32 bytes ("big set").
    FPC uses 1/2/4 or 32; Blaise uses 4/8 or the minimal ceil(N/8)-rounded
    byte count (e.g. 16 for an 80-member enum).  The buffer is sized from
    TypeInfo.Size (the recSet SizeInBytes), so both producers are handled. }
  Buffer: array of Byte;
  BaseTypeInfo: TTypeInfo;
  HasBaseEnum: Boolean;
  BitNum: Int;
  OrdValue: Int64;
  I: Int;
  MemberName: String;
  Members: String;
  ByteIdx: Int;
  BitIdx: Int;
  First: Boolean;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  if TypeInfo.Size = 0 then
  begin
    Result.Value := '[]';
    Result.IsValid := True;
    Exit;
  end;

  SetLength(Buffer, TypeInfo.Size);
  FillByte(Buffer[0], TypeInfo.Size, 0);
  if not ProcessController.ReadMemory(VarInfo.Address, TypeInfo.Size, @Buffer[0]) then
  begin
    Result.Value := '<error: failed to read memory>';
    Exit;
  end;

  { Look up base enum type for member names }
  HasBaseEnum := (TypeInfo.ElementTypeID <> 0) and
    TypeSystem.FDebugInfoReader.FindType(TypeInfo.ElementTypeID, BaseTypeInfo) and
    (Length(BaseTypeInfo.EnumMembers) > 0);

  Members := '';
  First := True;
  for BitNum := 0 to Int(TypeInfo.Size) * 8 - 1 do
  begin
    ByteIdx := BitNum div 8;
    BitIdx  := BitNum mod 8;
    if (Buffer[ByteIdx] and (1 shl BitIdx)) <> 0 then
    begin
      { Small sets (a single 1/2/4/8-byte word) are shifted so bit 0 =
        LowerBound; big sets (a byte-array bitmap, any size > 8 bytes) store
        the raw ordinal as the bit index with bits below LowerBound unused.
        The threshold is "> 8 bytes", not "= 32": a Blaise jumbo set emits the
        minimal ceil(N/8)-rounded byte count (e.g. 16 for an 80-member enum),
        so big sets are not always exactly 32 bytes. }
      if TypeInfo.Size > 8 then
        OrdValue := BitNum
      else
        OrdValue := TypeInfo.SetLowerBound + BitNum;
      MemberName := '';

      if HasBaseEnum then
        for I := 0 to High(BaseTypeInfo.EnumMembers) do
          if BaseTypeInfo.EnumMembers[I].Value = OrdValue then
          begin
            MemberName := BaseTypeInfo.EnumMembers[I].Name;
            Break;
          end;

      if not First then
        Members := Members + ', ';
      if MemberName <> '' then
        Members := Members + MemberName
      else
        Members := Members + IntToStr(OrdValue);
      First := False;
    end;
  end;

  Result.Value := '[' + Members + ']';
  Result.IsValid := True;
end;

{ TInterfaceEvaluator }

function TInterfaceEvaluator.CanHandle(const TypeInfo: TTypeInfo): Boolean;
begin
  Result := (TypeInfo.Category = tcInterface);
end;

function TInterfaceEvaluator.Evaluate(const VarInfo: TVariableInfo;
  const TypeInfo: TTypeInfo; ProcessController: IProcessController;
  TypeSystem: TTypeSystem): TVariableValue;
var
  PtrValue: UInt64;
  PtrSize: Byte;
begin
  Result.Name := TFPCDemangler.Demangle(VarInfo.Name);
  Result.TypeName := TypeInfo.Name;
  Result.Address := VarInfo.Address;
  Result.IsValid := False;

  PtrSize := TypeSystem.FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  if not ReadPointerValue(ProcessController, VarInfo.Address, PtrSize, PtrValue) then
  begin
    Result.Value := '<error: failed to read interface pointer>';
    Exit;
  end;

  if PtrValue = 0 then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;

  Result.Value := TypeInfo.Name + '($' + IntToHex(PtrValue, 16) + ')';
  Result.IsValid := True;
end;

{ TTypeSystem }

constructor TTypeSystem.Create(AProcessController: IProcessController;
  ADebugInfoReader: IDebugInfoReader);
begin
  inherited Create();
  FProcessController := AProcessController;
  FDebugInfoReader := ADebugInfoReader;
  FEvaluators := TList<ITypeEvaluator>.Create();
  FEvalDepth := 0;
  FOverrideRBP := 0;
  FOverrideRIP := 0;
end;

function TTypeSystem.TypeStorageSize(const TypeInfo: TTypeInfo): UInt32;
var
  ElemInfo: TTypeInfo;
  Count: Int64;
begin
  { Dynamic / open arrays are pointer-sized in their enclosing storage. }
  if (TypeInfo.Category = tcArray) and TypeInfo.IsDynamic then
  begin
    Result := FDebugInfoReader.GetPointerSize();
    if Result = 0 then Result := 8;
    Exit;
  end;

  { Static array: bounds[0] count × element storage size (recurses for
    nested static arrays, e.g. array[a,b] => array of array). }
  if (TypeInfo.Category = tcArray) and (Length(TypeInfo.Bounds) > 0) then
  begin
    Count := TypeInfo.Bounds[0].UpperBound - TypeInfo.Bounds[0].LowerBound + 1;
    if Count < 0 then Count := 0;
    if FDebugInfoReader.FindType(TypeInfo.ElementTypeID, ElemInfo) then
      Result := UInt32(Count) * TypeStorageSize(ElemInfo)
    else
      Result := 0;
    Exit;
  end;

  { Scalars, records, etc. carry a fixed size. }
  Result := TypeInfo.Size;
end;

function TTypeSystem.GetEffectiveRBP: UInt64;
begin
  if FOverrideRBP <> 0 then
    Result := FOverrideRBP
  else
  begin
    Result := FProcessController.GetLastBreakpointRBP();
    if Result = 0 then
      Result := FProcessController.GetFrameBasePointer();
  end;
end;

function TTypeSystem.GetEffectiveRIP: UInt64;
begin
  if FOverrideRIP <> 0 then
    Result := FOverrideRIP
  else
  begin
    Result := FProcessController.GetLastBreakpointAddress();
    if Result = 0 then
      Result := FProcessController.GetCurrentAddress();
  end;
end;

destructor TTypeSystem.Destroy;
begin
  FEvaluators.Free();
  inherited Destroy();
end;

procedure TTypeSystem.RegisterEvaluator(Evaluator: ITypeEvaluator);
begin
  FEvaluators.Add(Evaluator);
end;

procedure TTypeSystem.ReleaseInjectedTransient(Category: TTypeCategory;
  Ptr: UInt64);
var
  Kind: TRuntimeHelperKind;
  HelperAddr: UInt64;
  Dummy: UInt64;
begin
  case Category of
    tcUtf8String: Kind := rhkStringRelease;
    tcArray:      Kind := rhkDynArrayRelease;
  else
    Exit;  { not a managed direct-ptr category }
  end;

  if not FDebugInfoReader.FindRuntimeHelper(Kind, HelperAddr) then
    Exit;  { older binary without the helper table — leave the transient }
  if HelperAddr = 0 then
    Exit;

  { release(Ptr): the routine takes its single pointer argument in %rdi, which
    is exactly where InjectCall puts SelfPtr.  Void return (ManagedReturn=False). }
  FProcessController.InjectCall(HelperAddr, Ptr, False, Dummy);
end;

const
  { Inheritance depth beyond which a parent chain is taken to be corrupt. }
  MAX_CLASS_DEPTH = 64;
  { VMT words searched for a virtual getter's slot.  An FPC VMT ends with a
    nil word, but a Blaise vtable has no terminator, so the search is
    bounded; the first match is in the declaring class's own table. }
  MAX_VMT_SCAN = 1024;
  VMT_SCAN_CHUNK = 64;

{ The method part of a routine name: what follows the last '.' or '_'
  (TFoo_GetY, TFoo.GetY and GetY all give GetY). }
function MethodPartOf(const AName: String): String;
var
  I: Int;
  C: String;
begin
  Result := AName;
  for I := Length(AName) - 1 downto 0 do
  begin
    C := Copy(AName, I, 1);
    if (C = '.') or (C = '_') then
    begin
      Result := Copy(AName, I + 1, Length(AName));
      Exit;
    end;
  end;
end;

function TTypeSystem.CollectClassProperties(const ClassTypeInfo: TTypeInfo): TClassPropertyArray;
var
  Chain: array of TTypeInfo;
  Current, Parent: TTypeInfo;
  Depth, C, I, J, N: Int;
  Prop: TDebuggerProperty;
  Found: Boolean;
begin
  SetLength(Result, 0);
  SetLength(Chain, 0);

  { Gather the class and its ancestors, leaf first }
  Current := ClassTypeInfo;
  Depth := 0;
  while (Current.Category = tcClass) and (Current.ClassInfo <> nil) and
        (Depth < MAX_CLASS_DEPTH) do
  begin
    SetLength(Chain, Length(Chain) + 1);
    Chain[High(Chain)] := Current;
    Inc(Depth);
    if (Current.ClassInfo^.ParentTypeID = 0) or
       not FDebugInfoReader.FindType(Current.ClassInfo^.ParentTypeID, Parent) then
      Break;
    Current := Parent;
  end;

  { Root first, so ancestors' properties come first; a redeclaration
    replaces its ancestor's entry in place }
  for C := High(Chain) downto 0 do
  begin
    for I := 0 to High(Chain[C].ClassInfo^.Properties) do
    begin
      Prop := Chain[C].ClassInfo^.Properties[I];
      Found := False;
      for J := 0 to High(Result) do
        if CompareText(Result[J].Prop.Name, Prop.Name) = 0 then
        begin
          Result[J].Prop := Prop;
          Result[J].DeclaringVMT := Chain[C].ClassInfo^.VMTAddress;
          Found := True;
          Break;
        end;
      if not Found then
      begin
        N := Length(Result);
        SetLength(Result, N + 1);
        Result[N].Prop := Prop;
        Result[N].DeclaringVMT := Chain[C].ClassInfo^.VMTAddress;
      end;
    end;
  end;
end;

function TTypeSystem.ResolveGetter(const Prop: TDebuggerProperty;
  DeclaringVMT, InstancePtr: UInt64; out FuncInfo: TFunctionInfo): Boolean;
var
  PtrSize: Byte;
  InstanceVMT, SlotValue, Target: UInt64;
  Buf: array[0..VMT_SCAN_CHUNK * 8 - 1] of Byte;
  Base, K, Slot: Int;
  Dispatched: TFunctionInfo;
begin
  Result := (Prop.ReadMethodName <> '') and
    FDebugInfoReader.FindFunctionByName(Prop.ReadMethodName, FuncInfo);
  if not Result then
    Exit;
  if (DeclaringVMT = 0) or (InstancePtr = 0) then
    Exit;

  PtrSize := FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;

  { The instance's VMT pointer is its first word }
  if not ReadPointerValue(FProcessController, InstancePtr, PtrSize, InstanceVMT) or
     (InstanceVMT = 0) or (InstanceVMT = DeclaringVMT) then
    Exit;

  { Find the getter's slot in the declaring class's VMT }
  Slot := -1;
  Base := 0;
  while (Slot < 0) and (Base < MAX_VMT_SCAN) do
  begin
    if not FProcessController.ReadMemory(DeclaringVMT + UInt64(Base) * PtrSize,
         VMT_SCAN_CHUNK * PtrSize, @Buf) then
      Break;
    for K := 0 to VMT_SCAN_CHUNK - 1 do
    begin
      if PtrSize = 8 then
        SlotValue := PUInt64(@Buf[K * 8])^
      else
        SlotValue := PUInt32(@Buf[K * 4])^;
      if SlotValue = FuncInfo.LowPC then
      begin
        Slot := Base + K;
        Break;
      end;
    end;
    Base := Base + VMT_SCAN_CHUNK;
  end;
  if Slot < 0 then
    Exit;

  { The same slot of the instance's VMT names the routine it dispatches to.
    Accept it only when it is the entry of a known routine with the same
    method name; otherwise the match was not a VMT slot, so keep the static
    getter. }
  if not ReadPointerValue(FProcessController, InstanceVMT + UInt64(Slot) * PtrSize,
       PtrSize, Target) or (Target = FuncInfo.LowPC) then
    Exit;
  if FDebugInfoReader.FindFunctionByAddress(Target, Dispatched) and
     (Dispatched.LowPC = Target) and
     (CompareText(MethodPartOf(Dispatched.Name), MethodPartOf(FuncInfo.Name)) = 0) then
    FuncInfo := Dispatched;
end;

function TTypeSystem.GetterDisplayName(const Entry: TClassProperty;
  InstancePtr: UInt64): String;
var
  StaticInfo, FuncInfo: TFunctionInfo;
begin
  Result := Entry.Prop.ReadMethodName;
  if (Result <> '') and
     FDebugInfoReader.FindFunctionByName(Result, StaticInfo) and
     ResolveGetter(Entry.Prop, Entry.DeclaringVMT, InstancePtr, FuncInfo) and
     (FuncInfo.LowPC <> StaticInfo.LowPC) then
    Result := FuncInfo.Name;
end;

function TTypeSystem.ResolveClassProperty(const ClassTypeInfo: TTypeInfo;
  InstancePtr: UInt64; const PropName: String): TVariableValue;
var
  CurrentTypeInfo: TTypeInfo;
  ParentTypeInfo: TTypeInfo;
  PropTypeInfo: TTypeInfo;
  I: Int;
  Prop: TDebuggerProperty;
  PropVarInfo: TVariableInfo;
  FuncInfo: TFunctionInfo;
  IsManaged: Boolean;
  RetIsDirectPtr: Boolean;
  RetVal: UInt64;
begin
  Result.IsValid := False;
  Result.Value := '';

  CurrentTypeInfo := ClassTypeInfo;
  { Walk the inheritance chain }
  repeat
    if (CurrentTypeInfo.Category <> tcClass) or (CurrentTypeInfo.ClassInfo = nil) then
      Break;

    { Search properties in this class level }
    for I := 0 to High(CurrentTypeInfo.ClassInfo^.Properties) do
    begin
      Prop := CurrentTypeInfo.ClassInfo^.Properties[I];
      if CompareText(Prop.Name, PropName) = 0 then
      begin
        case Prop.ReadKind of
          pakField:
            begin
              PropVarInfo.Name := Prop.Name;
              PropVarInfo.TypeID := Prop.TypeID;
              PropVarInfo.Address := InstancePtr + Prop.ReadOffset;
              PropVarInfo.LocationExpr := 0;
              PropVarInfo.LocationData := 0;
              Result := EvaluateVariableInfo(PropVarInfo);
            end;
          pakMethod:
            begin
              { Try call injection }
              if ResolveGetter(Prop, CurrentTypeInfo.ClassInfo^.VMTAddress,
                   InstancePtr, FuncInfo) then
              begin
                { Two distinct managed-return ABIs, chosen by category:

                  * FPC AnsiString/UnicodeString return through an implicit
                    result-buffer (sret) pointer in %rsi.  InjectCall must
                    allocate that buffer (ManagedReturn=True) and hands back its
                    address; FormatInjectedReturnValue reads the string pointer
                    FROM the buffer.

                  * Blaise UTF-8 string (tcUtf8String) returns the DATA POINTER
                    directly in %rax — no sret buffer.  Pass ManagedReturn=False
                    (capture %rax) and FormatInjectedReturnValue treats RetVal
                    AS the string pointer.  Forcing the FPC sret path here read
                    back an empty string (the Blaise callee never writes the
                    buffer). }
                IsManaged := False;
                RetIsDirectPtr := False;
                if FDebugInfoReader.FindType(Prop.TypeID, PropTypeInfo) then
                begin
                  IsManaged := PropTypeInfo.Category in
                    [tcAnsiString, tcUtf8String, tcUnicodeString, tcArray];
                  RetIsDirectPtr := PropTypeInfo.Category in
                    [tcUtf8String, tcArray];
                end;
                if FProcessController.InjectCall(FuncInfo.LowPC, InstancePtr,
                     IsManaged and not RetIsDirectPtr, RetVal) then
                begin
                  Result.IsValid := True;
                  Result.Value := FormatInjectedReturnValue(RetVal, Prop.TypeID,
                    IsManaged, RetIsDirectPtr, FProcessController, Self);
                  { Release the +1 transient the injected getter allocated.
                    A direct-ptr (Blaise managed) getter returns a freshly
                    retained string/dynarray in %rax that the debuggee never
                    releases — without this it survives to the leak report,
                    a leak the program itself never incurred.  The release
                    routine's address comes from the OPDF recRuntimeHelper
                    table; on older binaries that lack it the call is skipped
                    (the transient leaks, as before, but display is correct). }
                  if RetIsDirectPtr and (RetVal <> 0) then
                    ReleaseInjectedTransient(PropTypeInfo.Category, RetVal);
                end
                else
                begin
                  Result.IsValid := True;
                  Result.Value := '<method getter — call injection failed>';
                end;
              end
              else
              begin
                Result.IsValid := True;
                Result.Value := '<method getter — cannot evaluate without calling>';
              end;
            end;
          pakNone:
            begin
              Result.IsValid := True;
              Result.Value := '<write-only property>';
            end;
        end;
        Exit;
      end;
    end;

    { Move up to parent class }
    if (CurrentTypeInfo.ClassInfo^.ParentTypeID = 0) or
       not FDebugInfoReader.FindType(CurrentTypeInfo.ClassInfo^.ParentTypeID, ParentTypeInfo) then
      Break;
    CurrentTypeInfo := ParentTypeInfo;
  until False;
end;

function TTypeSystem.ResolveFieldAccess(const BaseName, FieldPath: String): TVariableValue;
var
  WeakNil: Boolean;
  VarInfo: TVariableInfo;
  TypeInfo: TTypeInfo;
  RIP: UInt64;
  InstancePtr: UInt64;
  I: Int;
  FieldName, RemainingPath: String;
  DotPos: Int;
  Fields: TDebuggerFieldArray;
  FieldVarInfo: TVariableInfo;
  Found: Boolean;
  PtrSize: Byte;
begin
  Result.Name := BaseName + '.' + FieldPath;
  Result.IsValid := False;

  { Find the base variable }
  RIP := FProcessController.GetLastBreakpointAddress();
  if RIP = 0 then
    RIP := FProcessController.GetCurrentAddress();

  Found := False;
  if RIP <> 0 then
  begin
    if FDebugInfoReader.FindVariableWithScope(BaseName, RIP, VarInfo) or
       FDebugInfoReader.FindVariable(BaseName, VarInfo) then
      Found := True;
  end
  else if FDebugInfoReader.FindVariable(BaseName, VarInfo) then
    Found := True;

  if not Found then
  begin
    { BaseName is not a variable — try it as a class type name for static var/const access }
    if FDebugInfoReader.FindTypeByName(BaseName, TypeInfo) and
       (TypeInfo.Category = tcClass) and Assigned(TypeInfo.ClassInfo) then
    begin
      { Search class variables }
      for I := 0 to High(TypeInfo.ClassInfo^.ClassVars) do
        if CompareText(TypeInfo.ClassInfo^.ClassVars[I].Name, FieldPath) = 0 then
        begin
          FieldVarInfo := EmptyVariableInfo();
          FieldVarInfo.Name    := TypeInfo.ClassInfo^.ClassVars[I].Name;
          FieldVarInfo.TypeID  := TypeInfo.ClassInfo^.ClassVars[I].TypeID;
          FieldVarInfo.Address := TypeInfo.ClassInfo^.ClassVars[I].Address;
          Result := EvaluateVariableInfo(FieldVarInfo);
          Result.Name := BaseName + '.' + FieldPath;
          Exit;
        end;
      { Search class constants }
      for I := 0 to High(TypeInfo.ClassInfo^.ClassConsts) do
        if CompareText(TypeInfo.ClassInfo^.ClassConsts[I].Name, FieldPath) = 0 then
        begin
          Result.Name    := BaseName + '.' + FieldPath;
          Result.Value   := FormatClassConst(TypeInfo.ClassInfo^.ClassConsts[I]);
          Result.TypeName := '<class const>';
          Result.Address  := 0;
          Result.IsValid  := True;
          Exit;
        end;
    end;
    Result.Value := '<error: variable not found>';
    Exit;
  end;

  if VarInfo.LocationExpr = 1 then
  begin
    RIP := GetEffectiveRIP();
    InstancePtr := GetEffectiveRBP();
    if InstancePtr <> 0 then
      VarInfo.Address := InstancePtr + VarInfo.LocationData;
  end
  else if VarInfo.LocationExpr = 2 then
  begin
    InstancePtr := GetEffectiveRBP();
    if InstancePtr <> 0 then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if ReadPointerValue(FProcessController, InstancePtr, PtrSize, InstancePtr) then
        VarInfo.Address := InstancePtr + VarInfo.LocationData;
    end;
  end
  else if VarInfo.LocationExpr = 3 then
  begin
    { RBP-relative indirect: the frame slot holds the ADDRESS of the value
      (var/out parameters, by-reference aggregates, captured outer locals). }
    InstancePtr := GetEffectiveRBP();
    if InstancePtr <> 0 then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if ReadPointerValue(FProcessController,
           InstancePtr + UInt64(Int64(VarInfo.LocationData)), PtrSize, InstancePtr) then
        VarInfo.Address := InstancePtr;
    end;
  end
  else if VarInfo.LocationExpr = 4 then
  begin
    InstancePtr := FProcessController.GetTLSBase();
    if InstancePtr <> 0 then
      VarInfo.Address := InstancePtr + UInt64(Int64(VarInfo.LocationData));
  end;

  { Get type info for the base variable }
  if not FDebugInfoReader.FindType(VarInfo.TypeID, TypeInfo) then
  begin
    Result.Value := '<error: type not found>';
    Exit;
  end;

  { Iteratively resolve field chain: Obj.Field1.Field2.Field3 }
  RemainingPath := FieldPath;
  while True do
  begin
    DotPos := Pos('.', RemainingPath);
    if DotPos >= 0 then
    begin
      FieldName := Copy(RemainingPath, 0, DotPos);
      RemainingPath := Copy(RemainingPath, DotPos + 1, Length(RemainingPath));
    end
    else
    begin
      FieldName := RemainingPath;
      RemainingPath := '';
    end;

    { Through a [Weak] slot: its box names the instance }
    if not UnwrapWeak(VarInfo, TypeInfo, WeakNil) then
    begin
      Result.Value := '<error: failed to read weak reference>';
      Exit;
    end;
    if WeakNil then
    begin
      Result.Value := 'nil';
      Result.IsValid := True;
      Exit;
    end;

    if (TypeInfo.Category = tcClass) and (TypeInfo.ClassInfo <> nil) then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if not ReadPointerValue(FProcessController, VarInfo.Address, PtrSize, InstancePtr) then
      begin
        Result.Value := '<error: failed to read instance pointer>';
        Exit;
      end;
      if InstancePtr = 0 then
      begin
        Result.Value := 'nil';
        Result.IsValid := True;
        Exit;
      end;

      Fields := TypeInfo.ClassInfo^.Fields;

      Found := False;
      for I := 0 to High(Fields) do
      begin
        if CompareText(Fields[I].Name, FieldName) = 0 then
        begin
          FieldVarInfo.Name := Fields[I].Name;
          FieldVarInfo.TypeID := Fields[I].TypeID;
          FieldVarInfo.Address := InstancePtr + Fields[I].Offset;
          FieldVarInfo.LocationExpr := 0;
          FieldVarInfo.LocationData := 0;
          Found := True;
          Break;
        end;
      end;

      if not Found then
      begin
        Result := ResolveClassProperty(TypeInfo, InstancePtr, FieldName);
        if Result.IsValid then
          Result.Name := BaseName + '.' + FieldPath
        else
          Result.Value := '<error: field or property "' + FieldName + '" not found>';
        Exit;
      end;
    end
    else if (TypeInfo.Category = tcRecord) and (TypeInfo.RecordInfo <> nil) then
    begin
      Fields := TypeInfo.RecordInfo^.Fields;

      Found := False;
      for I := 0 to High(Fields) do
      begin
        if CompareText(Fields[I].Name, FieldName) = 0 then
        begin
          FieldVarInfo.Name := Fields[I].Name;
          FieldVarInfo.TypeID := Fields[I].TypeID;
          FieldVarInfo.Address := VarInfo.Address + Fields[I].Offset;
          FieldVarInfo.LocationExpr := 0;
          FieldVarInfo.LocationData := 0;
          Found := True;
          Break;
        end;
      end;

      if not Found then
      begin
        Result.Value := '<error: field "' + FieldName + '" not found>';
        Exit;
      end;
    end
    else
    begin
      Result.Value := '<error: type does not support field access>';
      Exit;
    end;

    if RemainingPath = '' then
    begin
      Result := EvaluateVariableInfo(FieldVarInfo);
      Result.Name := BaseName + '.' + FieldPath;
      Exit;
    end;

    if not FDebugInfoReader.FindType(FieldVarInfo.TypeID, TypeInfo) then
    begin
      Result.Value := '<error: type not found for nested access>';
      Exit;
    end;
    VarInfo := FieldVarInfo;
  end;
end;

function TTypeSystem.ResolveFieldAddress(const BaseName, FieldPath: String;
  out FieldInfo: TVariableInfo; out ErrorMsg: String): Boolean;
var
  WeakNil: Boolean;
  VarInfo: TVariableInfo;
  TypeInfo: TTypeInfo;
  RIP: UInt64;
  InstancePtr: UInt64;
  I: Int;
  FieldName, RemainingPath: String;
  DotPos: Int;
  Fields: TDebuggerFieldArray;
  Found: Boolean;
  PtrSize: Byte;
begin
  Result := False;
  ErrorMsg := '';
  FieldInfo := EmptyVariableInfo();

  RIP := FProcessController.GetLastBreakpointAddress();
  if RIP = 0 then
    RIP := FProcessController.GetCurrentAddress();

  Found := False;
  if RIP <> 0 then
  begin
    if FDebugInfoReader.FindVariableWithScope(BaseName, RIP, VarInfo) or
       FDebugInfoReader.FindVariable(BaseName, VarInfo) then
      Found := True;
  end
  else if FDebugInfoReader.FindVariable(BaseName, VarInfo) then
    Found := True;

  if not Found then
  begin
    ErrorMsg := 'Variable not found: ' + BaseName;
    Exit;
  end;

  if VarInfo.LocationExpr = 1 then
  begin
    InstancePtr := GetEffectiveRBP();
    if InstancePtr <> 0 then
      VarInfo.Address := InstancePtr + VarInfo.LocationData;
  end
  else if VarInfo.LocationExpr = 2 then
  begin
    InstancePtr := GetEffectiveRBP();
    if InstancePtr <> 0 then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if ReadPointerValue(FProcessController, InstancePtr, PtrSize, InstancePtr) then
        VarInfo.Address := InstancePtr + VarInfo.LocationData;
    end;
  end
  else if VarInfo.LocationExpr = 3 then
  begin
    InstancePtr := GetEffectiveRBP();
    if InstancePtr <> 0 then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if ReadPointerValue(FProcessController,
           InstancePtr + UInt64(Int64(VarInfo.LocationData)), PtrSize, InstancePtr) then
        VarInfo.Address := InstancePtr;
    end;
  end
  else if VarInfo.LocationExpr = 4 then
  begin
    InstancePtr := FProcessController.GetTLSBase();
    if InstancePtr <> 0 then
      VarInfo.Address := InstancePtr + UInt64(Int64(VarInfo.LocationData));
  end;

  if not FDebugInfoReader.FindType(VarInfo.TypeID, TypeInfo) then
  begin
    ErrorMsg := 'Type not found for: ' + BaseName;
    Exit;
  end;

  RemainingPath := FieldPath;
  while True do
  begin
    DotPos := Pos('.', RemainingPath);
    if DotPos >= 0 then
    begin
      FieldName := Copy(RemainingPath, 0, DotPos);
      RemainingPath := Copy(RemainingPath, DotPos + 1, Length(RemainingPath));
    end
    else
    begin
      FieldName := RemainingPath;
      RemainingPath := '';
    end;

    { Through a [Weak] slot: its box names the instance }
    if not UnwrapWeak(VarInfo, TypeInfo, WeakNil) then
    begin
      ErrorMsg := 'Failed to read weak reference for: ' + BaseName;
      Exit;
    end;
    if WeakNil then
    begin
      ErrorMsg := BaseName + ' is nil';
      Exit;
    end;

    if (TypeInfo.Category = tcClass) and (TypeInfo.ClassInfo <> nil) then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if not ReadPointerValue(FProcessController, VarInfo.Address, PtrSize, InstancePtr) then
      begin
        ErrorMsg := 'Failed to read instance pointer for: ' + BaseName;
        Exit;
      end;
      if InstancePtr = 0 then
      begin
        ErrorMsg := BaseName + ' is nil';
        Exit;
      end;

      Fields := TypeInfo.ClassInfo^.Fields;
      Found := False;
      for I := 0 to High(Fields) do
        if CompareText(Fields[I].Name, FieldName) = 0 then
        begin
          FieldInfo.Name := Fields[I].Name;
          FieldInfo.TypeID := Fields[I].TypeID;
          FieldInfo.Address := InstancePtr + Fields[I].Offset;
          FieldInfo.LocationExpr := 0;
          FieldInfo.LocationData := 0;
          Found := True;
          Break;
        end;

      if not Found then
      begin
        ErrorMsg := 'Field or property "' + FieldName + '" not found';
        Exit;
      end;
    end
    else if (TypeInfo.Category = tcRecord) and (TypeInfo.RecordInfo <> nil) then
    begin
      Fields := TypeInfo.RecordInfo^.Fields;
      Found := False;
      for I := 0 to High(Fields) do
        if CompareText(Fields[I].Name, FieldName) = 0 then
        begin
          FieldInfo.Name := Fields[I].Name;
          FieldInfo.TypeID := Fields[I].TypeID;
          FieldInfo.Address := VarInfo.Address + Fields[I].Offset;
          FieldInfo.LocationExpr := 0;
          FieldInfo.LocationData := 0;
          Found := True;
          Break;
        end;

      if not Found then
      begin
        ErrorMsg := 'Field "' + FieldName + '" not found';
        Exit;
      end;
    end
    else
    begin
      ErrorMsg := 'Type does not support field access';
      Exit;
    end;

    if RemainingPath = '' then
    begin
      Result := True;
      Exit;
    end;

    if not FDebugInfoReader.FindType(FieldInfo.TypeID, TypeInfo) then
    begin
      ErrorMsg := 'Type not found for nested access';
      Exit;
    end;
    VarInfo := FieldInfo;
  end;
end;

function TTypeSystem.ResolveLocation(const VarInfo: TVariableInfo): TVariableInfo;
var
  RBP: UInt64;
  ParentRBP: UInt64;
  PtrSize: Byte;
begin
  Result := VarInfo;
  if (VarInfo.LocationExpr = 1) then { RBP-relative (current frame) }
  begin
    RBP := GetEffectiveRBP();
    if RBP <> 0 then
    begin
      Result.Address := RBP + VarInfo.LocationData;
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] Computed address for ', VarInfo.Name, ': RBP=$',
                IntToHex(RBP, 16), ' + ', VarInfo.LocationData, ' = $',
                IntToHex(Result.Address, 16));
    end;
  end
  else if (VarInfo.LocationExpr = 2) then { Parent frame RBP-relative (nested procedure) }
  begin
    RBP := GetEffectiveRBP();
    if RBP <> 0 then
    begin
      { Follow the saved RBP chain: the saved RBP at [RBP+0] is the caller's RBP }
      PtrSize := FDebugInfoReader.GetPointerSize();
      if ReadPointerValue(FProcessController, RBP, PtrSize, ParentRBP) then
      begin
        Result.Address := ParentRBP + VarInfo.LocationData;
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Computed parent frame address for ', VarInfo.Name,
                  ': ParentRBP=$', IntToHex(ParentRBP, 16), ' + ', VarInfo.LocationData,
                  ' = $', IntToHex(Result.Address, 16));
      end;
    end;
  end
  else if (VarInfo.LocationExpr = 3) then { RBP-relative indirect }
  begin
    { The frame slot holds the ADDRESS of the value: read the pointer at
      RBP+offset and use it as the variable's base.  Emitted for var/out
      parameters, by-reference aggregates and captured outer locals. }
    RBP := GetEffectiveRBP();
    if RBP <> 0 then
    begin
      PtrSize := FDebugInfoReader.GetPointerSize();
      if ReadPointerValue(FProcessController,
           RBP + UInt64(Int64(VarInfo.LocationData)), PtrSize, ParentRBP) then
      begin
        Result.Address := ParentRBP;
        if gVerbose then
          WriteLn(StdErr, '[DEBUG] Computed indirect address for ', VarInfo.Name,
                  ': *(RBP+', VarInfo.LocationData, ') = $',
                  IntToHex(Result.Address, 16));
      end;
    end;
  end
  else if (VarInfo.LocationExpr = 4) then { TLS-relative (thread-local variable) }
  begin
    ParentRBP := FProcessController.GetTLSBase();
    if ParentRBP <> 0 then
    begin
      Result.Address := ParentRBP + UInt64(Int64(VarInfo.LocationData));
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] Computed TLS address for ', VarInfo.Name,
                ': TLSBase=$', IntToHex(ParentRBP, 16), ' + ', VarInfo.LocationData,
                ' = $', IntToHex(Result.Address, 16));
    end;
  end
  else if (VarInfo.LocationExpr = 5) then { open-array parameter }
  begin
    { The data-pointer slot is at RBP+LocationData (resolved like =1).  The
      element count comes from the companion '_high' slot at RBP+CompanionData,
      whose absolute address is stashed for TOpenArrayEvaluator. }
    RBP := GetEffectiveRBP();
    if RBP <> 0 then
    begin
      Result.Address := RBP + VarInfo.LocationData;
      Result.CompanionAddr := RBP + UInt64(Int64(VarInfo.CompanionData));
      if gVerbose then
        WriteLn(StdErr, '[DEBUG] Computed open-array for ', VarInfo.Name,
                ': data=$', IntToHex(Result.Address, 16),
                ' high-slot=$', IntToHex(Result.CompanionAddr, 16));
    end;
  end;

  if Result.LocationExpr <> 5 then
  begin
    Result.LocationExpr := 0;
    Result.LocationData := 0;
  end;
end;

function TTypeSystem.LocateVariable(const Name: String; out Loc: TVariableInfo): Boolean;
var
  VarInfo, SelfLoc: TVariableInfo;
  RIP: UInt64;
  IsNil: Boolean;
  ErrorMsg: String;
begin
  Result := False;
  Loc := EmptyVariableInfo();
  RIP := GetEffectiveRIP();
  if ((RIP <> 0) and FDebugInfoReader.FindVariableWithScope(Name, RIP, VarInfo)) or
     FDebugInfoReader.FindVariable(Name, VarInfo) then
  begin
    Loc := ResolveLocation(VarInfo);
    Exit(True);
  end;

  { Inside a method a bare field name is a field of Self }
  if (RIP <> 0) and (CompareText(Name, 'Self') <> 0) and
     LocateVariable('Self', SelfLoc) then
    Result := LocateMember(SelfLoc, Name, Loc, IsNil, ErrorMsg) and not IsNil;
end;

function TTypeSystem.LocateMember(const Base: TVariableInfo; const Name: String;
  out Loc: TVariableInfo; out IsNil: Boolean; out ErrorMsg: String): Boolean;
var
  Owner: TVariableInfo;
  TypeInfo, Parent: TTypeInfo;
  Fields: TDebuggerFieldArray;
  InstancePtr: UInt64;
  I, Depth: Int;
begin
  Result := False;
  IsNil := False;
  ErrorMsg := '';
  Loc := EmptyVariableInfo();
  Owner := Base;

  if not FDebugInfoReader.FindType(Owner.TypeID, TypeInfo) then
  begin
    ErrorMsg := '<error: type not found>';
    Exit;
  end;
  if not UnwrapWeak(Owner, TypeInfo, IsNil) then
  begin
    ErrorMsg := '<error: failed to read weak reference>';
    Exit;
  end;
  if IsNil then
    Exit;

  if (TypeInfo.Category = tcClass) and (TypeInfo.ClassInfo <> nil) then
  begin
    if not ReadPointerValue(FProcessController, Owner.Address,
         FDebugInfoReader.GetPointerSize(), InstancePtr) then
    begin
      ErrorMsg := '<error: failed to read instance pointer>';
      Exit;
    end;
    if InstancePtr = 0 then
    begin
      IsNil := True;
      Exit;
    end;
    { The field may be declared by an ancestor }
    Depth := 0;
    while Depth < MAX_CLASS_DEPTH do
    begin
      Fields := TypeInfo.ClassInfo^.Fields;
      for I := 0 to High(Fields) do
        if CompareText(Fields[I].Name, Name) = 0 then
        begin
          Loc.Name := Base.Name + '.' + Fields[I].Name;
          Loc.TypeID := Fields[I].TypeID;
          Loc.Address := InstancePtr + Fields[I].Offset;
          Exit(True);
        end;
      if (TypeInfo.ClassInfo^.ParentTypeID = 0) or
         not FDebugInfoReader.FindType(TypeInfo.ClassInfo^.ParentTypeID, Parent) or
         (Parent.Category <> tcClass) or (Parent.ClassInfo = nil) then
        Break;
      TypeInfo := Parent;
      Inc(Depth);
    end;
    ErrorMsg := '<error: field "' + Name + '" not found>';
  end
  else if (TypeInfo.Category = tcRecord) and (TypeInfo.RecordInfo <> nil) then
  begin
    Fields := TypeInfo.RecordInfo^.Fields;
    for I := 0 to High(Fields) do
      if CompareText(Fields[I].Name, Name) = 0 then
      begin
        Loc.Name := Base.Name + '.' + Fields[I].Name;
        Loc.TypeID := Fields[I].TypeID;
        Loc.Address := Owner.Address + Fields[I].Offset;
        Exit(True);
      end;
    ErrorMsg := '<error: field "' + Name + '" not found>';
  end
  else
    ErrorMsg := '<error: type does not support field access>';
end;

function TTypeSystem.EvaluateMember(const Base: TVariableInfo;
  const Name: String): TVariableValue;
var
  Loc, Owner: TVariableInfo;
  TypeInfo: TTypeInfo;
  IsNil, WeakNil: Boolean;
  ErrorMsg: String;
  InstancePtr: UInt64;
begin
  if LocateMember(Base, Name, Loc, IsNil, ErrorMsg) then
  begin
    Result := EvaluateVariableInfo(Loc);
    Exit;
  end;

  Result.Name := Base.Name + '.' + Name;
  Result.TypeName := '';
  Result.Address := 0;
  if IsNil then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;
  Result.Value := ErrorMsg;
  Result.IsValid := False;

  { A class's member with no address may be a property }
  Owner := Base;
  if FDebugInfoReader.FindType(Owner.TypeID, TypeInfo) and
     UnwrapWeak(Owner, TypeInfo, WeakNil) and not WeakNil and
     (TypeInfo.Category = tcClass) and (TypeInfo.ClassInfo <> nil) and
     ReadPointerValue(FProcessController, Owner.Address,
       FDebugInfoReader.GetPointerSize(), InstancePtr) and (InstancePtr <> 0) then
  begin
    Result := ResolveClassProperty(TypeInfo, InstancePtr, Name);
    if Result.IsValid then
      Result.Name := Base.Name + '.' + Name
    else
      Result.Value := '<error: field or property "' + Name + '" not found>';
  end;
end;

function TTypeSystem.GetArrayExtent(const Arr: TVariableInfo; out ElemBase: UInt64;
  out LowBound, HighBound: Int64; out ErrorMsg: String): Boolean;
var
  TypeInfo: TTypeInfo;
  DataPtr: UInt64;
  PtrSize: Byte;
  LenBuf: array[0..7] of Byte;
begin
  Result := False;
  ElemBase := 0;
  LowBound := 0;
  HighBound := -1;
  ErrorMsg := '';

  if not FDebugInfoReader.FindType(Arr.TypeID, TypeInfo) then
  begin
    ErrorMsg := '<error: type not found>';
    Exit;
  end;
  if TypeInfo.Category <> tcArray then
  begin
    ErrorMsg := '<error: ' + Arr.Name + ' is not an array>';
    Exit;
  end;

  if not (TypeInfo.IsDynamic or TypeInfo.IsOpenArray) then
  begin
    { Static array: the elements are in place; bounds come from the debug info }
    if Length(TypeInfo.Bounds) = 0 then
    begin
      ErrorMsg := '<error: array has no bounds info>';
      Exit;
    end;
    ElemBase := Arr.Address;
    LowBound := TypeInfo.Bounds[0].LowerBound;
    HighBound := TypeInfo.Bounds[0].UpperBound;
    Exit(True);
  end;

  { Dynamic or open array: the slot holds the data pointer }
  PtrSize := FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;
  if not ReadPointerValue(FProcessController, Arr.Address, PtrSize, DataPtr) then
  begin
    ErrorMsg := '<error: failed to read array pointer>';
    Exit;
  end;
  if DataPtr = 0 then
    Exit(True);

  FillByte(LenBuf, SizeOf(LenBuf), 0);
  if TypeInfo.IsOpenArray then
  begin
    { No heap header: the high index is in the companion '_high' slot }
    if (Arr.CompanionAddr = 0) or
       not FProcessController.ReadMemory(Arr.CompanionAddr, PtrSize, @LenBuf) then
    begin
      ErrorMsg := '<error: failed to read open-array length>';
      Exit;
    end;
    if PtrSize = 4 then
      HighBound := PInt32(@LenBuf)^
    else
      HighBound := PInt64(@LenBuf)^;
  end
  else if FDebugInfoReader.DynArrayLen64() then
  begin
    { Int64 length at data - 8 (OPDF_FLAG_LEN64) }
    if not FProcessController.ReadMemory(DataPtr - 8, 8, @LenBuf) then
    begin
      ErrorMsg := '<error: failed to read array length>';
      Exit;
    end;
    HighBound := PInt64(@LenBuf)^ - 1;
  end
  else if FDebugInfoReader.DynArrayLen32() then
  begin
    { [refcount: Int32][length: Int32] header: length at data - 4 }
    if not FProcessController.ReadMemory(DataPtr - 4, 4, @LenBuf) then
    begin
      ErrorMsg := '<error: failed to read array length>';
      Exit;
    end;
    HighBound := PInt32(@LenBuf)^ - 1;
  end
  else
  begin
    { FPC convention: high index as SizeInt at data - PointerSize }
    if not FProcessController.ReadMemory(DataPtr - PtrSize, PtrSize, @LenBuf) then
    begin
      ErrorMsg := '<error: failed to read array length>';
      Exit;
    end;
    if PtrSize = 4 then
      HighBound := PInt32(@LenBuf)^
    else
      HighBound := PInt64(@LenBuf)^;
  end;
  ElemBase := DataPtr;
  Result := True;
end;

function TTypeSystem.LocateElement(const Arr: TVariableInfo; Index: Int64;
  out Loc: TVariableInfo; out ErrorMsg: String): Boolean;
var
  TypeInfo, ElemTypeInfo: TTypeInfo;
  ElemBase: UInt64;
  LowBound, HighBound: Int64;
  ElemSize: UInt32;
begin
  Result := False;
  Loc := EmptyVariableInfo();
  if not GetArrayExtent(Arr, ElemBase, LowBound, HighBound, ErrorMsg) then
    Exit;
  if (Index < LowBound) or (Index > HighBound) then
  begin
    if HighBound < LowBound then
      ErrorMsg := '<error: index ' + IntToStr(Index) + ' out of bounds: ' +
        Arr.Name + ' is empty>'
    else
      ErrorMsg := '<error: index ' + IntToStr(Index) + ' out of bounds [' +
        IntToStr(LowBound) + '..' + IntToStr(HighBound) + ']>';
    Exit;
  end;

  FDebugInfoReader.FindType(Arr.TypeID, TypeInfo);
  if not FDebugInfoReader.FindType(TypeInfo.ElementTypeID, ElemTypeInfo) then
  begin
    ErrorMsg := '<error: element type not found>';
    Exit;
  end;
  { A nested static-array element reports Size=0; its storage size strides
    a multi-dimensional subscript correctly }
  ElemSize := TypeStorageSize(ElemTypeInfo);
  if ElemSize = 0 then ElemSize := 1;

  Loc.Name := Arr.Name + '[' + IntToStr(Index) + ']';
  Loc.TypeID := TypeInfo.ElementTypeID;
  Loc.Address := ElemBase + UInt64(Index - LowBound) * ElemSize;
  Result := True;
end;

function TTypeSystem.EvaluateVariable(const VarName: String): TVariableValue;
var
  VarInfo: TVariableInfo;
  ConstInfo: TConstantInfo;
  TypeInfo: TTypeInfo;
  RIP: UInt64;
  DotPos: Int;
  BaseName, FieldPath: String;
  IVal: Int64;
begin
  Result.Name := VarName;
  Result.IsValid := False;

  { Check for dot notation (e.g. MyShape.FName) }
  DotPos := Pos('.', VarName);
  if DotPos >= 0 then
  begin
    BaseName := Copy(VarName, 0, DotPos);
    FieldPath := Copy(VarName, DotPos + 1, Length(VarName));
    Result := ResolveFieldAccess(BaseName, FieldPath);
    Exit;
  end;

  RIP := GetEffectiveRIP();
  if RIP <> 0 then
  begin
    if FDebugInfoReader.FindVariableWithScope(VarName, RIP, VarInfo) then
    begin
      Result := EvaluateVariableInfo(VarInfo);
      Exit;
    end;
  end;

  { Fall back to simple global variable lookup }
  if not FDebugInfoReader.FindVariable(VarName, VarInfo) then
  begin
    { Try compile-time constant lookup }
    if FDebugInfoReader.FindConstant(VarName, ConstInfo) then
    begin
      Result.Name := VarName;
      Result.Value := ConstInfo.FormattedValue;
      Result.Address := 0;
      Result.IsValid := True;
      Result.TypeName := '<const>';

      { Refine display for ordinal constants using type info }
      if (ConstInfo.TypeID <> 0) and
         FDebugInfoReader.FindType(ConstInfo.TypeID, TypeInfo) then
      begin
        Result.TypeName := TypeInfo.Name;
        if (TypeInfo.Category = tcPrimitive) and
           (TypeInfo.SubKind = Ord(skBoolean)) then
        begin
          IVal := StrToInt64Def(ConstInfo.FormattedValue, 0);
          if IVal <> 0 then
            Result.Value := 'True'
          else
            Result.Value := 'False';
        end
        else if (TypeInfo.Category = tcPrimitive) and
                (TypeInfo.SubKind = Ord(skChar)) then
        begin
          IVal := StrToInt64Def(ConstInfo.FormattedValue, 0);
          if (IVal >= 32) and (IVal <= 126) then
            Result.Value := Chr(IVal)
          else
            Result.Value := '#' + IntToStr(IVal);
        end;
      end;
      Exit;
    end;

    { TIER 4: Try implicit Self field resolution — when inside a method,
      resolve bare field names via the Self instance pointer }
    if RIP <> 0 then
    begin
      Result := ResolveFieldAccess('Self', VarName);
      if Result.IsValid then
      begin
        Result.Name := VarName;  { display as bare name, not Self.name }
        Exit;
      end;
    end;

    Result.Value := '<error: variable not found>';
    Result.TypeName := '<unknown>';
    Exit;
  end;

  Result := EvaluateVariableInfo(VarInfo);
end;

function TTypeSystem.UnwrapWeak(var AVarInfo: TVariableInfo;
  var ATypeInfo: TTypeInfo; out AIsNil: Boolean): Boolean;
var
  Box: UInt64;
  PtrSize: Byte;
  Target: TTypeInfo;
begin
  AIsNil := False;
  Result := True;
  if ATypeInfo.Category <> tcWeakRef then
    Exit;
  Result := False;
  PtrSize := FDebugInfoReader.GetPointerSize();
  if PtrSize = 0 then PtrSize := 8;
  if not ReadPointerValue(FProcessController, AVarInfo.Address, PtrSize, Box) then
    Exit;
  if Box = 0 then
  begin
    AIsNil := True;
    Exit(True);
  end;
  if not FDebugInfoReader.FindType(ATypeInfo.PointerTo, Target) then
    Exit;
  AVarInfo.Address := Box;
  AVarInfo.LocationExpr := 0;
  AVarInfo.LocationData := 0;
  AVarInfo.TypeID := ATypeInfo.PointerTo;
  ATypeInfo := Target;
  Result := True;
end;

function TTypeSystem.EvaluateVariableInfo(const VarInfo: TVariableInfo): TVariableValue;
var
  WeakNil: Boolean;
  TypeInfo: TTypeInfo;
  I: Int;
  Evaluator: ITypeEvaluator;
  ComputedVarInfo: TVariableInfo;
  RBP: UInt64;
  ParentRBP: UInt64;
  PtrSize: Byte;
begin
  Result.Name := VarInfo.Name;
  Result.IsValid := False;

  { Guard against deep/infinite recursion (class fields referencing other classes) }
  Inc(FEvalDepth);
  if FEvalDepth > 3 then
  begin
    Dec(FEvalDepth);
    Result.Value := '...';
    Result.TypeName := '';
    Exit;
  end;
  try

  // Find type information
  if not FDebugInfoReader.FindType(VarInfo.TypeID, TypeInfo) then
  begin
    Result.Value := '<error: type not found>';
    Result.TypeName := '<unknown>';
    Exit;
  end;

  Result.TypeName := TypeInfo.Name;

  ComputedVarInfo := ResolveLocation(VarInfo);

  Result.Address := ComputedVarInfo.Address;

  { A [Weak] slot shows the value its box names }
  if not UnwrapWeak(ComputedVarInfo, TypeInfo, WeakNil) then
  begin
    Result.Value := '<error: failed to read weak reference>';
    Exit;
  end;
  if WeakNil then
  begin
    Result.Value := 'nil';
    Result.IsValid := True;
    Exit;
  end;
  Result.TypeName := TypeInfo.Name;

  // Find appropriate evaluator
  for I := 0 to FEvaluators.Count - 1 do
  begin
    Evaluator := FEvaluators[I];
    if Evaluator.CanHandle(TypeInfo) then
    begin
      Result := Evaluator.Evaluate(ComputedVarInfo, TypeInfo, FProcessController, Self);
      Exit;
    end;
  end;

  // No evaluator found
  Result.Value := '<error: no evaluator for type>';

  finally
    Dec(FEvalDepth);
  end;
end;

end.
