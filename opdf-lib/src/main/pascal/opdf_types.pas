{
  Object Pascal Debug Format - Core Definitions

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit defines the core binary structures for the OPDF format.
}
unit opdf_types;

interface

uses
  SysUtils;

const
  { Magic bytes for OPDF format identification }
  OPDF_MAGIC = 'OPDF';

  { Format version.  It changes whenever the record layout changes in a
    way an older reader would misread; the reader accepts this version
    only and reports any other by name (OPDFHeaderProblem).
      1  2-byte LocalVar LocationData/CompanionData and Constant ValueLen
      2  those fields are 4 bytes }
  OPDF_VERSION = 2;

  { Header flags }
  OPDF_FLAG_HAS_DIRECTORY = 1;

  { Dynamic arrays use a [refcount: Int32][length: Int32] header before
    element 0 — the element count is the Int32 at data - 4.  When clear,
    the FPC convention applies: high index (Length - 1) stored as a
    SizeInt at data - PointerSize. }
  OPDF_FLAG_DYNARRAY_LEN32 = 2;
  { A string's and a dynamic array's Length is an Int64 at data - 8 (Blaise
    0.16 and later: a 24-byte string header, a 32-byte dynamic-array header
    with the refcount at data - 12).  Takes precedence over
    OPDF_FLAG_DYNARRAY_LEN32, which such producers no longer set. }
  OPDF_FLAG_LEN64 = 4;
  { Every recFunctionScope ends with a ParentScopeID (Cardinal, after the
    name): the ScopeID of the enclosing routine of a nested one, 0 for a
    top-level routine.  ScopeIDs are unique within one OPDF block (one
    header); a reader joining blocks keeps them apart.  When set, a reader
    searches only the linked parent for an outer variable, never guessing
    from DeclIndex.  Blaise 0.16 and later. }
  OPDF_FLAG_SCOPE_PARENT = 8;

type
  { Architecture identifiers }
  TTargetArch = (
    archUnknown   = 0,
    archI386      = 1,  // 32-bit x86
    archX86_64    = 2,  // 64-bit x86
    archARM       = 3,  // 32-bit ARM
    archAArch64   = 4,  // 64-bit ARM
    archPowerPC   = 5,  // 32-bit PowerPC
    archPowerPC64 = 6   // 64-bit PowerPC
  );

  { A byte buffer, as SysUtils.TBytes in FPC (Blaise's SysUtils has none). }
  TBytes = array of Byte;

  { A 16-byte GUID as raw bytes: the build ID and an interface's GUID.
    Nothing reads its fields, only its bytes. }
  TOPDFGuid = array[0..15] of Byte;

  { OPDF File Header - 32 bytes total }
  TOPDFHeader = packed record
    Magic: array[0..3] of Byte;  // 'OPDF' (4 bytes): HasOPDFMagic, SetOPDFMagic
    Version: UInt16;               // Format version (2 bytes)
    BuildID: TOPDFGuid;              // UUID linking binary to debug info (16 bytes)
    TargetArch: Byte;            // Architecture ID (1 byte)
    PointerSize: Byte;           // Pointer size in bytes: 4 or 8 (1 byte)
    TotalRecords: UInt32;      // Number of debug records (4 bytes)
    Flags: UInt32;             // Bit flags — see OPDF_FLAG_* (4 bytes)
  end;

  { Record types }
  TOPDFRecordType = (
    recUnknown       = 0,
    recPrimitive     = 1,  // Integer, Boolean, Char, Enum
    recGlobalVar     = 2,  // Global variable symbol
    recShortStr      = 3,  // ShortString type definition
    recAnsiStr       = 4,  // AnsiString type definition
    recUnicodeStr    = 5,  // UnicodeString type definition
    recPointer       = 6,  // Pointer type
    recArray         = 7,  // Static or dynamic array
    recRecord        = 8,  // Record/Structure
    recClass         = 9,  // Class definition
    recProperty      = 10, // Class property
    recMethod        = 11, // Class method/function
    recLocalVar      = 12, // Local variable
    recParameter     = 13, // Function parameter
    recLineInfo      = 14, // Source line to address mapping
    recFunctionScope = 15, // Function scope (for local variable resolution)
    recInterface     = 16, // Interface definition (COM/CORBA)
    recEnum          = 17, // Enumeration type with member names
    recSet           = 18, // Set type (bitfield over ordinal/enum base)
    recUnitDirectory = 19, // Unit directory (index of per-unit data offsets)
    recConstant      = 20, // Compile-time constant (value embedded in record)
    recClassVar      = 21, // Class variable (static field) — owner class TypeID + global address
    recClassConst    = 22, // Class constant — owner class TypeID + embedded value
    recUtf8Str       = 23, // UTF-8 string — data-pointer layout, no code-page or element-size fields
    recUnwindInfo    = 24, // Per-function unwind rules for stack walking without frame pointers
    recRuntimeHelper = 25, // RTL entry point the debugger may inject (e.g. string release)
    recWeakRef       = 26  // [Weak] reference: the slot holds a weak box naming the target
  );

  { Runtime-helper kind — identifies which RTL entry point a recRuntimeHelper
    record names.  Keyed by a stable ordinal rather than the mangled symbol so
    the debug-info contract survives a rename of the underlying RTL routine.
    The debugger injects the release helpers and breaks on the hooks; none
    is a user function, so all stay out of the recFunctionScope namespace. }
  TRuntimeHelperKind = (
    rhkStringRelease   = 0,  // void _StringRelease(ptr)   — release a +1 string transient
    rhkDynArrayRelease = 1,  // void _DynArrayRelease(ptr)  — release a +1 dynarray transient
    rhkRaise           = 2,  // hook: void _Raise(obj)      — every raise enters here
    rhkRuntimeError    = 3   // hook: void _RuntimeError(code: Int32; msg: string) — fatal error, never returns
  );

  { Constant value kind }
  TConstantKind = (
    ckOrd     = 0,  // Integer, Boolean, Char, Enum (Int64 value, 8 bytes)
    ckString  = 1,  // String literal (raw bytes, UTF-8 or ASCII)
    ckReal    = 2,  // Floating-point (Double, 8 bytes)
    ckNil     = 3,  // Nil pointer (no value bytes)
    ckWideStr = 4   // Wide/Unicode string (UTF-16LE bytes)
  );

  { Generic Record Header - 5 bytes }
  TOPDFRecordHeader = packed record
    RecType: Byte;      // Record type identifier (1 byte)
    RecSize: UInt32;  // Payload size in bytes (4 bytes)
  end;

  { Type ID - 4 bytes (supports 4 billion types) }
  TTypeID = UInt32;

  { Name Length - 2 bytes (supports 65K character names) }
  TNameLen = UInt16;

  { Primitive SubKind — semantic classification within recPrimitive }
  TOPDFPrimitiveSubKind = (
    skInteger  = 0,  // All signed/unsigned integer ordinals
    skBoolean  = 1,  // Boolean, ByteBool, WordBool, LongBool, QWordBool
    skChar     = 2,  // Char, AnsiChar
    skWideChar = 3,  // WideChar, UnicodeChar
    skFloat    = 4,  // Single, Double, Extended, Comp, Real
    skCurrency = 5   // Currency (fixed-point, stored as Int64 * 10000)
  );

  { Primitive Type Definition }
  TDefPrimitive = packed record
    TypeID: TTypeID;        // 4 bytes
    SizeInBytes: Byte;      // 1 byte
    IsSigned: Byte;         // 1 byte (1=signed, 0=unsigned)
    SubKind: Byte;          // 1 byte (TOPDFPrimitiveSubKind)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Global Variable Symbol }
  TDefGlobalVar = packed record
    TypeID: TTypeID;        // 4 bytes
    Address: UInt64;         // 8 bytes (absolute memory address)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { ShortString Type Definition }
  TDefShortString = packed record
    TypeID: TTypeID;        // 4 bytes
    MaxLength: Byte;        // 1 byte (0-255)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { AnsiString Type Definition }
  { Header field offsets are signed byte offsets from the runtime data pointer
    (typically negative, since FPC stores the header below the data). The
    compiler emits these at build time so the debugger does not have to
    hardcode FPC's AnsiString header layout. }
  TDefAnsiString = packed record
    TypeID: TTypeID;            // 4 bytes
    LengthOffset: Int16;     // 2 bytes - offset to Length field
    RefCountOffset: Int16;   // 2 bytes - offset to RefCount field
    CodePageOffset: Int16;   // 2 bytes - offset to CodePage field
    ElementSizeOffset: Int16;// 2 bytes - offset to ElementSize field
    NameLen: TNameLen;          // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { UnicodeString / WideString Type Definition }
  { Same offset rationale as TDefAnsiString. On Linux, UnicodeString and
    WideString share the AnsiString-style header; on Windows, WideString is
    BSTR-like — the compiler is responsible for emitting the correct offsets
    for the target. }
  TDefUnicodeString = packed record
    TypeID: TTypeID;            // 4 bytes
    LengthOffset: Int16;     // 2 bytes - offset to Length field
    RefCountOffset: Int16;   // 2 bytes - offset to RefCount field
    CodePageOffset: Int16;   // 2 bytes - offset to CodePage field
    ElementSizeOffset: Int16;// 2 bytes - offset to ElementSize field
    NameLen: TNameLen;          // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { UTF-8 String Type Definition (Blaise-specific, recUtf8Str = 23)
    Encodes the data-pointer convention: the variable slot holds a pointer to
    the first character byte.  The 12-byte header (RefCount, Length, Capacity)
    lives immediately before it at negative offsets.
    Encoding is always UTF-8; there is no code-page or element-size field. }
  TDefUtf8String = packed record
    TypeID:         TTypeID;   // 4 bytes
    RefCountOffset: Int16;  // 2 bytes — signed offset from data_ptr to RefCount (e.g. -12)
    LengthOffset:   Int16;  // 2 bytes — signed offset from data_ptr to Length  (e.g. -8)
    CapacityOffset: Int16;  // 2 bytes — signed offset from data_ptr to Capacity (e.g. -4)
    NameLen:        TNameLen;  // 2 bytes
    // Followed by: Name (NameLen bytes)
  end;
  // Fixed part: 12 bytes

  { Pointer Type Definition }
  TDefPointer = packed record
    TypeID: TTypeID;        // 4 bytes (ID of this pointer type)
    TargetTypeID: TTypeID;  // 4 bytes (type being pointed to)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Weak Reference Definition (recWeakRef = 26)
    The type of a [Weak] slot.  The slot holds the address of a weak box, or
    nil.  The box's first word is the instance, nil once the instance has
    been destroyed; for an interface target the second word is the interface
    table.  The box therefore reads as a strong value of the target type.
    Laid out as TDefPointer. }
  TDefWeakRef = packed record
    TypeID: TTypeID;        // 4 bytes (ID of this weak-reference type)
    TargetTypeID: TTypeID;  // 4 bytes (the class or interface referred to)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Record/Class Field Descriptor }
  TFieldDescriptor = packed record
    FieldTypeID: TTypeID;   // 4 bytes
    Offset: UInt32;       // 4 bytes (byte offset in structure)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  TFieldDescriptorArray = array of TFieldDescriptor; // NEW type definition
  TStringArray = array of String;

  { Array Type Definition }
  TDefArray = packed record
    TypeID: TTypeID;        // 4 bytes
    ElementTypeID: TTypeID; // 4 bytes (type of array elements)
    Dimensions: Byte;       // 1 byte (number of dimensions)
    IsDynamic: Byte;        // 1 byte (1=dynamic, 0=static)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
    // If static: followed by dimension bounds
  end;

  { Record Type Definition }
  TDefRecord = packed record
    TypeID: TTypeID;        // 4 bytes
    FieldCount: UInt32;   // 4 bytes
    TotalSize: UInt32;    // 4 bytes (total size in bytes)
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
    // Followed by FieldCount × TFieldDescriptor
  end;

  { Class Type Definition }
  TDefClass = packed record
    TypeID: TTypeID;        // 4 bytes
    ParentTypeID: TTypeID;  // 4 bytes (0 if TObject)
    VMTAddress: UInt64;      // 8 bytes (Virtual Method Table address)
    InstanceSize: UInt32; // 4 bytes (size of instance)
    FieldCount: UInt32;   // 4 bytes
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
    // Followed by FieldCount × TFieldDescriptor
  end;

  { Property Access Type }
  TPropertyAccessType = (
    patField  = 0,  // Direct field access
    patMethod = 1,  // Method call (getter/setter)
    patNone   = 2   // No access (write-only has no getter)
  );

  { Property Definition }
  TDefProperty = packed record
    ClassTypeID: TTypeID;     // 4 bytes (owning class)
    PropertyTypeID: TTypeID;  // 4 bytes (property data type)
    ReadType: Byte;           // 1 byte (TPropertyAccessType)
    WriteType: Byte;          // 1 byte (TPropertyAccessType)
    ReadAddr: UInt64;          // 8 bytes (field offset or method address)
    WriteAddr: UInt64;         // 8 bytes (field offset or method address)
    ReadMethodNameLen: TNameLen;  // 2 bytes (0 if not method-backed)
    WriteMethodNameLen: TNameLen; // 2 bytes (0 if not method-backed)
    NameLen: TNameLen;        // 2 bytes
    // Followed by ReadMethodName + WriteMethodName + Name
  end;

  { Method/Function Definition }
  TDefMethod = packed record
    MethodID: UInt32;       // 4 bytes (unique method ID)
    ClassTypeID: TTypeID;     // 4 bytes (0 for standalone function)
    ReturnTypeID: TTypeID;    // 4 bytes (0 for procedure)
    ParamCount: Byte;         // 1 byte (number of parameters)
    IsVirtual: Byte;          // 1 byte (1 if virtual method)
    Address: UInt64;           // 8 bytes (entry point address)
    NameLen: TNameLen;        // 2 bytes
    // Followed by Name (NameLen bytes)
    // Followed by parameter descriptors
  end;

  { Local Variable Definition }
  TDefLocalVar = packed record
    TypeID: TTypeID;          // 4 bytes
    ScopeID: UInt32;        // 4 bytes (function/block scope)
    LocationExpr: Byte;       // 1 byte (location expression type)
    DeclIndex: UInt16;          // 2 bytes (declaration order in parent scope)
    NameLen: TNameLen;        // 2 bytes
    // Followed by LocationData (LongInt, 4 bytes: stack offset, register, ...)
    // and, for LocationExpr=5 (open array), CompanionData (LongInt, 4 bytes)
    // Followed by Name (NameLen bytes)
  end;

  { Function Parameter Definition }
  TDefParameter = packed record
    TypeID: TTypeID;          // 4 bytes
    IsVar: Byte;              // 1 byte (1 if var parameter)
    IsConst: Byte;            // 1 byte (1 if const parameter)
    IsOut: Byte;              // 1 byte (1 if out parameter)
    NameLen: TNameLen;        // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Source Line Information - Maps source code locations to machine addresses }
  TDefLineInfo = packed record
    Address: UInt64;           // 8 bytes (machine code address)
    LineNumber: UInt32;     // 4 bytes (line number in source file)
    ColumnNumber: UInt16;       // 2 bytes (column number, 0 if unknown)
    FileNameLen: TNameLen;    // 2 bytes (length of source file name)
    // Followed by FileName (FileNameLen bytes)
  end;

  { Function Scope Definition }
  TDefFunctionScope = packed record
    ScopeID: UInt32;        // 4 bytes (function's low_pc)
    LowPC: UInt64;             // 8 bytes (function start address)
    HighPC: UInt64;            // 8 bytes (function end address)
    DeclIndex: UInt16;          // 2 bytes (declaration order in parent scope)
    NameLen: TNameLen;        // 2 bytes (length of function name)
    // Followed by Name (NameLen bytes)
  end;

  { Enum Type Definition }
  TDefEnum = packed record
    TypeID: TTypeID;          // 4 bytes
    SizeInBytes: Byte;        // 1 byte (storage size: 1, 2, or 4)
    MemberCount: UInt32;    // 4 bytes
    NameLen: TNameLen;        // 2 bytes
    // Followed by Name (NameLen bytes)
    // Followed by MemberCount × TEnumMember
  end;

  { Enum Member - value + name }
  TEnumMember = packed record
    Value: Int64;             // 8 bytes (supports full range)
    NameLen: TNameLen;        // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Interface Type }
  TInterfaceType = (
    itfCOM      = 0,
    itfCORBA    = 1,
    itfDispatch = 2
  );

  { Interface Type Definition }
  TDefInterface = packed record
    TypeID: TTypeID;          // 4 bytes
    ParentTypeID: TTypeID;    // 4 bytes (parent interface, 0 if root)
    IntfType: Byte;           // 1 byte (TInterfaceType)
    GUID: TOPDFGuid;              // 16 bytes (zeroed for CORBA)
    MethodCount: UInt32;    // 4 bytes
    NameLen: TNameLen;        // 2 bytes
    // Followed by Name (NameLen bytes)
    // Followed by MethodCount × TInterfaceMethodDescriptor
  end;

  { Interface Method Descriptor }
  TInterfaceMethodDescriptor = packed record
    ReturnTypeID: TTypeID;    // 4 bytes (0 for procedure)
    ParamCount: Byte;         // 1 byte
    NameLen: TNameLen;        // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Set Type Definition }
  TDefSet = packed record
    TypeID: TTypeID;        // 4 bytes - this type's ID
    BaseTypeID: TTypeID;    // 4 bytes - ID of base ordinal/enum type
    SizeInBytes: Byte;      // 1 byte - storage size: 1, 2, 4 (small set,
                            //   bit 0 = LowerBound) or 32 (big set,
                            //   bit N = raw ordinal N)
    LowerBound: Int32;    // 4 bytes - lowest valid ordinal value (setlow);
                            //   used as bit-0 anchor for small sets and as
                            //   metadata only for big sets
    NameLen: TNameLen;      // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Unit Directory Entry }
  TUnitEntry = packed record
    DataSize: UInt32;     // byte size of this unit's records
    NameLen: UInt16;          // length of unit name
    // Followed by Name (NameLen bytes)
  end;

  { Unit Directory Definition }
  TDefUnitDirectory = packed record
    UnitCount: UInt16;        // number of units in directory
    // Followed by UnitCount x TUnitEntry (each with trailing name)
  end;

  { Compile-time Constant Definition }
  TDefConstant = packed record
    TypeID: TTypeID;      // 4 bytes (type of the constant, 0 if untyped)
    ConstKind: Byte;      // 1 byte (TConstantKind)
    ValueLen: UInt32;   // 4 bytes (byte length of value data)
    NameLen: TNameLen;    // 2 bytes (byte length of name)
    // Followed by ValueLen bytes of value data
    // Followed by NameLen bytes of name
  end;

  { Class Variable Definition (recClassVar = 21) }
  TDefClassVar = packed record
    ClassTypeID: TTypeID;   // 4 bytes — owning class type
    VarTypeID:   TTypeID;   // 4 bytes — variable type
    Address:     UInt64;     // 8 bytes (absolute address, resolved by linker)
    NameLen:     TNameLen;  // 2 bytes
    // Followed by Name (NameLen bytes)
  end;

  { Class Constant Definition (recClassConst = 22) }
  TDefClassConst = packed record
    ClassTypeID: TTypeID;   // 4 bytes — owning class type
    TypeID:      TTypeID;   // 4 bytes — constant's type (0 if untyped)
    ConstKind:   Byte;      // 1 byte (TConstantKind)
    ValueLen:    UInt32;  // 4 bytes (byte length of value data)
    NameLen:     TNameLen;  // 2 bytes
    // Followed by ValueLen bytes of value data
    // Followed by NameLen bytes of name
  end;

  { Unwind rule kind — how to recover the caller's CFA / return address }
  TUnwindRuleKind = (
    uwCFA_RBP_Offset = 0,  // CFA = RBP + Offset (classic frame pointer)
    uwCFA_RSP_Offset = 1,  // CFA = RSP + Offset (no frame pointer)
    uwRetAddr_CFA    = 2,  // Return address at [CFA - PtrSize] (standard)
    uwRBP_CFA        = 3   // Saved RBP at [CFA - 2*PtrSize] (standard)
  );

  { Unwind Rule — one rule entry within a recUnwindInfo record.
    Each rule defines how to recover a register/address from a given
    code offset within the function. }
  TUnwindRule = packed record
    CodeOffset: UInt32;   // 4 bytes — byte offset from function LowPC
    RuleKind: Byte;         // 1 byte (TUnwindRuleKind)
    Operand: Int16;      // 2 bytes — signed offset operand
  end;

  { Unwind Info Definition (recUnwindInfo = 24)
    Per-function unwind rules. Associates an address range (LowPC..HighPC)
    with a sequence of rules for recovering the caller's frame at any
    instruction within the function. }
  TDefUnwindInfo = packed record
    LowPC: UInt64;           // 8 bytes — function start address
    HighPC: UInt64;           // 8 bytes — function end address (exclusive)
    RuleCount: UInt16;         // 2 bytes — number of TUnwindRule entries
    // Followed by RuleCount × TUnwindRule (7 bytes each)
  end;

  TUnwindRuleArray = array of TUnwindRule;

  { Runtime Helper Definition (recRuntimeHelper = 25)
    Names a single RTL entry point the debugger may inject a call to, by a
    stable kind ordinal plus its link-time address.  The address is subject to
    the same ASLR/PIE slide as every other OPDF address. }
  TDefRuntimeHelper = packed record
    Kind: Byte;     // 1 byte — TRuntimeHelperKind
    Address: UInt64; // 8 bytes — link-time entry-point address
  end;

  TEnumMemberArray = array of TEnumMember;
  TInterfaceMethodDescriptorArray = array of TInterfaceMethodDescriptor;

{ Helper functions }

{ Get architecture name as string }
function ArchToString(Arch: TTargetArch): String;

{ Get record type name as string }
function RecordTypeToString(RecType: TOPDFRecordType): String;

{ True when Header.Magic holds OPDF_MAGIC. }
function HasOPDFMagic(const Header: TOPDFHeader): Boolean;
{ Store OPDF_MAGIC in Header.Magic. }
procedure SetOPDFMagic(var Header: TOPDFHeader);

{ Validate OPDF header }
function IsValidOPDFHeader(const Header: TOPDFHeader): Boolean;
{ Why Header cannot be read, or '' when it can. }
function OPDFHeaderProblem(const Header: TOPDFHeader): String;

implementation

function ArchToString(Arch: TTargetArch): String;
begin
  case Arch of
    archI386:      Result := 'i386';
    archX86_64:    Result := 'x86_64';
    archARM:       Result := 'ARM';
    archAArch64:   Result := 'AArch64';
    archPowerPC:   Result := 'PowerPC';
    archPowerPC64: Result := 'PowerPC64';
    else           Result := 'Unknown';
  end;
end;

function RecordTypeToString(RecType: TOPDFRecordType): String;
begin
  case RecType of
    recPrimitive:  Result := 'Primitive';
    recGlobalVar:  Result := 'GlobalVar';
    recShortStr:   Result := 'ShortString';
    recAnsiStr:    Result := 'AnsiString';
    recUtf8Str:    Result := 'Utf8String';
    recUnicodeStr: Result := 'UnicodeString';
    recPointer:    Result := 'Pointer';
    recArray:      Result := 'Array';
    recRecord:     Result := 'Record';
    recClass:      Result := 'Class';
    recProperty:   Result := 'Property';
    recMethod:     Result := 'Method';
    recLocalVar:   Result := 'LocalVar';
    recParameter:  Result := 'Parameter';
    recLineInfo:   Result := 'LineInfo';
    recFunctionScope: Result := 'FunctionScope';
    recInterface:  Result := 'Interface';
    recEnum:       Result := 'Enum';
    recSet:           Result := 'Set';
    recUnitDirectory: Result := 'UnitDirectory';
    recConstant:      Result := 'Constant';
    recClassVar:      Result := 'ClassVar';
    recClassConst:    Result := 'ClassConst';
    recUnwindInfo:    Result := 'UnwindInfo';
    recRuntimeHelper: Result := 'RuntimeHelper';
    recWeakRef:       Result := 'WeakRef';
    else              Result := 'Unknown';
  end;
end;

function HasOPDFMagic(const Header: TOPDFHeader): Boolean;
var
  I: Int;
begin
  Result := True;
  for I := 0 to 3 do
    if Header.Magic[I] <> OrdAt(OPDF_MAGIC, I) then
      Result := False;
end;

procedure SetOPDFMagic(var Header: TOPDFHeader);
var
  I: Int;
begin
  for I := 0 to 3 do
    Header.Magic[I] := OrdAt(OPDF_MAGIC, I);
end;

function IsValidOPDFHeader(const Header: TOPDFHeader): Boolean;
begin
  Result := OPDFHeaderProblem(Header) = '';
end;

function OPDFHeaderProblem(const Header: TOPDFHeader): String;
begin
  if not HasOPDFMagic(Header) then
    Result := 'not OPDF debug information'
  else if Header.Version < OPDF_VERSION then
    Result := Format('the debug information is OPDF version %d, but this pdr ' +
      'reads version %d: rebuild the program with a current compiler',
      [Header.Version, OPDF_VERSION])
  else if Header.Version > OPDF_VERSION then
    Result := Format('the debug information is OPDF version %d, but this pdr ' +
      'reads version %d: update pdr to match the compiler',
      [Header.Version, OPDF_VERSION])
  else
    Result := '';
end;

end.
