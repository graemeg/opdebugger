{
  PDR Debugger - Port Interfaces (Hexagonal Architecture)

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit defines the interfaces (ports) for the debugger's hexagonal architecture.
}
unit pdr_ports;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, opdf_types;

type
  { Debugger state }
  TDebuggerState = (
    dsIdle,        // Not attached to any process
    dsRunning,     // Process is running
    dsPaused,      // Process is paused at breakpoint or by user
    dsTerminated   // Process has exited
  );

  { CPU Register values }
  TRegisters = record
    {$IFDEF CPUX86_64}
    RAX, RBX, RCX, RDX: QWord;
    RSI, RDI, RBP, RSP: QWord;
    R8, R9, R10, R11: QWord;
    R12, R13, R14, R15: QWord;
    RIP: QWord;
    RFLAGS: QWord;
    {$ENDIF}
    {$IFDEF CPUI386}
    EAX, EBX, ECX, EDX: Cardinal;
    ESI, EDI, EBP, ESP: Cardinal;
    EIP: Cardinal;
    EFLAGS: Cardinal;
    {$ENDIF}
    {$IFDEF CPUAARCH64}
    X: array[0..30] of QWord;   // X0-X30 (X29=FP, X30=LR)
    SP: QWord;
    PC: QWord;
    PSTATE: QWord;              // NZCV condition flags
    {$ENDIF}
    {$IFDEF CPUARM}
    R: array[0..15] of Cardinal; // R0-R15 (R13=SP, R14=LR, R15=PC)
    CPSR: Cardinal;              // Current Program Status Register
    {$ENDIF}
  end;

  { Floating-point / SIMD register state }
  TFPRegisters = record
    {$IFDEF CPUX86_64}
    XMM: array[0..15] of array[0..15] of Byte;  // XMM0-XMM15 (128-bit each)
    MXCSR: Cardinal;
    {$ENDIF}
    {$IFDEF CPUI386}
    XMM: array[0..7] of array[0..15] of Byte;   // XMM0-XMM7 (128-bit each)
    MXCSR: Cardinal;
    {$ENDIF}
    {$IFDEF CPUAARCH64}
    V: array[0..31] of array[0..15] of Byte;    // V0-V31 (128-bit NEON/FP)
    FPCR: Cardinal;                               // FP Control Register
    FPSR: Cardinal;                               // FP Status Register
    {$ENDIF}
    {$IFDEF CPUARM}
    D: array[0..15] of QWord;                    // D0-D15 (64-bit VFPv3-D16)
    FPSCR: Cardinal;                              // FP Status/Control Register
    {$ENDIF}
  end;

  { Breakpoint handle }
  TBreakpointHandle = type Integer;

  { Watchpoint type }
  TWatchpointType = (wtWrite, wtReadWrite);

  { Type category for specialized handling }
  TTypeCategory = (
    tcPrimitive,      // Integer, Boolean, Char
    tcFloat,          // Single, Double, Extended, Currency, Comp
    tcShortString,    // ShortString
    tcAnsiString,     // AnsiString
    tcUnicodeString,  // UnicodeString
    tcWideString,     // WideString (COM-compatible, UTF-16)
    tcUtf8String,     // Blaise UTF-8 string (data-pointer, no code-page)
    tcPointer,        // Pointer type
    tcArray,          // Array type
    tcRecord,         // Record/Structure
    tcClass,          // Class type
    tcEnum,           // Enumeration type
    tcInterface,      // Interface type (COM/CORBA)
    tcSet             // Set type (bitfield over ordinal/enum base)
  );

  TDebuggerField = record
    Name: String;
    TypeID: TTypeID;
    Offset: Cardinal;
  end;
  TDebuggerFieldArray = array of TDebuggerField;

  { Property access kind }
  TPropertyAccessKind = (
    pakField,    // Direct field access — offset stored in ReadOffset/WriteOffset
    pakMethod,   // Getter/setter method — cannot be evaluated without calling it
    pakNone      // No accessor (write-only has no reader, read-only has no writer)
  );

  TDebuggerProperty = record
    Name: String;
    TypeID: TTypeID;            // Property return type
    ReadKind: TPropertyAccessKind;
    WriteKind: TPropertyAccessKind;
    ReadOffset: QWord;          // Byte offset in instance (if ReadKind=pakField)
    WriteOffset: QWord;         // Byte offset in instance (if WriteKind=pakField)
    ReadMethodName: String;     // Getter method name (if ReadKind=pakMethod)
    WriteMethodName: String;    // Setter method name (if WriteKind=pakMethod)
  end;
  TDebuggerPropertyArray = array of TDebuggerProperty;

  TDebuggerClassVar = record
    Name:    String;
    TypeID:  TTypeID;
    Address: QWord;
  end;
  TDebuggerClassVarArray = array of TDebuggerClassVar;

  TDebuggerClassConst = record
    Name:     String;
    TypeID:   TTypeID;
    Kind:     Byte;      // TConstantKind ordinal value
    OrdValue: Int64;     // For ckOrd, ckNil
    DblValue: Double;    // For ckFloat
    StrValue: String;    // For ckString, ckWideStr (UTF-8 encoded)
  end;
  TDebuggerClassConstArray = array of TDebuggerClassConst;

  TDebuggerClass = record
    ParentTypeID: TTypeID;
    VMTAddress: QWord;
    InstanceSize: Cardinal;
    Fields: TDebuggerFieldArray;
    Properties: TDebuggerPropertyArray;
    Methods: array of String;     { method names (from matching function scopes) }
    ClassVars:   TDebuggerClassVarArray;    { class variables (static fields) }
    ClassConsts: TDebuggerClassConstArray;  { class constants }
  end;
  PDebuggerClass = ^TDebuggerClass;

  { Interface type info (method list from OPDF) }
  TDebuggerInterface = record
    ParentTypeID: TTypeID;
    IntfType: Byte;         { 0=COM, 1=CORBA, 2=Dispatch }
    Methods: array of String;
  end;
  PDebuggerInterface = ^TDebuggerInterface;

  { Enum member for display }
  TDebuggerEnumMember = record
    Name: String;
    Value: Int64;
  end;
  TDebuggerEnumMemberArray = array of TDebuggerEnumMember;

  { Record type info (field layout) }
  TDebuggerRecord = record
    TotalSize: Cardinal;
    Fields: TDebuggerFieldArray;
  end;
  PDebuggerRecord = ^TDebuggerRecord;

  { Type information }
  { Array dimension bounds }
  TArrayBound = record
    LowerBound: Int64;
    UpperBound: Int64;
  end;

  TArrayBounds = array of TArrayBound;

  TTypeInfo = record
    TypeID: TTypeID;
    Name: String;
    Size: Cardinal;
    IsSigned: Boolean;
    SubKind: Byte;         // TOPDFPrimitiveSubKind (0=integer, 1=bool, 2=char, 3=widechar, 4=float, 5=currency)
    Category: TTypeCategory;
    // String-specific
    MaxLength: Byte;  // For ShortString: max length (0-255)
    // AnsiString / UnicodeString / WideString header layout (compiler-emitted,
    // signed offsets from the runtime data pointer to each header field)
    StrLengthOffset: SmallInt;
    StrRefCountOffset: SmallInt;
    StrCodePageOffset: SmallInt;
    StrElementSizeOffset: SmallInt;
    // Utf8String: capacity offset (not present in recAnsiStr)
    StrCapacityOffset: SmallInt;
    // Pointer-specific
    PointerTo: TTypeID; // For pointers: the type ID of the pointed-to type
    // Class-specific
    ClassInfo: PDebuggerClass; // For classes: pointer to detailed class info
    // Array-specific
    ElementTypeID: TTypeID;  // Type of array elements
    IsDynamic: Boolean;      // True for dynamic arrays (pointer-based) and open arrays
    IsOpenArray: Boolean;    // True for open-array params (length from companion slot, no header)
    Dimensions: Byte;        // Number of dimensions (1-4)
    Bounds: TArrayBounds;    // Array bounds for each dimension
    // Enum-specific
    EnumMembers: TDebuggerEnumMemberArray;  // Enum member names and values
    // Interface-specific
    InterfaceInfo: PDebuggerInterface; // For interfaces: method list
    // Record-specific
    RecordInfo: PDebuggerRecord;  // For records: field layout
    // Set-specific (ElementTypeID holds base enum/ordinal TypeID)
    SetLowerBound: LongInt;       // Lowest ordinal value (bit 0 position)
  end;

  { Variable information }
  TVariableInfo = record
    Name: String;
    TypeID: TTypeID;
    Address: QWord;
    LocationExpr: Byte;      // For stack-based: 0=global, 1=RBP-relative, 5=open-array
    LocationData: LongInt;   // For stack-based: RBP offset
    CompanionData: LongInt;  // Open-array (LocationExpr=5): companion _high slot RBP offset
    CompanionAddr: QWord;    // Open-array: resolved absolute address of the _high slot
    IsParameter: Boolean;    // A routine's parameter (a local of its scope otherwise)
  end;

  { Variable value (evaluated) }
  TVariableValue = record
    Name: String;
    TypeName: String;
    Value: String;       // Formatted display value
    Address: QWord;
    IsValid: Boolean;
    IsParameter: Boolean; // A routine's parameter, not one of its other locals
  end;

  { Constant information (compile-time value, no runtime address) }
  TConstantInfo = record
    Name: String;
    TypeID: TTypeID;
    FormattedValue: String;
  end;

  { Source line information }
  TLineInfo = record
    Address: QWord;
    FileName: String;
    LineNumber: Cardinal;
    ColumnNumber: Word;
  end;

  { Exception information captured at an exception breakpoint: FPC's
    fpc_raiseexception, or Blaise's _Raise and _RuntimeError hooks (OPDF
    recRuntimeHelper kinds rhkRaise and rhkRuntimeError).  Populated by
    TDebuggerEngine.HandleExceptionBreakpoint and
    HandleRuntimeErrorBreakpoint.  For a runtime error, ClassName reads
    'Runtime error <code>' so a consumer that knows only exceptions still
    reports it sensibly. }
  TExceptionInfo = record
    IsValid:    Boolean;   { True when this record holds valid exception data }
    IsRuntimeError: Boolean; { a fatal runtime error, not an exception }
    ErrorCode:  Integer;   { the runtime error's code (0 for an exception) }
    ClassName:  String;    { Exception class name, e.g. 'EAccessViolation' }
    Message:    String;    { FMessage value (may be empty) }
    RaiseAddr:  QWord;     { Address passed to fpc_raiseexception }
    SourceFile: String;    { Source file of the raise site (may be empty) }
    SourceLine: Integer;   { Source line of the raise site (0 if unknown) }
  end;

  { Function information for callstack }
  TFunctionInfo = record
    Name: String;
    LowPC: QWord;
    HighPC: QWord;
  end;

  { Resolved unwind entry — the active rules for a given address.
    CFA (Canonical Frame Address) is the stack pointer value at the
    call site. Return address lives at [CFA - PtrSize]. }
  TUnwindEntry = record
    IsValid: Boolean;
    CFARegister: Byte;     { 0 = RBP/EBP, 1 = RSP/ESP }
    CFAOffset: SmallInt;   { CFA = Register + CFAOffset }
    RetAddrOffset: SmallInt; { return address at [CFA + RetAddrOffset] }
    SavedBPOffset: SmallInt; { saved frame pointer at [CFA + SavedBPOffset] }
  end;

  { Calling convention types }
  TCallingConvention = (
    ccRegister,    // FPC default (registers then stack)
    ccCdecl,       // C declaration
    ccPascal,      // Pascal declaration
    ccStdCall      // Windows standard call
  );

  { Dynamic array types - declared after record types }
  TStringArray = array of String;
  TVariableInfoArray = array of TVariableInfo;
  TVariableValueArray = array of TVariableValue;

  { One frame of the call stack, innermost first (Index 0).  FunctionName
    is '<unknown>' and FileName empty when the address has no debug info. }
  TStackFrame = record
    Index: Integer;
    FunctionName: String;
    FileName: String;
    LineNumber: Integer;
    Address: QWord;
    HasFunction: Boolean;
    HasLine: Boolean;
  end;

  TStackFrameArray = array of TStackFrame;
  TLineInfoArray = array of TLineInfo;
  TFunctionInfoArray = array of TFunctionInfo;

  {===================================================================}
  { SECONDARY PORTS - Adapters implement these interfaces            }
  {===================================================================}

  { Process Controller Port - Platform-specific process control }
  IProcessController = interface
    ['{34567890-3456-3456-3456-345678901234}']

    { Launch program under debugger control }
    function Launch(const BinaryPath: String): Boolean;

    { Attach to running process }
    function Attach(PID: Integer): Boolean;

    { Detach from process }
    function Detach: Boolean;

    { Continue execution }
    function Continue: Boolean;

    { Single step }
    function Step: Boolean;

    { Read memory from target process }
    function ReadMemory(Address: QWord; Size: Cardinal; out Buffer): Boolean;

    { Write memory to target process }
    function WriteMemory(Address: QWord; Size: Cardinal; const Buffer): Boolean;

    { Get CPU registers }
    function GetRegisters(out Regs: TRegisters): Boolean;

    { Set CPU registers }
    function SetRegisters(const Regs: TRegisters): Boolean;

    { Set breakpoint at address }
    function SetBreakpoint(Address: QWord): Boolean;

    { Remove breakpoint }
    function RemoveBreakpoint(Address: QWord): Boolean;

    { Get current instruction pointer }
    function GetCurrentAddress: QWord;

    { Get frame base pointer (RBP) for stack frame access }
    function GetFrameBasePointer: QWord;

    { Get address of last breakpoint hit (before handling) }
    function GetLastBreakpointAddress: QWord;

    { Get frame base pointer saved at last breakpoint hit (before single-step) }
    function GetLastBreakpointRBP: QWord;

    { Set command-line arguments for program }
    function SetCommandLineArgs(const Args: array of String): Boolean;

    { Hardware watchpoints }
    function SetWatchpoint(Address: QWord; Size: Byte;
      WatchType: TWatchpointType): Integer;   { returns slot 0-3, or -1 on error }
    function ClearWatchpoint(Slot: Integer): Boolean;
    function GetFiredWatchpoint: Integer;      { returns slot 0-3, or -1 if none }

    { Method call injection — executes a method in the stopped process.
      Saves/restores all registers. Uses INT3 sentinel for return detection.
      MethodAddr: entry point of the method to call
      SelfPtr: object instance pointer (passed in RDI)
      ManagedReturn: if True, allocates hidden result buffer in RSI
      RetValue: return value from RAX (ordinals) or result buffer address (managed)
      Returns True on success, False on timeout or error }
    function InjectCall(MethodAddr, SelfPtr: QWord;
      ManagedReturn: Boolean; out RetValue: QWord): Boolean;

    { Send interrupt signal to stop a running process }
    function SendInterrupt: Boolean;

    { Get the runtime load base address for PIE/ASLR binaries.
      Call after Launch/Attach while the process is stopped.
      Returns 0 if the binary is not PIE or on error. }
    function GetLoadBase(const BinaryPath: String): QWord;

    { Get the thread-local storage (TLS) base address for the current thread.
      Used to resolve threadvar locations (LocationExpr = 4).
      Returns 0 if TLS is not available or on error. }
    function GetTLSBase: QWord;
  end;

  { Debug Info Reader Port - Format-specific debug info reading }
  IDebugInfoReader = interface
    ['{23456789-2345-2345-2345-234567890123}']

    { Load debug information from file }
    function Load(const BinaryPath: String): Boolean;

    { Find variable by name }
    function FindVariable(const Name: String; out VarInfo: TVariableInfo): Boolean;

    { Find variable with scope awareness (checks locals first, then globals) }
    function FindVariableWithScope(const Name: String; RIP: QWord;
                                   out VarInfo: TVariableInfo): Boolean;

    { Find type by ID }
    function FindType(TypeID: TTypeID; out TypeInfo: TTypeInfo): Boolean;

    { Get list of all global variables }
    function GetGlobalVariables: TStringArray;

    { Get target architecture from debug info }
    function GetTargetArch: TTargetArch;

    { Get pointer size }
    function GetPointerSize: Byte;

    { True when the producer set OPDF_FLAG_DYNARRAY_LEN32 in the header:
      dynamic arrays carry a [refcount: Int32][length: Int32] header and
      the element count is the Int32 at data - 4.  When False the FPC
      convention applies: high index as SizeInt at data - PointerSize. }
    function DynArrayLen32: Boolean;

    { True when the producer set OPDF_FLAG_LEN64: the element count of a
      dynamic array is the Int64 at data - 8.  Checked before
      DynArrayLen32. }
    function DynArrayLen64: Boolean;

    { Find address for source line }
    function FindAddressByLine(const FileName: String; LineNum: Cardinal;
                              out Address: QWord): Boolean;

    { Find source line for address }
    function FindLineByAddress(Address: QWord; out LineInfo: TLineInfo): Boolean;

    { Get all line entries for a file }
    function GetFileLineEntries(const FileName: String): TLineInfoArray;

    { Find function by address }
    function FindFunctionByAddress(Address: QWord; out FuncInfo: TFunctionInfo): Boolean;

    { Get immediate local variables and parameters of the current function }
    function GetScopeLocals(RIP: QWord): TVariableInfoArray;

    { Get locals including enclosing (parent) scope variables for nested procedures }
    function GetScopeLocalsWithParents(RIP: QWord): TVariableInfoArray;

    { Find function entry address by name (case-insensitive) }
    function FindFunctionByName(const Name: String;
      out FuncInfo: TFunctionInfo): Boolean;

    { Find a compile-time constant by name }
    function FindConstant(const Name: String; out ConstInfo: TConstantInfo): Boolean;

    { Find a type by name (case-insensitive) }
    function FindTypeByName(const Name: String; out TypeInfo: TTypeInfo): Boolean;

    { Set ASLR/PIE slide offset. All OPDF addresses are adjusted by this
      value: runtime_addr = opdf_addr + Slide. For non-PIE binaries the
      slide is 0. Call after Load and before any address lookups. }
    procedure SetSlide(ASlide: QWord);

    { Find unwind entry for an address. Returns a resolved TUnwindEntry
      with IsValid=True if unwind rules exist for this address, or
      IsValid=False if no unwind info covers this address (caller should
      fall back to frame-pointer-based walking). }
    function FindUnwindEntry(Address: QWord; out Entry: TUnwindEntry): Boolean;

    { Find the runtime address of an RTL helper the debugger may inject (e.g.
      _StringRelease).  Returns False when the producer emitted no matching
      recRuntimeHelper record (older binaries) — callers must degrade
      gracefully.  The returned address already has the ASLR slide applied. }
    function FindRuntimeHelper(Kind: TRuntimeHelperKind;
      out Address: QWord): Boolean;
  end;

  { Architecture Adapter Port - Architecture-specific operations }
  IArchAdapter = interface
    ['{45678901-4567-4567-4567-456789012345}']

    { Get pointer size in bytes (4 or 8) }
    function GetPointerSize: Byte;

    { Get word size in bytes }
    function GetWordSize: Byte;

    { Read pointer from memory (handles 32-bit vs 64-bit) }
    function ReadPointer(Address: QWord; out Ptr: QWord): Boolean;

    { Get calling convention for this architecture }
    function GetDefaultCallingConvention: TCallingConvention;
  end;

  {===================================================================}
  { PRIMARY PORT - Application/UI uses this interface                }
  {===================================================================}

  { Command Handler Port - Core debugger engine interface }
  ICommandHandler = interface
    ['{12345678-1234-1234-1234-123456789012}']

    { Session management }
    function LoadProgram(const BinaryPath: String): Boolean;
    function SetCommandLineArgs(const Args: array of String): Boolean;
    function Attach(PID: Integer): Boolean;
    function Detach: Boolean;

    { Execution control }
    function Run: Boolean;
    function Continue: Boolean;
    function Step: Boolean;
    function StepLine: Boolean;
    function StepInto: Boolean;
    function StepOver: Boolean;
    function StepOut: Boolean;
    function Pause: Boolean;

    { Breakpoints }
    function SetBreakpoint(const Location: String): TBreakpointHandle;
    function RemoveBreakpoint(Handle: TBreakpointHandle): Boolean;

    { Inspection }
    function EvaluateExpression(const Expr: String): TVariableValue;
    function GetLocalVariables: TVariableValueArray;
    function GetCallStack(Limit: Integer = 0): TStringArray;

    { State query }
    function GetState: TDebuggerState;
  end;

{ Global verbose flag — controls [DEBUG] and internal [INFO] message output.
  Set to True via the 'verbose on' command to enable diagnostic output. }
var
  gVerbose: Boolean = False;

implementation

end.
