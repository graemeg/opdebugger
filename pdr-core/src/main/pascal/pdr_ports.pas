{
  PDR Debugger - Port Interfaces (Hexagonal Architecture)

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit defines the interfaces (ports) for the debugger's hexagonal architecture.
}
unit pdr_ports;

interface

uses
  Classes, SysUtils, opdf_types;

const
  { Indexes into TRegisters.R }
  X86_RAX = 0;
  X86_RBX = 1;
  X86_RCX = 2;
  X86_RDX = 3;
  X86_RSI = 4;
  X86_RDI = 5;
  X86_RBP = 6;
  X86_R8 = 7;
  X86_R9 = 8;
  X86_R10 = 9;
  X86_R11 = 10;
  X86_R12 = 11;
  X86_R13 = 12;
  X86_R14 = 13;
  X86_R15 = 14;
  I386_EAX = 0;
  I386_EBX = 1;
  I386_ECX = 2;
  I386_EDX = 3;
  I386_ESI = 4;
  I386_EDI = 5;
  I386_EBP = 6;
  A64_FP = 29;
  A64_LR = 30;

type
  { Debugger state }
  TDebuggerState = (
    dsIdle,        // Not attached to any process
    dsRunning,     // Process is running
    dsPaused,      // Process is paused at breakpoint or by user
    dsTerminated   // Process has exited
  );

  { The instruction sets pdr knows.  The OS adapter reports the one the
    debuggee runs on (IProcessController.GetCpuArch), and the engine picks the
    matching IArchAdapter from it, so nothing above the adapters depends on
    the CPU pdr itself was built for. }
  TCpuArch = (caX86_64, caI386, caAArch64, caARM);

  { CPU register values, the same record on every CPU.  R holds the general
    registers in the order of the X86_*, I386_* and A64_* index constants
    below (on AArch64 and ARM, R[N] is register N); SP, PC and Flags are
    their own fields everywhere.  What a register MEANS (the frame pointer,
    the first argument, the return value) is the IArchAdapter's business. }
  TRegisters = record
    R: array[0..31] of UInt64;
    SP: UInt64;
    PC: UInt64;
    Flags: UInt64;   // RFLAGS, EFLAGS, PSTATE (NZCV) or CPSR
  end;

  { Floating-point / SIMD register state: XMM0-15 (x86) or V0-31 (AArch64)
    in V; MXCSR or FPCR in Control, FPSR in Status. }
  TFPRegisters = record
    V: array[0..31] of array[0..15] of Byte;
    Control: UInt32;
    Status: UInt32;
  end;

  { Breakpoint handle }
  TBreakpointHandle = Int;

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
    tcSet,            // Set type (bitfield over ordinal/enum base)
    tcWeakRef         // [Weak] slot: holds a weak box naming a PointerTo value
  );

  TDebuggerField = record
    Name: String;
    TypeID: TTypeID;
    Offset: UInt32;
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
    ReadOffset: UInt64;          // Byte offset in instance (if ReadKind=pakField)
    WriteOffset: UInt64;         // Byte offset in instance (if WriteKind=pakField)
    ReadMethodName: String;     // Getter method name (if ReadKind=pakMethod)
    WriteMethodName: String;    // Setter method name (if WriteKind=pakMethod)
  end;
  TDebuggerPropertyArray = array of TDebuggerProperty;

  TDebuggerClassVar = record
    Name:    String;
    TypeID:  TTypeID;
    Address: UInt64;
  end;
  TDebuggerClassVarArray = array of TDebuggerClassVar;

  TDebuggerClassConst = record
    Name:     String;
    TypeID:   TTypeID;
    Kind:     Byte;      // TConstantKind ordinal value
    OrdValue: Int64;     // For ckOrd, ckNil
    DblValue: Float64;    // For ckFloat
    StrValue: String;    // For ckString, ckWideStr (UTF-8 encoded)
  end;
  TDebuggerClassConstArray = array of TDebuggerClassConst;

  TDebuggerClass = record
    ParentTypeID: TTypeID;
    VMTAddress: UInt64;
    InstanceSize: UInt32;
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
    TotalSize: UInt32;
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
    Size: UInt32;
    IsSigned: Boolean;
    SubKind: Byte;         // TOPDFPrimitiveSubKind (0=integer, 1=bool, 2=char, 3=widechar, 4=float, 5=currency)
    Category: TTypeCategory;
    // String-specific
    MaxLength: Byte;  // For ShortString: max length (0-255)
    // AnsiString / UnicodeString / WideString header layout (compiler-emitted,
    // signed offsets from the runtime data pointer to each header field)
    StrLengthOffset: Int16;
    StrRefCountOffset: Int16;
    StrCodePageOffset: Int16;
    StrElementSizeOffset: Int16;
    // Utf8String: capacity offset (not present in recAnsiStr)
    StrCapacityOffset: Int16;
    // Pointer-specific
    PointerTo: TTypeID; // For pointers: the type ID of the pointed-to type;
                        // for a weak reference: the class or interface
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
    SetLowerBound: Int32;       // Lowest ordinal value (bit 0 position)
  end;

  { Variable information }
  TVariableInfo = record
    Name: String;
    TypeID: TTypeID;
    Address: UInt64;
    LocationExpr: Byte;      // For stack-based: 0=global, 1=RBP-relative, 5=open-array
    LocationData: Int32;   // For stack-based: RBP offset
    CompanionData: Int32;  // Open-array (LocationExpr=5): companion _high slot RBP offset
    CompanionAddr: UInt64;    // Open-array: resolved absolute address of the _high slot
    IsParameter: Boolean;    // A routine's parameter (a local of its scope otherwise)
  end;

  { Variable value (evaluated) }
  TVariableValue = record
    Name: String;
    TypeName: String;
    Value: String;       // Formatted display value
    Address: UInt64;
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
    Address: UInt64;
    FileName: String;
    LineNumber: UInt32;
    ColumnNumber: UInt16;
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
    ErrorCode:  Int;   { the runtime error's code (0 for an exception) }
    ClassName:  String;    { Exception class name, e.g. 'EAccessViolation' }
    Message:    String;    { FMessage value (may be empty) }
    RaiseAddr:  UInt64;     { Address passed to fpc_raiseexception }
    SourceFile: String;    { Source file of the raise site (may be empty) }
    SourceLine: Int;   { Source line of the raise site (0 if unknown) }
  end;

  { Function information for callstack }
  TFunctionInfo = record
    Name: String;
    LowPC: UInt64;
    HighPC: UInt64;
  end;

  { Resolved unwind entry — the active rules for a given address.
    CFA (Canonical Frame Address) is the stack pointer value at the
    call site. Return address lives at [CFA - PtrSize]. }
  TUnwindEntry = record
    IsValid: Boolean;
    CFARegister: Byte;     { 0 = RBP/EBP, 1 = RSP/ESP }
    CFAOffset: Int16;   { CFA = Register + CFAOffset }
    RetAddrOffset: Int16; { return address at [CFA + RetAddrOffset] }
    SavedBPOffset: Int16; { saved frame pointer at [CFA + SavedBPOffset] }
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
    Index: Int;
    FunctionName: String;
    FileName: String;
    LineNumber: Int;
    Address: UInt64;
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
    { Launch program under debugger control }
    function Launch(const BinaryPath: String): Boolean;

    { Attach to running process }
    function Attach(PID: Int): Boolean;

    { Detach from process }
    function Detach: Boolean;

    { Continue execution }
    function Resume: Boolean;

    { Single step }
    function Step: Boolean;

    { Read memory from target process }
    function ReadMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;

    { Write memory to target process }
    function WriteMemory(Address: UInt64; Size: UInt32; Buffer: Pointer): Boolean;

    { Get CPU registers }
    { The instruction set of the debuggee }
    function GetCpuArch(): TCpuArch;

    { End the debuggee at once and reap it; False when there is none }
    function KillProcess(): Boolean;

    function GetRegisters(out Regs: TRegisters): Boolean;

    { Set CPU registers }
    function SetRegisters(const Regs: TRegisters): Boolean;

    { Set breakpoint at address }
    function SetBreakpoint(Address: UInt64): Boolean;

    { Remove breakpoint }
    function RemoveBreakpoint(Address: UInt64): Boolean;

    { Get current instruction pointer }
    function GetCurrentAddress: UInt64;

    { Get frame base pointer (RBP) for stack frame access }
    function GetFrameBasePointer: UInt64;

    { Get address of last breakpoint hit (before handling) }
    function GetLastBreakpointAddress: UInt64;

    { Get frame base pointer saved at last breakpoint hit (before single-step) }
    function GetLastBreakpointRBP: UInt64;

    { Set command-line arguments for program }
    function SetCommandLineArgs(const Args: array of String): Boolean;

    { Hardware watchpoints }
    function SetWatchpoint(Address: UInt64; Size: Byte;
      WatchType: TWatchpointType): Int;   { returns slot 0-3, or -1 on error }
    function ClearWatchpoint(Slot: Int): Boolean;
    function GetFiredWatchpoint: Int;      { returns slot 0-3, or -1 if none }

    { Method call injection — executes a method in the stopped process.
      Saves/restores all registers. Uses INT3 sentinel for return detection.
      MethodAddr: entry point of the method to call
      SelfPtr: object instance pointer (passed in RDI)
      ManagedReturn: if True, allocates hidden result buffer in RSI
      RetValue: return value from RAX (ordinals) or result buffer address (managed)
      Returns True on success, False on timeout or error }
    function InjectCall(MethodAddr, SelfPtr: UInt64;
      ManagedReturn: Boolean; out RetValue: UInt64): Boolean;

    { Send interrupt signal to stop a running process }
    function SendInterrupt: Boolean;

    { Get the runtime load base address for PIE/ASLR binaries.
      Call after Launch/Attach while the process is stopped.
      Returns 0 if the binary is not PIE or on error. }
    function GetLoadBase(const BinaryPath: String): UInt64;

    { Get the thread-local storage (TLS) base address for the current thread.
      Used to resolve threadvar locations (LocationExpr = 4).
      Returns 0 if TLS is not available or on error. }
    function GetTLSBase: UInt64;
  end;

  { Debug Info Reader Port - Format-specific debug info reading }
  IDebugInfoReader = interface
    { Load debug information from file }
    function Load(const BinaryPath: String): Boolean;

    { Find variable by name }
    function FindVariable(const Name: String; out VarInfo: TVariableInfo): Boolean;

    { Find variable with scope awareness (checks locals first, then globals) }
    function FindVariableWithScope(const Name: String; RIP: UInt64;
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
    function FindAddressByLine(const FileName: String; LineNum: UInt32;
                              out Address: UInt64): Boolean;

    { Find source line for address }
    function FindLineByAddress(Address: UInt64; out LineInfo: TLineInfo): Boolean;

    { Get all line entries for a file }
    function GetFileLineEntries(const FileName: String): TLineInfoArray;

    { Find function by address }
    function FindFunctionByAddress(Address: UInt64; out FuncInfo: TFunctionInfo): Boolean;

    { Get immediate local variables and parameters of the current function }
    function GetScopeLocals(RIP: UInt64): TVariableInfoArray;

    { Get locals including enclosing (parent) scope variables for nested procedures }
    function GetScopeLocalsWithParents(RIP: UInt64): TVariableInfoArray;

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
    procedure SetSlide(ASlide: UInt64);

    { Find unwind entry for an address. Returns a resolved TUnwindEntry
      with IsValid=True if unwind rules exist for this address, or
      IsValid=False if no unwind info covers this address (caller should
      fall back to frame-pointer-based walking). }
    function FindUnwindEntry(Address: UInt64; out Entry: TUnwindEntry): Boolean;

    { Find the runtime address of an RTL helper the debugger may inject (e.g.
      _StringRelease).  Returns False when the producer emitted no matching
      recRuntimeHelper record (older binaries) — callers must degrade
      gracefully.  The returned address already has the ASLR slide applied. }
    function FindRuntimeHelper(Kind: TRuntimeHelperKind;
      out Address: UInt64): Boolean;
  end;

  { Architecture Adapter Port - what the registers and the stack mean on one
    instruction set.  The engine asks these questions instead of reading
    named registers, so it holds no CPU-specific code. }
  IArchAdapter = interface
    { The instruction set described }
    function GetArch(): TCpuArch;

    { Get pointer size in bytes (4 or 8) }
    function GetPointerSize(): Byte;

    { Get word size in bytes }
    function GetWordSize(): Byte;

    { Read pointer from memory (handles 32-bit vs 64-bit) }
    function ReadPointer(Address: UInt64; out Ptr: UInt64): Boolean;

    { Get calling convention for this architecture }
    function GetDefaultCallingConvention(): TCallingConvention;

    { The frame pointer: RBP, EBP, X29 or R11 }
    function GetFramePointer(const Regs: TRegisters): UInt64;

    { Argument N, counted from 0, of a routine stopped at its entry }
    function GetArgument(const Regs: TRegisters; N: Int; out Value: UInt64): Boolean;

    { The address the routine stopped in returns to.  AtEntry: stopped on its
      first instruction, the frame not yet built (the address is then in the
      link register, or on top of the stack); otherwise it is read from the
      frame record the frame pointer addresses. }
    function GetReturnAddress(const Regs: TRegisters; AtEntry: Boolean;
      out Addr: UInt64): Boolean;

    { The caller of a routine stopped AStep instructions into its entry, with
      no frame built: the return address, and AStackPtr moved past it }
    function GetCallerAtEntry(const Regs: TRegisters; AStep: Int;
      var AStackPtr: UInt64; out RetAddr: UInt64): Boolean;

    { How many instructions into a routine's entry a stop may be reported
      while its frame is still unbuilt: 1 on x86 (the stop can land after
      push of the frame pointer), 0 where the entry itself is the only case }
    function GetEntryStepLimit(): Int;

    { Unwind the frame-pointer frame stopped in, as its epilogue would, and
      put AValue in the result register when AHasValue }
    function PopFrame(var Regs: TRegisters; AValue: Int64;
      AHasValue: Boolean): Boolean;

    { Whether one instruction step from ABefore to AAfter entered a call; if
      so, the address it returns to and the stack pointer it returns with }
    function IsCallInto(const ABefore, AAfter: TRegisters;
      out AReturnAddr, AReturnSP: UInt64): Boolean;

    { The registers as display lines, for 'info registers' }
    function FormatRegisters(const Regs: TRegisters): TStringArray;
  end;

  {===================================================================}
  { PRIMARY PORT - Application/UI uses this interface                }
  {===================================================================}

  { Command Handler Port - Core debugger engine interface }
  ICommandHandler = interface
    { Session management }
    function LoadProgram(const BinaryPath: String): Boolean;
    function SetCommandLineArgs(const Args: array of String): Boolean;
    function Attach(PID: Int): Boolean;
    function Detach: Boolean;

    { Execution control }
    function Run: Boolean;
    function Resume: Boolean;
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
    function GetCallStack(Limit: Int = 0): TStringArray;

    { State query }
    function GetState: TDebuggerState;
  end;

{ Global verbose flag — controls [DEBUG] and internal [INFO] message output.
  Set to True via the 'verbose on' command to enable diagnostic output. }
var
  gVerbose: Boolean = False;

{ The zero value of a TVariableInfo, to reset one (Blaise has no Default(T):
  a function that never assigns Result returns the zero value). }
function EmptyVariableInfo(): TVariableInfo;

implementation

function EmptyVariableInfo(): TVariableInfo;
begin
end;

end.
