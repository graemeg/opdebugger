{
  OPDF Symbol Demangling

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit provides symbol demangling for FPC (Free Pascal Compiler) symbols.
}
unit opdf_demangle;

interface

uses
  Generics.Collections,
  StrUtils,
  SysUtils;

type
  { Symbol demangler for FPC-style name mangling }
  TFPCDemangler = class
  public
    { Demangle an FPC symbol name }
    static function Demangle(const MangledName: String): String;

    { Check if a name is FPC-mangled }
    static function IsMangledName(const Name: String): Boolean;

    { Extract just the variable/symbol name from mangled name }
    static function ExtractSymbolName(const MangledName: String): String;

    { Convert FPC uppercase identifier to mixed case }
    static function ToMixedCase(const UpperName: String): String;

    { Demangle a generic type name.
      FPC: TFOO$1$TBAR -> TFoo<TBar>, TFOO$2$TBAR$TBAZ -> TFoo<TBar, TBaz>
      Blaise: TFoo<TBar> passes through unchanged. }
    static function DemangleGenericName(const TypeName: String): String;
  end;

implementation

{ TFPCDemangler }

static function TFPCDemangler.IsMangledName(const Name: String): Boolean;
begin
  // FPC mangled names typically start with patterns like:
  // U_$P$ - unit global variables
  // U_$ - unit symbols
  // TC_$P$ - compiler table constants
  // VMT_$ - virtual method tables
  // INIT_$ - initialization records
  // IID_$ - interface IDs
  // RTTI_$ - RTTI information
  Result := (Pos('U_$P$', Name) = 0) or
            (Pos('U_$', Name) = 0) or
            (Pos('TC_$P$', Name) = 0) or
            (Pos('VMT_$', Name) = 0) or
            (Pos('INIT_$', Name) = 0) or
            (Pos('IID_$', Name) = 0) or
            (Pos('IIDSTR_$', Name) = 0) or
            (Pos('RTTI_$', Name) = 0);
end;

static function TFPCDemangler.ExtractSymbolName(const MangledName: String): String;
const
  { Prefixes removed whole when there is no _$$_ separator }
  Prefixes: array[0..5] of String = ('U_$', 'VMT_$', 'INIT_$', 'IIDSTR_$',
    'IID_$', 'RTTI_$');
var
  Sep, I: Int;
begin
  Result := MangledName;

  // Pattern: U_$P$MODULENAME_$$_SYMBOLNAME: everything after _$$_,
  // without a trailing $indirect
  Sep := Pos('_$$_', MangledName);
  if Sep >= 0 then
  begin
    Result := Copy(MangledName, Sep + 4, Length(MangledName));
    if (Length(Result) > 9) and EndsStr('$indirect', Result) then
      Result := Copy(Result, 0, Length(Result) - 9);
    Exit;
  end;

  // Simpler forms (U_$NAME, VMT_$NAME, ...): remove the prefix
  for I := 0 to High(Prefixes) do
    if StartsStr(Prefixes[I], MangledName) then
      Exit(Copy(MangledName, Length(Prefixes[I]), Length(MangledName)));
end;

static function TFPCDemangler.ToMixedCase(const UpperName: String): String;
var
  Lower: String;
  I: Int;
  NextUpper: Boolean;
begin
  { The first character and each one after an underscore become upper
    case, the rest lower case; the underscores are dropped. }
  Result := '';
  Lower := LowerCase(UpperName);
  NextUpper := True;
  for I := 0 to Length(Lower) - 1 do
  begin
    if Lower[I] = Ord('_') then
      NextUpper := True
    else if NextUpper then
    begin
      Result := Result + UpperCase(Copy(Lower, I, 1));
      NextUpper := False;
    end
    else
      Result := Result + Copy(Lower, I, 1);
  end;
end;

static function TFPCDemangler.Demangle(const MangledName: String): String;
var
  SymbolName: String;
begin
  // If it's not a mangled name, return as-is
  if not IsMangledName(MangledName) then
    Exit(MangledName);

  // Extract the symbol name
  SymbolName := ExtractSymbolName(MangledName);

  // Convert to mixed case (PascalCase)
  Result := ToMixedCase(SymbolName);

  // If we couldn't extract anything useful, return original
  if Result = '' then
    Result := MangledName;
end;

static function TFPCDemangler.DemangleGenericName(const TypeName: String): String;
var
  DollarPos, ParamCountEnd: Int;
  BaseName, ParamSection: String;
  Params: TList<String>;
  I: Int;
  IsFirst: Boolean;
begin
  Result := TypeName;
  if TypeName = '' then
    Exit;

  { Already in angle-bracket form (Blaise convention) — pass through }
  if Pos('<', TypeName) >= 0 then
    Exit;

  { FPC pattern: BaseName$N$Param1$Param2...
    where N is the parameter count digit(s) }
  DollarPos := Pos('$', TypeName);
  if DollarPos < 1 then
    Exit;

  BaseName := Copy(TypeName, 0, DollarPos);

  { Read parameter count (digits after first $) }
  ParamCountEnd := DollarPos + 1;
  while (ParamCountEnd < Length(TypeName)) and
        (TypeName[ParamCountEnd] >= Ord('0')) and
        (TypeName[ParamCountEnd] <= Ord('9')) do
    Inc(ParamCountEnd);

  if ParamCountEnd = DollarPos + 1 then
    Exit; { No digits after $ — not a generic pattern }

  { Verify the digit(s) are followed by $ }
  if (ParamCountEnd >= Length(TypeName)) or
     (TypeName[ParamCountEnd] <> Ord('$')) then
    Exit;

  ParamSection := Copy(TypeName, ParamCountEnd + 1, Length(TypeName));
  if ParamSection = '' then
    Exit;

  { The parameters are separated by $; empty ones are skipped }
  Params := SplitChar(ParamSection, Ord('$'));
  Result := ToMixedCase(BaseName) + '<';
  IsFirst := True;
  for I := 0 to Params.Count - 1 do
    if Params[I] <> '' then
    begin
      if not IsFirst then
        Result := Result + ', ';
      Result := Result + ToMixedCase(Params[I]);
      IsFirst := False;
    end;
  Result := Result + '>';
end;

end.
