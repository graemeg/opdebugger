{
  ELF Section Reader - Minimal ELF64 parser for extracting sections

  Copyright (c) 2025 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  This unit provides functionality to extract named sections from
  ELF binaries, used to read embedded OPDF debug data from the
  .opdf section.
}
unit elf_reader;

interface

uses
  SysUtils, Streams, opdf_streams;

type
  { Minimal ELF section reader }
  TELFSectionReader = class
  public
    { Check if a file is an ELF binary by reading magic bytes }
    static function IsELFBinary(const FilePath: String): Boolean;

    { Extract a named section from an ELF binary.
      Returns a TMemoryInputStream containing the section data, or nil if not found.
      Caller owns the returned stream. }
    static function ExtractSection(const BinaryPath: String;
      const SectionName: String): TMemoryInputStream;

    { Find a symbol's virtual address by name in the ELF .symtab section.
      Returns the symbol's st_value (virtual address), or 0 if not found.
      Comparison is case-insensitive (FPC emits uppercase aliases). }
    static function FindSymbolAddress(const BinaryPath: String;
      const SymbolName: String): UInt64;

    { Read the ELF e_type field.
      Returns 2 (ET_EXEC) for non-PIE, 3 (ET_DYN) for PIE, or 0 on error. }
    static function GetELFType(const BinaryPath: String): UInt16;
  end;

implementation

const
  { ELF magic bytes }
  ELF_MAGIC: array[0..3] of Byte = ($7F, $45, $4C, $46); { 0x7F 'E' 'L' 'F' }

  { ELF class }
  ELFCLASS64 = 2;

  { ELF section types }
  SHT_SYMTAB = 2;

type
  { ELF64 header (relevant fields only) }
  TElf64Header = packed record
    e_ident: array[0..15] of Byte;  { Magic number and other info }
    e_type: UInt16;                    { Object file type }
    e_machine: UInt16;                 { Architecture }
    e_version: UInt32;             { Object file version }
    e_entry: UInt64;                  { Entry point virtual address }
    e_phoff: UInt64;                  { Program header table file offset }
    e_shoff: UInt64;                  { Section header table file offset }
    e_flags: UInt32;               { Processor-specific flags }
    e_ehsize: UInt16;                  { ELF header size in bytes }
    e_phentsize: UInt16;               { Program header table entry size }
    e_phnum: UInt16;                   { Program header table entry count }
    e_shentsize: UInt16;               { Section header table entry size }
    e_shnum: UInt16;                   { Section header table entry count }
    e_shstrndx: UInt16;                { Section header string table index }
  end;

  { ELF64 symbol table entry }
  TElf64Sym = packed record
    st_name  : UInt32;               { Symbol name (string table index) }
    st_info  : Byte;                   { Symbol type and binding }
    st_other : Byte;                   { Symbol visibility }
    st_shndx : UInt16;                   { Section index }
    st_value : UInt64;                  { Symbol value (virtual address) }
    st_size  : UInt64;                  { Symbol size }
  end;

  { ELF64 section header }
  TElf64SectionHeader = packed record
    sh_name: UInt32;               { Section name (string table index) }
    sh_type: UInt32;               { Section type }
    sh_flags: UInt64;                 { Section flags }
    sh_addr: UInt64;                  { Section virtual addr at execution }
    sh_offset: UInt64;                { Section file offset }
    sh_size: UInt64;                  { Section size in bytes }
    sh_link: UInt32;               { Link to another section }
    sh_info: UInt32;               { Additional section information }
    sh_addralign: UInt64;             { Section alignment }
    sh_entsize: UInt64;               { Entry size if section holds table }
  end;

{ TELFSectionReader }

static function TELFSectionReader.IsELFBinary(const FilePath: String): Boolean;
var
  F: TFileInputStream;
  Magic: array[0..3] of Byte;
begin
  Result := False;

  if not FileExists(FilePath) then
    Exit;

  try
    F := TFileInputStream.Create(FilePath);
    try
      if F.Size() < SizeOf(TElf64Header) then
        Exit;
      ReadExact(F, @Magic, 4);
      Result := (Magic[0] = ELF_MAGIC[0]) and
                (Magic[1] = ELF_MAGIC[1]) and
                (Magic[2] = ELF_MAGIC[2]) and
                (Magic[3] = ELF_MAGIC[3]);
    finally
      F.Free();
    end;
  except
    Result := False;
  end;
end;

static function TELFSectionReader.ExtractSection(const BinaryPath: String;
  const SectionName: String): TMemoryInputStream;
var
  F: TFileInputStream;
  Header: TElf64Header;
  SecHeader: TElf64SectionHeader;
  StrSecHeader: TElf64SectionHeader;
  StrTable: array of Byte;
  SecName: String;
  I: Int;
  NameIdx: UInt32;
begin
  Result := nil;

  if not FileExists(BinaryPath) then
    Exit;

  try
    F := TFileInputStream.Create(BinaryPath);
    try
      { Read ELF header }
      if F.Size() < SizeOf(TElf64Header) then
        Exit;
      ReadExact(F, @Header, SizeOf(Header));

      { Validate ELF magic and class }
      if (Header.e_ident[0] <> ELF_MAGIC[0]) or
         (Header.e_ident[1] <> ELF_MAGIC[1]) or
         (Header.e_ident[2] <> ELF_MAGIC[2]) or
         (Header.e_ident[3] <> ELF_MAGIC[3]) then
        Exit;

      { Only support ELF64 }
      if Header.e_ident[4] <> ELFCLASS64 then
        Exit;

      { Validate section header info }
      if (Header.e_shoff = 0) or (Header.e_shnum = 0) or
         (Header.e_shstrndx >= Header.e_shnum) then
        Exit;

      { Read the section header string table section header }
      F.Seek(Int64(Header.e_shoff) + (Header.e_shstrndx * Header.e_shentsize), soBeginning);
      ReadExact(F, @StrSecHeader, SizeOf(StrSecHeader));

      { Read the string table contents }
      SetLength(StrTable, StrSecHeader.sh_size);
      F.Seek(Int64(StrSecHeader.sh_offset), soBeginning);
      ReadExact(F, @StrTable[0], Int(StrSecHeader.sh_size));

      { Scan all section headers looking for our section }
      for I := 0 to Header.e_shnum - 1 do
      begin
        F.Seek(Int64(Header.e_shoff) + (I * Header.e_shentsize), soBeginning);
        ReadExact(F, @SecHeader, SizeOf(SecHeader));

        NameIdx := SecHeader.sh_name;
        if NameIdx >= Length(StrTable) then
          Continue;

        { Extract null-terminated section name from string table }
        SecName := '';
        while (NameIdx < UInt32(Length(StrTable))) and (StrTable[NameIdx] <> 0) do
        begin
          SecName := SecName + Chr(StrTable[NameIdx]);
          Inc(NameIdx);
        end;

        { Check if this is the section we want }
        if SecName = SectionName then
        begin
          if SecHeader.sh_size = 0 then
            Exit;

          { Read section contents into memory stream }
          F.Seek(Int64(SecHeader.sh_offset), soBeginning);
          Result := TMemoryInputStream.Create(ReadBytes(F, Int(SecHeader.sh_size)));
          Exit;
        end;
      end;
    finally
      F.Free();
    end;
  except
    Result := nil;
  end;
end;

static function TELFSectionReader.FindSymbolAddress(const BinaryPath: String;
  const SymbolName: String): UInt64;
var
  F: TFileInputStream;
  Header: TElf64Header;
  SecHeader, StrSecHeader: TElf64SectionHeader;
  SymEntry: TElf64Sym;
  StrTable: array of Byte;
  I, J: Int;
  NumSymbols: Int;
  NameIdx: UInt32;
  Name: String;
  UpperSymName: String;
begin
  Result := 0;

  if not FileExists(BinaryPath) then
    Exit;

  UpperSymName := UpperCase(SymbolName);

  try
    F := TFileInputStream.Create(BinaryPath);
    try
      { Read ELF header }
      if F.Size() < SizeOf(TElf64Header) then
        Exit;
      ReadExact(F, @Header, SizeOf(Header));

      { Validate ELF magic and class }
      if (Header.e_ident[0] <> ELF_MAGIC[0]) or
         (Header.e_ident[1] <> ELF_MAGIC[1]) or
         (Header.e_ident[2] <> ELF_MAGIC[2]) or
         (Header.e_ident[3] <> ELF_MAGIC[3]) then
        Exit;

      if Header.e_ident[4] <> ELFCLASS64 then
        Exit;

      if (Header.e_shoff = 0) or (Header.e_shnum = 0) then
        Exit;

      { Scan section headers for SHT_SYMTAB }
      for I := 0 to Header.e_shnum - 1 do
      begin
        F.Seek(Int64(Header.e_shoff) + (I * Header.e_shentsize), soBeginning);
        ReadExact(F, @SecHeader, SizeOf(SecHeader));

        if SecHeader.sh_type <> SHT_SYMTAB then
          Continue;

        { Found .symtab — read associated string table (sh_link) }
        if SecHeader.sh_link >= Header.e_shnum then
          Exit;

        F.Seek(Int64(Header.e_shoff) + (SecHeader.sh_link * Header.e_shentsize), soBeginning);
        ReadExact(F, @StrSecHeader, SizeOf(StrSecHeader));

        SetLength(StrTable, StrSecHeader.sh_size);
        F.Seek(Int64(StrSecHeader.sh_offset), soBeginning);
        ReadExact(F, @StrTable[0], Int(StrSecHeader.sh_size));

        { Iterate symbol entries }
        NumSymbols := Int(SecHeader.sh_size div SizeOf(TElf64Sym));
        for J := 0 to NumSymbols - 1 do
        begin
          F.Seek(Int64(SecHeader.sh_offset) + (J * SizeOf(TElf64Sym)), soBeginning);
          ReadExact(F, @SymEntry, SizeOf(SymEntry));

          NameIdx := SymEntry.st_name;
          if NameIdx >= UInt32(Length(StrTable)) then
            Continue;

          { Extract null-terminated symbol name }
          Name := '';
          while (NameIdx < UInt32(Length(StrTable))) and (StrTable[NameIdx] <> 0) do
          begin
            Name := Name + Chr(StrTable[NameIdx]);
            Inc(NameIdx);
          end;

          { Case-insensitive comparison }
          if UpperCase(Name) = UpperSymName then
          begin
            Result := SymEntry.st_value;
            Exit;
          end;
        end;

        { Only process first .symtab section }
        Break;
      end;
    finally
      F.Free();
    end;
  except
    Result := 0;
  end;
end;

static function TELFSectionReader.GetELFType(const BinaryPath: String): UInt16;
var
  F: TFileInputStream;
  Header: TElf64Header;
begin
  Result := 0;

  if not FileExists(BinaryPath) then
    Exit;

  try
    F := TFileInputStream.Create(BinaryPath);
    try
      if F.Size() < SizeOf(TElf64Header) then
        Exit;
      ReadExact(F, @Header, SizeOf(Header));

      if (Header.e_ident[0] <> ELF_MAGIC[0]) or
         (Header.e_ident[1] <> ELF_MAGIC[1]) or
         (Header.e_ident[2] <> ELF_MAGIC[2]) or
         (Header.e_ident[3] <> ELF_MAGIC[3]) then
        Exit;

      if Header.e_ident[4] <> ELFCLASS64 then
        Exit;

      Result := Header.e_type;
    finally
      F.Free();
    end;
  except
    Result := 0;
  end;
end;

end.
