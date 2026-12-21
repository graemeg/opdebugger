{
  PDR Debugger - Binary Format Abstraction Layer

  Copyright (c) 2025-2026 Graeme Geldenhuys

  SPDX-License-Identifier: BSD-3-Clause

  Abstracts binary file format reading behind a common interface so the
  debugger can load OPDF sections from ELF (Linux/FreeBSD), PE/COFF
  (Windows), and Mach-O (macOS) binaries without format-specific code
  leaking into the adapter layer.
}
unit pdr_binary;

interface

uses
  SysUtils, Streams, opdf_types, opdf_streams;

type
  TBinaryFormat = (bfUnknown, bfELF, bfPE, bfMachO);

  IBinaryReader = interface
    function ExtractSection(const Name: String): TMemoryInputStream;
    function FindSymbolAddress(const Name: String): UInt64;
    function GetPointerSize: Byte;
    function GetArchitecture: TTargetArch;
  end;

  { Detect binary format from the first bytes of a file or stream }
  function DetectBinaryFormat(const FilePath: String): TBinaryFormat;
  function DetectBinaryFormatFromStream(AStream: TFileInputStream): TBinaryFormat;

  { Factory: create the appropriate reader for a binary file.
    Returns nil if the format is unrecognised or the file cannot be opened. }
  function CreateBinaryReader(const FilePath: String): IBinaryReader;


{ ====================================================================
  ELF Reader — supports ELF32 and ELF64
  ==================================================================== }
type
  TELFBinaryReader = class(TObject, IBinaryReader)
  private
    FFilePath: String;
    FStream: TFileInputStream;
    FIs64Bit: Boolean;

    { ELF64 structures }
    function ExtractSection64(const Name: String): TMemoryInputStream;
    function FindSymbolAddress64(const Name: String): UInt64;

    { ELF32 structures }
    function ExtractSection32(const Name: String): TMemoryInputStream;
    function FindSymbolAddress32(const Name: String): UInt64;
  public
    constructor Create(const AFilePath: String);
    destructor Destroy; override;
    function ExtractSection(const Name: String): TMemoryInputStream;
    function FindSymbolAddress(const Name: String): UInt64;
    function GetPointerSize: Byte;
    function GetArchitecture: TTargetArch;
  end;


{ ====================================================================
  PE/COFF Reader — supports PE32 and PE32+ (64-bit)
  ==================================================================== }
type
  TPEBinaryReader = class(TObject, IBinaryReader)
  private
    FFilePath: String;
    FStream: TFileInputStream;
    FIs64Bit: Boolean;
    FMachine: UInt16;
    FSectionHeaderOffset: Int64;
    FNumberOfSections: UInt16;
    FImageBase: UInt64;

    function ReadPEHeaders: Boolean;
    function FindSectionByName(const Name: String;
      out Offset: UInt64; out Size: UInt64): Boolean;
  public
    constructor Create(const AFilePath: String);
    destructor Destroy; override;
    function ExtractSection(const Name: String): TMemoryInputStream;
    function FindSymbolAddress(const Name: String): UInt64;
    function GetPointerSize: Byte;
    function GetArchitecture: TTargetArch;
    { The address the image is linked for (the optional header's
      ImageBase): OPDF addresses assume it, and a loader that places the
      image elsewhere (ASLR) slides them by the difference. }
    property ImageBase: UInt64 read FImageBase;
  end;


{ ====================================================================
  Mach-O Reader — supports 32-bit, 64-bit, and fat/universal binaries
  ==================================================================== }
type
  TMachOBinaryReader = class(TObject, IBinaryReader)
  private
    FFilePath: String;
    FStream: TFileInputStream;
    FIs64Bit: Boolean;
    FCPUType: UInt32;
    FBaseOffset: Int64;

    function FindSliceForHost(out SliceOffset, SliceSize: UInt64): Boolean;
    function ReadMachOHeaders: Boolean;
    function FindSection(const SegName, SectName: String;
      out Offset: UInt64; out Size: UInt64): Boolean;
  public
    constructor Create(const AFilePath: String);
    destructor Destroy; override;
    function ExtractSection(const Name: String): TMemoryInputStream;
    function FindSymbolAddress(const Name: String): UInt64;
    function GetPointerSize: Byte;
    function GetArchitecture: TTargetArch;
  end;


implementation

{ ====================================================================
  Constants and packed record types
  ==================================================================== }

const
  { ELF }
  ELF_MAGIC: array[0..3] of Byte = ($7F, $45, $4C, $46);
  ELFCLASS32 = 1;
  ELFCLASS64 = 2;
  SHT_SYMTAB = 2;

  { ELF machine types }
  EM_386     = 3;
  EM_ARM     = 40;
  EM_X86_64  = 62;
  EM_AARCH64 = 183;
  EM_PPC     = 20;
  EM_PPC64   = 21;

  { PE }
  PE_MAGIC: array[0..1] of Byte = ($4D, $5A);  { 'MZ' }
  PE_SIGNATURE: UInt32 = $00004550;            { 'PE\0\0' }
  PE_OPT_MAGIC_32  = $010B;
  PE_OPT_MAGIC_64  = $020B;

  { PE machine types }
  IMAGE_FILE_MACHINE_I386  = $014C;
  IMAGE_FILE_MACHINE_AMD64 = $8664;
  IMAGE_FILE_MACHINE_ARM   = $01C0;
  IMAGE_FILE_MACHINE_ARM64 = $AA64;

  { Mach-O }
  MH_MAGIC_32    = $FEEDFACE;
  MH_MAGIC_64    = $FEEDFACF;
  MH_CIGAM_32    = $CEFAEDFE;   { byte-swapped 32-bit }
  MH_CIGAM_64    = $CFFAEDFE;   { byte-swapped 64-bit }
  FAT_MAGIC      = $CAFEBABE;
  FAT_CIGAM      = $BEBAFECA;

  { Mach-O load command types }
  LC_SEGMENT     = $01;
  LC_SYMTAB      = $02;
  LC_SEGMENT_64  = $19;

  { Mach-O CPU types }
  CPU_TYPE_I386    = 7;
  CPU_TYPE_X86_64  = 7 or $01000000;
  CPU_TYPE_ARM     = 12;
  CPU_TYPE_ARM64   = 12 or $01000000;
  CPU_TYPE_POWERPC = 18;
  CPU_TYPE_POWERPC64 = 18 or $01000000;

type
  { ELF64 header }
  TElf64Header = packed record
    e_ident: array[0..15] of Byte;
    e_type: UInt16;
    e_machine: UInt16;
    e_version: UInt32;
    e_entry: UInt64;
    e_phoff: UInt64;
    e_shoff: UInt64;
    e_flags: UInt32;
    e_ehsize: UInt16;
    e_phentsize: UInt16;
    e_phnum: UInt16;
    e_shentsize: UInt16;
    e_shnum: UInt16;
    e_shstrndx: UInt16;
  end;

  TElf64SectionHeader = packed record
    sh_name: UInt32;
    sh_type: UInt32;
    sh_flags: UInt64;
    sh_addr: UInt64;
    sh_offset: UInt64;
    sh_size: UInt64;
    sh_link: UInt32;
    sh_info: UInt32;
    sh_addralign: UInt64;
    sh_entsize: UInt64;
  end;

  TElf64Sym = packed record
    st_name: UInt32;
    st_info: Byte;
    st_other: Byte;
    st_shndx: UInt16;
    st_value: UInt64;
    st_size: UInt64;
  end;

  { ELF32 header }
  TElf32Header = packed record
    e_ident: array[0..15] of Byte;
    e_type: UInt16;
    e_machine: UInt16;
    e_version: UInt32;
    e_entry: UInt32;
    e_phoff: UInt32;
    e_shoff: UInt32;
    e_flags: UInt32;
    e_ehsize: UInt16;
    e_phentsize: UInt16;
    e_phnum: UInt16;
    e_shentsize: UInt16;
    e_shnum: UInt16;
    e_shstrndx: UInt16;
  end;

  TElf32SectionHeader = packed record
    sh_name: UInt32;
    sh_type: UInt32;
    sh_flags: UInt32;
    sh_addr: UInt32;
    sh_offset: UInt32;
    sh_size: UInt32;
    sh_link: UInt32;
    sh_info: UInt32;
    sh_addralign: UInt32;
    sh_entsize: UInt32;
  end;

  TElf32Sym = packed record
    st_name: UInt32;
    st_value: UInt32;
    st_size: UInt32;
    st_info: Byte;
    st_other: Byte;
    st_shndx: UInt16;
  end;

  { PE/COFF structures }
  TPECOFFHeader = packed record
    Machine: UInt16;
    NumberOfSections: UInt16;
    TimeDateStamp: UInt32;
    PointerToSymbolTable: UInt32;
    NumberOfSymbols: UInt32;
    SizeOfOptionalHeader: UInt16;
    Characteristics: UInt16;
  end;

  TPESectionHeader = packed record
    Name: array[0..7] of Byte;
    VirtualSize: UInt32;
    VirtualAddress: UInt32;
    SizeOfRawData: UInt32;
    PointerToRawData: UInt32;
    PointerToRelocations: UInt32;
    PointerToLinenumbers: UInt32;
    NumberOfRelocations: UInt16;
    NumberOfLinenumbers: UInt16;
    Characteristics: UInt32;
  end;

  TPECOFFSymbol = packed record
    Name: array[0..7] of Byte;
    Value: UInt32;
    SectionNumber: Int16;
    SymType: UInt16;
    StorageClass: Byte;
    NumberOfAuxSymbols: Byte;
  end;

  { Mach-O structures }
  TMachHeader32 = packed record
    magic: UInt32;
    cputype: UInt32;
    cpusubtype: UInt32;
    filetype: UInt32;
    ncmds: UInt32;
    sizeofcmds: UInt32;
    flags: UInt32;
  end;

  TMachHeader64 = packed record
    magic: UInt32;
    cputype: UInt32;
    cpusubtype: UInt32;
    filetype: UInt32;
    ncmds: UInt32;
    sizeofcmds: UInt32;
    flags: UInt32;
    reserved: UInt32;
  end;

  TLoadCommand = packed record
    cmd: UInt32;
    cmdsize: UInt32;
  end;

  TSegmentCommand32 = packed record
    cmd: UInt32;
    cmdsize: UInt32;
    segname: array[0..15] of Byte;
    vmaddr: UInt32;
    vmsize: UInt32;
    fileoff: UInt32;
    filesize: UInt32;
    maxprot: UInt32;
    initprot: UInt32;
    nsects: UInt32;
    flags: UInt32;
  end;

  TSegmentCommand64 = packed record
    cmd: UInt32;
    cmdsize: UInt32;
    segname: array[0..15] of Byte;
    vmaddr: UInt64;
    vmsize: UInt64;
    fileoff: UInt64;
    filesize: UInt64;
    maxprot: UInt32;
    initprot: UInt32;
    nsects: UInt32;
    flags: UInt32;
  end;

  TMachOSection32 = packed record
    sectname: array[0..15] of Byte;
    segname: array[0..15] of Byte;
    addr: UInt32;
    size: UInt32;
    offset: UInt32;
    align_: UInt32;
    reloff: UInt32;
    nreloc: UInt32;
    flags: UInt32;
    reserved1: UInt32;
    reserved2: UInt32;
  end;

  TMachOSection64 = packed record
    sectname: array[0..15] of Byte;
    segname: array[0..15] of Byte;
    addr: UInt64;
    size: UInt64;
    offset: UInt32;
    align_: UInt32;
    reloff: UInt32;
    nreloc: UInt32;
    flags: UInt32;
    reserved1: UInt32;
    reserved2: UInt32;
    reserved3: UInt32;
  end;

  TSymtabCommand = packed record
    cmd: UInt32;
    cmdsize: UInt32;
    symoff: UInt32;
    nsyms: UInt32;
    stroff: UInt32;
    strsize: UInt32;
  end;

  TNList32 = packed record
    n_strx: UInt32;
    n_type: Byte;
    n_sect: Byte;
    n_desc: Int16;
    n_value: UInt32;
  end;

  TNList64 = packed record
    n_strx: UInt32;
    n_type: Byte;
    n_sect: Byte;
    n_desc: UInt16;
    n_value: UInt64;
  end;

  TFatHeader = packed record
    magic: UInt32;
    nfat_arch: UInt32;
  end;

  TFatArch = packed record
    cputype: UInt32;
    cpusubtype: UInt32;
    offset: UInt32;
    size: UInt32;
    align_: UInt32;
  end;


{ Helper: read a null-terminated string from a byte array }
function ExtractNullTermString(const Buf: array of Byte; StartIdx: UInt32;
  BufLen: UInt32): String;
var
  Idx: UInt32;
begin
  Result := '';
  Idx := StartIdx;
  while (Idx < BufLen) and (Buf[Idx] <> 0) do
  begin
    Result := Result + Chr(Buf[Idx]);
    Inc(Idx);
  end;
end;

function SwapDWord(V: UInt32): UInt32;
begin
  Result := ((V and $FF) shl 24) or
            ((V and $FF00) shl 8) or
            ((V and $FF0000) shr 8) or
            ((V and $FF000000) shr 24);
end;

{ Extract a fixed-length null-padded C string (e.g. section names) }
function FixedCStringFromBytes(const Buf: array of Byte; Len: Int): String;
var
  I: Int;
begin
  Result := '';
  for I := 0 to Len - 1 do
  begin
    if Buf[I] = 0 then
      Break;
    Result := Result + Chr(Buf[I]);
  end;
end;


{ ====================================================================
  Format Detection
  ==================================================================== }

function DetectBinaryFormatFromStream(AStream: TFileInputStream): TBinaryFormat;
var
  Magic: array[0..3] of Byte;
  SavePos: Int64;
  BytesRead: Int;
begin
  Result := bfUnknown;
  SavePos := AStream.Position();
  try
    if AStream.Size() < 4 then
      Exit;
    AStream.Seek(0, soBeginning);
    BytesRead := AStream.Read(@Magic, 4);
    if BytesRead < 2 then
      Exit;

    { ELF: 7F 45 4C 46 }
    if (BytesRead >= 4) and
       (Magic[0] = $7F) and (Magic[1] = $45) and
       (Magic[2] = $4C) and (Magic[3] = $46) then
    begin
      Result := bfELF;
      Exit;
    end;

    { PE: starts with 'MZ' }
    if (Magic[0] = $4D) and (Magic[1] = $5A) then
    begin
      Result := bfPE;
      Exit;
    end;

    { Mach-O: various magic values (including fat/universal) }
    if BytesRead >= 4 then
    begin
      case PUInt32(@Magic[0])^ of
        MH_MAGIC_32, MH_MAGIC_64, MH_CIGAM_32, MH_CIGAM_64,
        FAT_MAGIC, FAT_CIGAM:
          Result := bfMachO;
      end;
    end;
  finally
    AStream.Seek(SavePos, soBeginning);
  end;
end;

function DetectBinaryFormat(const FilePath: String): TBinaryFormat;
var
  F: TFileInputStream;
begin
  Result := bfUnknown;
  if not FileExists(FilePath) then
    Exit;
  try
    F := TFileInputStream.Create(FilePath);
    try
      Result := DetectBinaryFormatFromStream(F);
    finally
      F.Free();
    end;
  except
    Result := bfUnknown;
  end;
end;


{ ====================================================================
  Factory
  ==================================================================== }

function CreateBinaryReader(const FilePath: String): IBinaryReader;
var
  Fmt: TBinaryFormat;
begin
  Result := nil;
  Fmt := DetectBinaryFormat(FilePath);
  case Fmt of
    bfELF:   Result := TELFBinaryReader.Create(FilePath);
    bfPE:    Result := TPEBinaryReader.Create(FilePath);
    bfMachO: Result := TMachOBinaryReader.Create(FilePath);
  end;
end;


{ ====================================================================
  TELFBinaryReader
  ==================================================================== }

constructor TELFBinaryReader.Create(const AFilePath: String);
var
  ELFClass: Byte;
begin
  inherited Create();
  FFilePath := AFilePath;
  FStream := TFileInputStream.Create(AFilePath);

  if FStream.Size() < 5 then
    raise Exception.Create('File too small to be an ELF binary');

  FStream.Seek(4, soBeginning);  { skip magic }
  ReadExact(FStream, @ELFClass, 1);
  FIs64Bit := (ELFClass = ELFCLASS64);
end;

destructor TELFBinaryReader.Destroy;
begin
  FStream.Free();
  inherited Destroy();
end;

function TELFBinaryReader.GetPointerSize: Byte;
begin
  if FIs64Bit then
    Result := 8
  else
    Result := 4;
end;

function TELFBinaryReader.GetArchitecture: TTargetArch;
var
  Machine: UInt16;
begin
  FStream.Seek(18, soBeginning);  { e_machine offset is the same for ELF32 and ELF64 }
  ReadExact(FStream, @Machine, 2);
  case Machine of
    EM_386:     Result := archI386;
    EM_X86_64:  Result := archX86_64;
    EM_ARM:     Result := archARM;
    EM_AARCH64: Result := archAArch64;
    EM_PPC:     Result := archPowerPC;
    EM_PPC64:   Result := archPowerPC64;
  else
    Result := archUnknown;
  end;
end;

function TELFBinaryReader.ExtractSection(const Name: String): TMemoryInputStream;
begin
  if FIs64Bit then
    Result := ExtractSection64(Name)
  else
    Result := ExtractSection32(Name);
end;

function TELFBinaryReader.FindSymbolAddress(const Name: String): UInt64;
begin
  if FIs64Bit then
    Result := FindSymbolAddress64(Name)
  else
    Result := FindSymbolAddress32(Name);
end;

{ ELF64 section extraction }
function TELFBinaryReader.ExtractSection64(const Name: String): TMemoryInputStream;
var
  Header: TElf64Header;
  SecHeader, StrSecHeader: TElf64SectionHeader;
  StrTable: array of Byte;
  SecName: String;
  I: Int;
begin
  Result := nil;
  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @Header, SizeOf(Header));

  if (Header.e_shoff = 0) or (Header.e_shnum = 0) or
     (Header.e_shstrndx >= Header.e_shnum) then
    Exit;

  { Read section header string table }
  FStream.Seek(Int64(Header.e_shoff) + (Header.e_shstrndx * Header.e_shentsize), soBeginning);
  ReadExact(FStream, @StrSecHeader, SizeOf(StrSecHeader));
  SetLength(StrTable, StrSecHeader.sh_size);
  FStream.Seek(Int64(StrSecHeader.sh_offset), soBeginning);
  ReadExact(FStream, @StrTable[0], Int(StrSecHeader.sh_size));

  for I := 0 to Header.e_shnum - 1 do
  begin
    FStream.Seek(Int64(Header.e_shoff) + (I * Header.e_shentsize), soBeginning);
    ReadExact(FStream, @SecHeader, SizeOf(SecHeader));

    if SecHeader.sh_name >= UInt32(Length(StrTable)) then
      Continue;

    SecName := ExtractNullTermString(StrTable, SecHeader.sh_name, Length(StrTable));
    if SecName = Name then
    begin
      if SecHeader.sh_size = 0 then
        Exit;
      FStream.Seek(Int64(SecHeader.sh_offset), soBeginning);
      Result := TMemoryInputStream.Create(ReadBytes(FStream, Int(SecHeader.sh_size)));
      Exit;
    end;
  end;
end;

{ ELF64 symbol lookup }
function TELFBinaryReader.FindSymbolAddress64(const Name: String): UInt64;
var
  Header: TElf64Header;
  SecHeader, StrSecHeader: TElf64SectionHeader;
  SymEntry: TElf64Sym;
  StrTable: array of Byte;
  I, J, NumSymbols: Int;
  SymName, UpperName: String;
begin
  Result := 0;
  UpperName := UpperCase(Name);
  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @Header, SizeOf(Header));

  if (Header.e_shoff = 0) or (Header.e_shnum = 0) then
    Exit;

  for I := 0 to Header.e_shnum - 1 do
  begin
    FStream.Seek(Int64(Header.e_shoff) + (I * Header.e_shentsize), soBeginning);
    ReadExact(FStream, @SecHeader, SizeOf(SecHeader));

    if SecHeader.sh_type <> SHT_SYMTAB then
      Continue;

    if SecHeader.sh_link >= Header.e_shnum then
      Exit;

    FStream.Seek(Int64(Header.e_shoff) + (SecHeader.sh_link * Header.e_shentsize), soBeginning);
    ReadExact(FStream, @StrSecHeader, SizeOf(StrSecHeader));
    SetLength(StrTable, StrSecHeader.sh_size);
    FStream.Seek(Int64(StrSecHeader.sh_offset), soBeginning);
    ReadExact(FStream, @StrTable[0], Int(StrSecHeader.sh_size));

    NumSymbols := Int(SecHeader.sh_size div SizeOf(TElf64Sym));
    for J := 0 to NumSymbols - 1 do
    begin
      FStream.Seek(Int64(SecHeader.sh_offset) + (J * SizeOf(TElf64Sym)), soBeginning);
      ReadExact(FStream, @SymEntry, SizeOf(SymEntry));

      if SymEntry.st_name >= UInt32(Length(StrTable)) then
        Continue;

      SymName := ExtractNullTermString(StrTable, SymEntry.st_name, Length(StrTable));
      if UpperCase(SymName) = UpperName then
      begin
        Result := SymEntry.st_value;
        Exit;
      end;
    end;
    Break;  { only process first .symtab }
  end;
end;

{ ELF32 section extraction }
function TELFBinaryReader.ExtractSection32(const Name: String): TMemoryInputStream;
var
  Header: TElf32Header;
  SecHeader, StrSecHeader: TElf32SectionHeader;
  StrTable: array of Byte;
  SecName: String;
  I: Int;
begin
  Result := nil;
  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @Header, SizeOf(Header));

  if (Header.e_shoff = 0) or (Header.e_shnum = 0) or
     (Header.e_shstrndx >= Header.e_shnum) then
    Exit;

  FStream.Seek(Int64(Header.e_shoff) + (Header.e_shstrndx * Header.e_shentsize), soBeginning);
  ReadExact(FStream, @StrSecHeader, SizeOf(StrSecHeader));
  SetLength(StrTable, StrSecHeader.sh_size);
  FStream.Seek(Int64(StrSecHeader.sh_offset), soBeginning);
  ReadExact(FStream, @StrTable[0], Int(StrSecHeader.sh_size));

  for I := 0 to Header.e_shnum - 1 do
  begin
    FStream.Seek(Int64(Header.e_shoff) + (I * Header.e_shentsize), soBeginning);
    ReadExact(FStream, @SecHeader, SizeOf(SecHeader));

    if SecHeader.sh_name >= UInt32(Length(StrTable)) then
      Continue;

    SecName := ExtractNullTermString(StrTable, SecHeader.sh_name, Length(StrTable));
    if SecName = Name then
    begin
      if SecHeader.sh_size = 0 then
        Exit;
      FStream.Seek(Int64(SecHeader.sh_offset), soBeginning);
      Result := TMemoryInputStream.Create(ReadBytes(FStream, Int(SecHeader.sh_size)));
      Exit;
    end;
  end;
end;

{ ELF32 symbol lookup }
function TELFBinaryReader.FindSymbolAddress32(const Name: String): UInt64;
var
  Header: TElf32Header;
  SecHeader, StrSecHeader: TElf32SectionHeader;
  SymEntry: TElf32Sym;
  StrTable: array of Byte;
  I, J, NumSymbols: Int;
  SymName, UpperName: String;
begin
  Result := 0;
  UpperName := UpperCase(Name);
  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @Header, SizeOf(Header));

  if (Header.e_shoff = 0) or (Header.e_shnum = 0) then
    Exit;

  for I := 0 to Header.e_shnum - 1 do
  begin
    FStream.Seek(Int64(Header.e_shoff) + (I * Header.e_shentsize), soBeginning);
    ReadExact(FStream, @SecHeader, SizeOf(SecHeader));

    if SecHeader.sh_type <> SHT_SYMTAB then
      Continue;

    if SecHeader.sh_link >= Header.e_shnum then
      Exit;

    FStream.Seek(Int64(Header.e_shoff) + (SecHeader.sh_link * Header.e_shentsize), soBeginning);
    ReadExact(FStream, @StrSecHeader, SizeOf(StrSecHeader));
    SetLength(StrTable, StrSecHeader.sh_size);
    FStream.Seek(Int64(StrSecHeader.sh_offset), soBeginning);
    ReadExact(FStream, @StrTable[0], Int(StrSecHeader.sh_size));

    NumSymbols := Int(SecHeader.sh_size div SizeOf(TElf32Sym));
    for J := 0 to NumSymbols - 1 do
    begin
      FStream.Seek(Int64(SecHeader.sh_offset) + (J * SizeOf(TElf32Sym)), soBeginning);
      ReadExact(FStream, @SymEntry, SizeOf(SymEntry));

      if SymEntry.st_name >= UInt32(Length(StrTable)) then
        Continue;

      SymName := ExtractNullTermString(StrTable, SymEntry.st_name, Length(StrTable));
      if UpperCase(SymName) = UpperName then
      begin
        Result := UInt64(SymEntry.st_value);
        Exit;
      end;
    end;
    Break;
  end;
end;


{ ====================================================================
  TPEBinaryReader
  ==================================================================== }

constructor TPEBinaryReader.Create(const AFilePath: String);
begin
  inherited Create();
  FFilePath := AFilePath;
  FStream := TFileInputStream.Create(AFilePath);
  if not ReadPEHeaders() then
    raise Exception.Create('Invalid or unsupported PE binary: ' + AFilePath);
end;

destructor TPEBinaryReader.Destroy;
begin
  FStream.Free();
  inherited Destroy();
end;

type
  { The MS-DOS stub header: only the magic and the PE header offset matter }
  TPEDOSHeader = packed record
    e_magic: UInt16;
    e_padding: array[0..28] of UInt16;
    e_lfanew: UInt32;
  end;

function TPEBinaryReader.ReadPEHeaders: Boolean;
var
  DOSHeader: TPEDOSHeader;
  PESig: UInt32;
  COFFHeader: TPECOFFHeader;
  OptMagic: UInt16;
  OptStart: Int64;
  Base32: UInt32;
begin
  Result := False;
  FImageBase := 0;

  if FStream.Size() < SizeOf(DOSHeader) then
    Exit;

  { Read DOS header to find PE signature offset }
  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @DOSHeader, SizeOf(DOSHeader));
  if DOSHeader.e_magic <> $5A4D then  { 'MZ' }
    Exit;

  if DOSHeader.e_lfanew + 4 > UInt32(FStream.Size()) then
    Exit;

  { Read PE signature }
  FStream.Seek(Int64(DOSHeader.e_lfanew), soBeginning);
  ReadExact(FStream, @PESig, 4);
  if PESig <> PE_SIGNATURE then
    Exit;

  { Read COFF header }
  ReadExact(FStream, @COFFHeader, SizeOf(COFFHeader));
  FMachine := COFFHeader.Machine;
  FNumberOfSections := COFFHeader.NumberOfSections;

  { Determine PE32 vs PE32+ from optional header magic }
  if COFFHeader.SizeOfOptionalHeader > 0 then
  begin
    OptStart := FStream.Position();
    ReadExact(FStream, @OptMagic, 2);
    FIs64Bit := (OptMagic = PE_OPT_MAGIC_64);
    { ImageBase follows the standard fields: at 24 in PE32+ (8 bytes), at
      28 in PE32 (4 bytes, after BaseOfData) }
    if FIs64Bit then
    begin
      FStream.Seek(OptStart + 24, soBeginning);
      ReadExact(FStream, @FImageBase, 8);
    end
    else
    begin
      FStream.Seek(OptStart + 28, soBeginning);
      ReadExact(FStream, @Base32, 4);
      FImageBase := Base32;
    end;
    { Skip rest of optional header }
    FStream.Seek(OptStart + COFFHeader.SizeOfOptionalHeader, soBeginning);
  end
  else
    FIs64Bit := False;

  FSectionHeaderOffset := FStream.Position();
  Result := True;
end;

function TPEBinaryReader.FindSectionByName(const Name: String;
  out Offset: UInt64; out Size: UInt64): Boolean;
var
  I: Int;
  SecHeader: TPESectionHeader;
  SecName: String;
begin
  Result := False;
  Offset := 0;
  Size := 0;

  for I := 0 to FNumberOfSections - 1 do
  begin
    FStream.Seek(Int64(FSectionHeaderOffset + (I * SizeOf(TPESectionHeader))), soBeginning);
    ReadExact(FStream, @SecHeader, SizeOf(SecHeader));

    SecName := FixedCStringFromBytes(SecHeader.Name, 8);
    if SecName = Name then
    begin
      Offset := SecHeader.PointerToRawData;
      Size := SecHeader.SizeOfRawData;
      Result := True;
      Exit;
    end;
  end;
end;

function TPEBinaryReader.ExtractSection(const Name: String): TMemoryInputStream;
var
  Offset, Size: UInt64;
begin
  Result := nil;
  if not FindSectionByName(Name, Offset, Size) then
    Exit;
  if Size = 0 then
    Exit;

  FStream.Seek(Int64(Offset), soBeginning);
  Result := TMemoryInputStream.Create(ReadBytes(FStream, Int(Size)));
end;

function TPEBinaryReader.FindSymbolAddress(const Name: String): UInt64;
var
  DOSHeader: TPEDOSHeader;
  PESig: UInt32;
  COFFHeader: TPECOFFHeader;
  SymEntry: TPECOFFSymbol;
  StrTableOffset: UInt64;
  StrTableSize: UInt32;
  StrTable: array of Byte;
  I: Int;
  SymName, UpperName: String;
  NameOffset: UInt32;
begin
  Result := 0;
  UpperName := UpperCase(Name);

  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @DOSHeader, SizeOf(DOSHeader));
  if DOSHeader.e_magic <> $5A4D then
    Exit;

  FStream.Seek(Int64(DOSHeader.e_lfanew), soBeginning);
  ReadExact(FStream, @PESig, 4);
  if PESig <> PE_SIGNATURE then
    Exit;

  ReadExact(FStream, @COFFHeader, SizeOf(COFFHeader));

  if (COFFHeader.PointerToSymbolTable = 0) or (COFFHeader.NumberOfSymbols = 0) then
    Exit;

  { Read COFF string table (immediately follows symbol table) }
  StrTableOffset := UInt64(COFFHeader.PointerToSymbolTable) +
                    UInt64(COFFHeader.NumberOfSymbols) * SizeOf(TPECOFFSymbol);
  if StrTableOffset + 4 <= UInt64(FStream.Size()) then
  begin
    FStream.Seek(Int64(StrTableOffset), soBeginning);
    ReadExact(FStream, @StrTableSize, 4);
    if (StrTableSize > 4) and (StrTableOffset + StrTableSize <= UInt64(FStream.Size())) then
    begin
      SetLength(StrTable, StrTableSize);
      FStream.Seek(Int64(StrTableOffset), soBeginning);
      ReadExact(FStream, @StrTable[0], StrTableSize);
    end
    else
      SetLength(StrTable, 0);
  end
  else
    SetLength(StrTable, 0);

  { Scan symbols }
  for I := 0 to COFFHeader.NumberOfSymbols - 1 do
  begin
    FStream.Seek(Int64(COFFHeader.PointerToSymbolTable) + (I * SizeOf(TPECOFFSymbol)), soBeginning);
    ReadExact(FStream, @SymEntry, SizeOf(SymEntry));

    { COFF symbol name: if first 4 bytes are zero, bytes 4-7 are string table offset }
    if (SymEntry.Name[0] = 0) and (SymEntry.Name[1] = 0) and
       (SymEntry.Name[2] = 0) and (SymEntry.Name[3] = 0) then
    begin
      NameOffset := PUInt32(@SymEntry.Name[4])^;
      if (Length(StrTable) > 0) and (NameOffset < UInt32(Length(StrTable))) then
        SymName := ExtractNullTermString(StrTable, NameOffset, Length(StrTable))
      else
        Continue;
    end
    else
      SymName := FixedCStringFromBytes(SymEntry.Name, 8);

    if UpperCase(SymName) = UpperName then
    begin
      Result := UInt64(SymEntry.Value);
      Exit;
    end;
  end;
end;

function TPEBinaryReader.GetPointerSize: Byte;
begin
  if FIs64Bit then
    Result := 8
  else
    Result := 4;
end;

function TPEBinaryReader.GetArchitecture: TTargetArch;
begin
  case FMachine of
    IMAGE_FILE_MACHINE_I386:  Result := archI386;
    IMAGE_FILE_MACHINE_AMD64: Result := archX86_64;
    IMAGE_FILE_MACHINE_ARM:   Result := archARM;
    IMAGE_FILE_MACHINE_ARM64: Result := archAArch64;
  else
    Result := archUnknown;
  end;
end;


{ ====================================================================
  TMachOBinaryReader
  ==================================================================== }

constructor TMachOBinaryReader.Create(const AFilePath: String);
begin
  inherited Create();
  FFilePath := AFilePath;
  FBaseOffset := 0;
  FStream := TFileInputStream.Create(AFilePath);
  if not ReadMachOHeaders() then
    raise Exception.Create('Invalid or unsupported Mach-O binary: ' + AFilePath);
end;

destructor TMachOBinaryReader.Destroy;
begin
  FStream.Free();
  inherited Destroy();
end;

function TMachOBinaryReader.FindSliceForHost(out SliceOffset, SliceSize: UInt64): Boolean;
var
  FatHdr: TFatHeader;
  FatEntry: TFatArch;
  Magic: UInt32;
  I: Int;
  NArch: UInt32;
  Swapped: Boolean;
begin
  Result := False;
  SliceOffset := 0;
  SliceSize := 0;

  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @Magic, 4);

  if (Magic <> FAT_MAGIC) and (Magic <> FAT_CIGAM) then
  begin
    { Not a fat binary — the entire file is the Mach-O }
    SliceOffset := 0;
    SliceSize := UInt64(FStream.Size());
    Result := True;
    Exit;
  end;

  Swapped := (Magic = FAT_CIGAM);

  FStream.Seek(0, soBeginning);
  ReadExact(FStream, @FatHdr, SizeOf(FatHdr));
  NArch := FatHdr.nfat_arch;
  if Swapped then
    NArch := SwapDWord(NArch);

  { Prefer x86_64, then i386, then first entry }
  for I := 0 to NArch - 1 do
  begin
    ReadExact(FStream, @FatEntry, SizeOf(FatEntry));
    if Swapped then
    begin
      FatEntry.cputype := SwapDWord(FatEntry.cputype);
      FatEntry.offset := SwapDWord(FatEntry.offset);
      FatEntry.size := SwapDWord(FatEntry.size);
    end;

    if FatEntry.cputype = UInt32(CPU_TYPE_X86_64) then
    begin
      SliceOffset := FatEntry.offset;
      SliceSize := FatEntry.size;
      Result := True;
      Exit;
    end;
  end;

  { Fall back: take first slice }
  FStream.Seek(Int64(SizeOf(TFatHeader)), soBeginning);
  ReadExact(FStream, @FatEntry, SizeOf(FatEntry));
  if Swapped then
  begin
    FatEntry.offset := SwapDWord(FatEntry.offset);
    FatEntry.size := SwapDWord(FatEntry.size);
  end;
  SliceOffset := FatEntry.offset;
  SliceSize := FatEntry.size;
  Result := True;
end;

function TMachOBinaryReader.ReadMachOHeaders: Boolean;
var
  Magic: UInt32;
  SliceOffset, SliceSize: UInt64;
begin
  Result := False;

  if FStream.Size() < 4 then
    Exit;

  if not FindSliceForHost(SliceOffset, SliceSize) then
    Exit;

  FBaseOffset := Int64(SliceOffset);
  FStream.Seek(FBaseOffset, soBeginning);
  ReadExact(FStream, @Magic, 4);

  case Magic of
    MH_MAGIC_64:
      begin
        FIs64Bit := True;
        FStream.Seek(FBaseOffset + 4, soBeginning);  { after magic, read cputype }
        ReadExact(FStream, @FCPUType, 4);
        Result := True;
      end;
    MH_MAGIC_32:
      begin
        FIs64Bit := False;
        FStream.Seek(FBaseOffset + 4, soBeginning);
        ReadExact(FStream, @FCPUType, 4);
        Result := True;
      end;
  else
    Result := False;
  end;
end;

function TMachOBinaryReader.FindSection(const SegName, SectName: String;
  out Offset: UInt64; out Size: UInt64): Boolean;
var
  Hdr32: TMachHeader32;
  Hdr64: TMachHeader64;
  LC: TLoadCommand;
  Seg32: TSegmentCommand32;
  Seg64: TSegmentCommand64;
  Sect32: TMachOSection32;
  Sect64: TMachOSection64;
  NCmds: UInt32;
  CmdPos: Int64;
  I, J: Int;
  CurSegName, CurSectName: String;
begin
  Result := False;
  Offset := 0;
  Size := 0;

  FStream.Seek(FBaseOffset, soBeginning);
  if FIs64Bit then
  begin
    ReadExact(FStream, @Hdr64, SizeOf(Hdr64));
    NCmds := Hdr64.ncmds;
  end
  else
  begin
    ReadExact(FStream, @Hdr32, SizeOf(Hdr32));
    NCmds := Hdr32.ncmds;
  end;

  for I := 0 to NCmds - 1 do
  begin
    CmdPos := FStream.Position();
    ReadExact(FStream, @LC, SizeOf(LC));
    FStream.Seek(CmdPos, soBeginning);  { rewind to read full command }

    if FIs64Bit and (LC.cmd = LC_SEGMENT_64) then
    begin
      ReadExact(FStream, @Seg64, SizeOf(Seg64));
      CurSegName := FixedCStringFromBytes(Seg64.segname, 16);

      for J := 0 to Seg64.nsects - 1 do
      begin
        ReadExact(FStream, @Sect64, SizeOf(Sect64));
        CurSectName := FixedCStringFromBytes(Sect64.sectname, 16);

        if ((SegName = '') or (CurSegName = SegName)) and
           (CurSectName = SectName) then
        begin
          Offset := Sect64.offset;
          Size := Sect64.size;
          Result := True;
          Exit;
        end;
      end;
    end
    else if (not FIs64Bit) and (LC.cmd = LC_SEGMENT) then
    begin
      ReadExact(FStream, @Seg32, SizeOf(Seg32));
      CurSegName := FixedCStringFromBytes(Seg32.segname, 16);

      for J := 0 to Seg32.nsects - 1 do
      begin
        ReadExact(FStream, @Sect32, SizeOf(Sect32));
        CurSectName := FixedCStringFromBytes(Sect32.sectname, 16);

        if ((SegName = '') or (CurSegName = SegName)) and
           (CurSectName = SectName) then
        begin
          Offset := Sect32.offset;
          Size := Sect32.size;
          Result := True;
          Exit;
        end;
      end;
    end
    else
      FStream.Seek(CmdPos + LC.cmdsize, soBeginning);
  end;
end;

function TMachOBinaryReader.ExtractSection(const Name: String): TMemoryInputStream;
var
  Offset, Size: UInt64;
  SegName, SectName: String;
begin
  Result := nil;

  { Mach-O sections are addressed as segment,section.
    An ELF-style name ('.opdf') maps to section '__opdf' in ANY segment:
    objects carry it in __DATA, but an executable may give it a segment of
    its own (e.g. __OPDF,__opdf).  An explicit 'segment,section' name
    matches only that segment. }
  if (Length(Name) > 0) and (Name[0] = Ord('.')) then
  begin
    SegName := '';
    SectName := '__' + Copy(Name, 1, Length(Name) - 1);
  end
  else if Pos(',', Name) >= 0 then
  begin
    SegName := Copy(Name, 0, Pos(',', Name));
    SectName := Copy(Name, Pos(',', Name) + 1, Length(Name));
  end
  else
  begin
    SegName := '';
    SectName := Name;
  end;

  if not FindSection(SegName, SectName, Offset, Size) then
    Exit;
  if Size = 0 then
    Exit;

  FStream.Seek(FBaseOffset + Int64(Offset), soBeginning);
  Result := TMemoryInputStream.Create(ReadBytes(FStream, Int(Size)));
end;

function TMachOBinaryReader.FindSymbolAddress(const Name: String): UInt64;
var
  Hdr32: TMachHeader32;
  Hdr64: TMachHeader64;
  LC: TLoadCommand;
  SymCmd: TSymtabCommand;
  NCmds: UInt32;
  CmdPos: Int64;
  I, J: Int;
  StrTable: array of Byte;
  NL64: TNList64;
  NL32: TNList32;
  SymName, UpperName: String;
begin
  Result := 0;
  UpperName := UpperCase(Name);

  FStream.Seek(FBaseOffset, soBeginning);
  if FIs64Bit then
  begin
    ReadExact(FStream, @Hdr64, SizeOf(Hdr64));
    NCmds := Hdr64.ncmds;
  end
  else
  begin
    ReadExact(FStream, @Hdr32, SizeOf(Hdr32));
    NCmds := Hdr32.ncmds;
  end;

  for I := 0 to NCmds - 1 do
  begin
    CmdPos := FStream.Position();
    ReadExact(FStream, @LC, SizeOf(LC));

    if LC.cmd = LC_SYMTAB then
    begin
      FStream.Seek(CmdPos, soBeginning);
      ReadExact(FStream, @SymCmd, SizeOf(SymCmd));

      { Read string table }
      SetLength(StrTable, SymCmd.strsize);
      FStream.Seek(FBaseOffset + SymCmd.stroff, soBeginning);
      ReadExact(FStream, @StrTable[0], Int(SymCmd.strsize));

      { Scan symbols }
      for J := 0 to SymCmd.nsyms - 1 do
      begin
        FStream.Seek(FBaseOffset + SymCmd.symoff, soBeginning);
        if FIs64Bit then
        begin
          FStream.Seek(FBaseOffset + SymCmd.symoff + (J * SizeOf(TNList64)), soBeginning);
          ReadExact(FStream, @NL64, SizeOf(NL64));

          if NL64.n_strx >= UInt32(Length(StrTable)) then
            Continue;

          SymName := ExtractNullTermString(StrTable, NL64.n_strx, Length(StrTable));
          { Mach-O symbols have a leading underscore }
          if (Length(SymName) > 0) and (SymName[0] = Ord('_')) then
            Delete(SymName, 0, 1);

          if UpperCase(SymName) = UpperName then
          begin
            Result := NL64.n_value;
            Exit;
          end;
        end
        else
        begin
          FStream.Seek(FBaseOffset + SymCmd.symoff + (J * SizeOf(TNList32)), soBeginning);
          ReadExact(FStream, @NL32, SizeOf(NL32));

          if NL32.n_strx >= UInt32(Length(StrTable)) then
            Continue;

          SymName := ExtractNullTermString(StrTable, NL32.n_strx, Length(StrTable));
          if (Length(SymName) > 0) and (SymName[0] = Ord('_')) then
            Delete(SymName, 0, 1);

          if UpperCase(SymName) = UpperName then
          begin
            Result := UInt64(NL32.n_value);
            Exit;
          end;
        end;
      end;
      Exit;  { only process first LC_SYMTAB }
    end
    else
      FStream.Seek(CmdPos + LC.cmdsize, soBeginning);
  end;
end;

function TMachOBinaryReader.GetPointerSize: Byte;
begin
  if FIs64Bit then
    Result := 8
  else
    Result := 4;
end;

function TMachOBinaryReader.GetArchitecture: TTargetArch;
begin
  case FCPUType of
    CPU_TYPE_I386:      Result := archI386;
    CPU_TYPE_X86_64:    Result := archX86_64;
    CPU_TYPE_ARM:       Result := archARM;
    CPU_TYPE_ARM64:     Result := archAArch64;
    CPU_TYPE_POWERPC:   Result := archPowerPC;
    CPU_TYPE_POWERPC64: Result := archPowerPC64;
  else
    Result := archUnknown;
  end;
end;


end.
