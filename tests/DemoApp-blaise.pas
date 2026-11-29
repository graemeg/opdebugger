program DemoApp;

{ PDR - Demonstrates: string types, enums, sets, class inspect, interface
  inspect, array slicing, locals listing, and live variable assignment. }

uses SysUtils, Math;

type
  TShapeKind = (skRectangle, skTriangle, skCircle);
  TWeekday   = (Mon, Tue, Wed, Thu, Fri, Sat, Sun);

  {.//.$interfaces corba}
  IShape = interface
    function Area: Float;
    function Perimeter: Float;
    function Description: String;
  end;
  {$interfaces com}

  TCircle = class
  private
    FName:   String;
    FKind:   TShapeKind;
    FRadius: Float;
    function GetArea: Float;
    function GetPerimeter: Float;
  public
    constructor Create(const AName: String; ARadius: Float);
    property Name:      String read FName;
    property Kind:      TShapeKind read FKind;
    property Radius:    Float     read FRadius;
    property Area:      Float     read GetArea;
    property Perimeter: Float     read GetPerimeter;
  end;

constructor TCircle.Create(const AName: String; ARadius: Float);
begin
  FName   := AName;
  FKind   := skCircle;
  FRadius := ARadius;
end;

function TCircle.GetArea: Float;
begin
  Result := Pi * FRadius * FRadius;
end;

function TCircle.GetPerimeter: Float;
begin
  Result := 2.0 * Pi * FRadius;
end;

procedure DebugSession(ACircle: TCircle);
var
  Info:     String;
  Progress: Int;
begin
  Info     := 'Inspecting: ' + ACircle.Name;
  Progress := 0;
  Progress := Progress + 1;   { *** BREAKPOINT TARGET *** }
end;

var
  { String showcase: a longstanding pain point for FPC debugging }
  ShortLabel: String;
  FullTitle:  String;
  UniLabel:   String;

  { Set of named enum }
  WorkWeek: set of TWeekday;

  { Array for slice demo }
  Radii: array[1..5] of Float;

  { Class and interface }
  MyCircle: TCircle;
  MyShape:  IShape;   { nil — inspect still shows method signatures }

  { Counter for live variable-assignment demo }
  Counter: Int;

const
  rocketUTF8 = '🚀';
  tadaUTF16 =  '🎉';

begin
  ShortLabel := 'PDR';
  FullTitle  := 'OPDF version 1 ' + rocketUTF8;
  UniLabel   := 'Unicode: Hello FPC ' + tadaUTF16;

  WorkWeek := [Mon, Tue, Wed, Thu, Fri];

  Radii[1] := 1.5;
  Radii[2] := 2.5;
  Radii[3] := 3.5;
  Radii[4] := 4.5;
  Radii[5] := 5.5;

  MyCircle := TCircle.Create('Alpha', 3.14159);
  MyShape  := nil;
  Counter  := 10;

  DebugSession(MyCircle);

  writeln(ShortLabel);
  writeln(FullTitle);
  writeln(UniLabel);

  MyCircle.Free();
end.
