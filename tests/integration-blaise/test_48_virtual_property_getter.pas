program test_48_virtual_property_getter;

{ A property read through a virtual getter dispatches on the instance's
  runtime class, as the program itself does: a getter overridden in a
  descendant (or in an intermediate ancestor of the instance's class) is the
  one the debugger calls.  Inherited properties are listed by 'print' and
  'inspect' on a descendant instance.  Guards GitHub issue #10. }

type
  TShape = class
  private
    FWidth: Int;
    FHeight: Int;
    FCaption: String;
    function GetWidth(): Int;
    function GetArea(): Int; virtual;
    function GetKind(): String; virtual;
  public
    constructor Create(AWidth, AHeight: Int);
    property Width: Int read GetWidth;
    property Area: Int read GetArea;
    property Kind: String read GetKind;
    property Caption: String read FCaption;
  end;

  TBox = class(TShape)
  private
    function GetArea(): Int; override;
    function GetKind(): String; override;
  end;

  TCube = class(TBox)
  end;

constructor TShape.Create(AWidth, AHeight: Int);
begin
  inherited Create();
  FWidth := AWidth;
  FHeight := AHeight;
  FCaption := 'shape caption';
end;

function TShape.GetWidth(): Int;
begin
  Result := FWidth;
end;

function TShape.GetArea(): Int;
begin
  Result := FWidth * FHeight;
end;

function TShape.GetKind(): String;
begin
  Result := 'shape';
end;

function TBox.GetArea(): Int;
begin
  Result := 10 + inherited GetArea();
end;

function TBox.GetKind(): String;
begin
  Result := 'box';
end;

var
  Shape: TShape;
  Box: TBox;
  Cube: TCube;
  AsShape: TShape;
  Sentinel: Int;

begin
  Shape := TShape.Create(2, 3);
  Box := TBox.Create(4, 5);
  Cube := TCube.Create(6, 7);
  AsShape := Box;
  Sentinel := Shape.Area + Box.Area + Cube.Area + AsShape.Area;
  WriteLn(Sentinel, ' ', Box.Kind, ' ', Cube.Kind);
end.
