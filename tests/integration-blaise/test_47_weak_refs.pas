{
  Test 47: [Weak] references

  A [Weak] slot holds a weak box, not the instance: the box names the
  instance (and, for an interface, its interface table), and is emptied
  when the instance is destroyed.  PDR must look through the box for a weak
  class field, record field, global and local, and for a weak interface
  field, and show nil for an empty slot and for an instance that is gone.
}
program test_47_weak_refs;

type
  IGreeter = interface
    function Greet(): string;
  end;

  TGreeter = class(TObject, IGreeter)
  public
    function Greet(): string;
  end;

  TNode = class
  public
    Name: string;
    Child: TNode;
    [Weak] Parent: TNode;
    [Weak] Greeter: IGreeter;
  end;

  TLink = record
    [Weak] Target: TNode;
  end;

var
  Root: TNode;
  G: IGreeter;
  [Weak] GWeak: TNode;
  [Weak] GGone: TNode;
  GLink: TLink;

function TGreeter.Greet(): string;
begin
  Result := 'hi';
end;

procedure Probe;
var
  [Weak] LWeak: TNode;
  Strong: TNode;
begin
  Strong := Root.Child;
  LWeak := Root.Child;
  WriteLn(LWeak.Name, ' ', Strong.Name);
end;

var
  Temp: TNode;
begin
  Root := TNode.Create();
  Root.Name := 'root';
  Root.Child := TNode.Create();
  Root.Child.Name := 'child';
  Root.Child.Parent := Root;
  G := TGreeter.Create();
  Root.Child.Greeter := G;
  GWeak := Root;
  GLink.Target := Root.Child;
  Temp := TNode.Create();
  GGone := Temp;
  Temp := nil;
  Probe();
  WriteLn(GWeak.Name);
end.
