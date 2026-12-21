program test_49_index_then_field;

type
  TMyRec = record
    a: Byte;
    b: Int;
  end;

  TRecArray = array of TMyRec;

  THolder = record
    Name: String;
    Nums: array[0..2] of Int;
    Items: TRecArray;
  end;

  TNode = class
  public
    Value: Int;
    Tag: TMyRec;
  end;

var
  Recs: TRecArray;
  Holder: THolder;
  Grid: array[0..1] of array[0..2] of Int;
  Nodes: array of TNode;
  Idx: Int;

begin
  SetLength(Recs, 2);
  Recs[0].a := 12;
  Recs[0].b := 100;
  Recs[1].a := 34;
  Recs[1].b := 200;

  Holder.Name := 'holder';
  Holder.Nums[0] := 7;
  Holder.Nums[1] := 8;
  Holder.Nums[2] := 9;
  SetLength(Holder.Items, 2);
  Holder.Items[1].a := 56;
  Holder.Items[1].b := 300;

  Grid[0][0] := 1;
  Grid[0][2] := 3;
  Grid[1][1] := 5;

  SetLength(Nodes, 2);
  Nodes[0] := TNode.Create();
  Nodes[0].Value := 41;
  Nodes[1] := TNode.Create();
  Nodes[1].Value := 42;
  Nodes[1].Tag.b := 77;

  Idx := 1;
  WriteLn(Recs[0].a);
end.
