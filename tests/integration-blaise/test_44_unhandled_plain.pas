program test_44_unhandled_plain;

{ A raise of a class that is not an Exception, with no handler and no
  SysUtils: pdr stops at the raise naming the class (no message to read),
  then at runtime error 217 when the runtime finds no handler. }

type
  TSignal = class(TObject)
    Strength: Int;
  end;

procedure Fire;
var
  Sig: TSignal;
begin
  Sig := TSignal.Create();
  Sig.Strength := 7;
  raise Sig;
end;

begin
  Fire();
end.
