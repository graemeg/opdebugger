program test_43_exception_raise;

{ pdr stops where a Blaise program raises: the class, the message, and a
  call stack whose first source frame is the raise statement (selectable,
  with its variables).  The exception is caught, so the program runs on. }

uses
  SysUtils;

type
  EKaboom = class(Exception)
  end;

procedure Detonate(AFuse: Int);
begin
  if AFuse > 2 then
    raise EKaboom.Create('fuse too long');
end;

var
  Caught: Int;
begin
  Caught := 0;
  try
    Detonate(5);
  except
    on E: EKaboom do
      Caught := 1;
  end;
  WriteLn('caught ', Caught);
end.
