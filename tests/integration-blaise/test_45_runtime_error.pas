program test_45_runtime_error;

{ A fatal runtime error with no exception object: a dynamic-array index out
  of range in a program without SysUtils.  pdr stops at the runtime's
  _RuntimeError with the code and the message, and the call stack leads
  back to the faulting access. }

var
  Values: array of Int;
  Index: Int;

procedure Probe;
begin
  Index := 3;
  WriteLn(Values[Index]);
end;

begin
  SetLength(Values, 3);
  Probe();
end.
