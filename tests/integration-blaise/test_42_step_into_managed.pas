program test_42_step_into_managed;

{ step (step-into) moves by source line even when the line calls runtime
  helpers that carry no line information (string reference counting,
  concatenation, WriteLn).  Each step must reach the next user line: the
  callee's first line, the next line inside it, and back in the caller.
  Locals and a following "next" use the address the step stopped at, not
  the breakpoint hit before it. }

procedure Log(const Msg: string);
var
  LS: string;
begin
  LS := '[log] ' + Msg;
  WriteLn(LS);
end;

var
  S: string;
begin
  S := 'Graeme';
  WriteLn('Hello ' + S);
  Log(S);
  WriteLn('Done');
end.
