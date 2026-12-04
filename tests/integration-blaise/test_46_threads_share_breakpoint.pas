program test_46_threads_share_breakpoint;

{ Two threads run through the same breakpoint.  Linux ptrace stops only the
  thread that trapped, so pdr stops the other one itself; a breakpoint that
  thread hits meanwhile is not lost but reported on a later continue.  Each
  of the six calls of Work must stop once, and both workers must finish
  with their sums intact. }

uses Classes;

type
  TWorker = class(TThread)
  public
    Sum: Int;
  protected
    procedure Execute; override;
  end;

var
  Total: Int;

function Work(Step: Int): Int;
begin
  Result := Step * 2;
end;

procedure TWorker.Execute;
var
  I: Int;
begin
  for I := 1 to 3 do
    Sum := Sum + Work(7);
end;

var
  A, B: TWorker;
begin
  A := TWorker.Create(False);
  B := TWorker.Create(False);
  A.WaitFor();
  B.WaitFor();
  Total := A.Sum + B.Sum;
  WriteLn('[PROG] Total: ', Total);
end.
