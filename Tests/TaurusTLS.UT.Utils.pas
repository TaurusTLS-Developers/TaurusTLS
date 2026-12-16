{ ****************************************************************************** }
{ *  TaurusTLS                                                                 * }
{ *           https://github.com/JPeterMugaas/TaurusTLS                        * }
{ *                                                                            * }
{ *  Copyright (c) 2024 - 2025 TaurusTLS Developers, All Rights Reserved       * }
{ *                                                                            * }
{ * Portions of this software are Copyright (c) 1993 – 2018,                   * }
{ * Chad Z. Hower (Kudzu) and the Indy Pit Crew – http://www.IndyProject.org/  * }
{ ****************************************************************************** }

{$I ..\Source\TaurusTLSCompilerDefines.inc}
{$I TaurusTLSUTCompilerDefines.inc}
/// <summary>
/// Utility classes to extend DUnitX functionality.
/// </summary>
unit TaurusTLS.UT.Utils;
{$I ..\Source\TaurusTLSLinkDefines.inc}

interface

uses
  System.SysUtils, System.Classes;

{$IFDEF USE_FASTMM5}
type
  TFastMMDebugLog = class
  public const
    cEnvVarNameDll = 'FASTMM_DEBUG_DLL';
    cShortOptNameDll = 'fmd';
    cLongOptNameDll = 'fastmmdebugdll';

    cEnvVarEnable = 'FASTMM_LOG_ENABLE';
    cShortOptEnable = 'fme';
    cLongOptEnable = 'fastmmlogenable';

    cEnvVarLogName = 'FASTMM_LOG_NAME';
    cShorOptLogName = 'fml';
    cLongOptLogName = 'fastmmlogname';
  private class var
    FDebudDLLName: string;
    FReportFileName: string;
    FActive: Boolean;
    FRequireDebugSupport: Boolean;
{$IFDEF MEMLEAK_CHECK}
    FSnapshotFile: string;
    FRunStartAllocation: Cardinal;
    FSnapshotTestNumber: Integer;
{$ENDIF}
  private
    class procedure RegisterOptions; static;
    class function GetActive: boolean; static;
    class procedure SetActive(const Value: boolean); static;
    class function FinalizeFileName(APath, ADefaultFileName: string): string;
  public
    class constructor Create;
    class procedure InitializeOptions; static;
    class procedure Configure; static;
    class procedure ReportAfterRun; static;

    class property DebugModeActive: boolean read GetActive write SetActive;
  end;
  {$ENDIF}

resourcestring
  rcFastMMDebugEnableHelp = 'Enable or disable detailed memory leak';
  rcFastMMLogHelp = 'Memory leak report file name.';
  {$IFDEF USE_FASTMM5}
    {$IFDEF WIN32}
  rcFastMMDllNamelHelp = 'Path to FastMM_FullDebugMode.dll';
    {$ENDIF}
    {$IFDEF WIN64}
  rcFastMMDllNamelHelp = 'Path to FastMM_FullDebugMode64.dll';
    {$ENDIF}
  {$ENDIF}

implementation

uses
  {$IFDEF USE_FASTMM5}
  FastMM5,
{$IFDEF MEMLEAK_CHECK}
  Winapi.Windows, DUnitX.TestFramework, DUnitX.ServiceLocator,
{$ENDIF}
  {$ENDIF}
  DUnitX.CommandLine.Options;

{$IFDEF USE_FASTMM5}

{ TFastMMDebugLoader }

class constructor TFastMMDebugLog.Create;
var
  LEnable: string;
begin
  FDebudDLLName:=FinalizeFileName(GetEnvironmentVariable(cEnvVarNameDll),
    CFastMM_DefaultDebugSupportLibraryName);
  FReportFileName:=FinalizeFileName(GetEnvironmentVariable(cEnvVarLogName),
    FastMM_GetEventLogFilename);
{$IFDEF MEMLEAK_DETAILS}
  FActive := True;
{$ENDIF}
  LEnable := GetEnvironmentVariable(cEnvVarEnable);
  if LEnable <> '' then
  begin
    FActive := SameText(LEnable, 'true') or (LEnable = '1');
    FRequireDebugSupport := FActive;
  end
  else if GetEnvironmentVariable('FASTMM_LOG_ENABLEL') <> '' then
  begin
    FActive := True;
    FRequireDebugSupport := True;
  end;
  RegisterOptions;
end;

class procedure TFastMMDebugLog.InitializeOptions;
begin
  // Referencing the class runs its constructor before command-line parsing.
end;

class function TFastMMDebugLog.FinalizeFileName(APath,
  ADefaultFileName: string): string;
begin
  if APath.IsEmpty then
    Exit(ADefaultFileName);
  if APath.EndsWith('\') then
    Exit(APath+ADefaultFileName);
  Result:=APath;
end;

class procedure TFastMMDebugLog.RegisterOptions;
begin
  TOptionsRegistry.RegisterOption<string>(cLongOptNameDll, cShortOptNameDll,
    rcFastMMDllNamelHelp,
    procedure(Value: string)
    begin
      FDebudDLLName:=Value;
    end
  );
  TOptionsRegistry.RegisterOption<boolean>(cShortOptEnable, cLongOptEnable,
    rcFastMMDebugEnableHelp,
    procedure(Value: boolean)
    begin
      FActive := Value;
      FRequireDebugSupport := Value;
    end
  );
  TOptionsRegistry.RegisterOption<string>(cLongOptLogName, cShorOptLogName,
    rcFastMMLogHelp,
    procedure(Value: string)
    begin
      FReportFileName:=Value;
    end
  );
{$IFDEF MEMLEAK_CHECK}
  TOptionsRegistry.RegisterOption<string>('fastmm-snapshots', 'fms',
    'Write per-test FastMM allocation snapshots to this file.',
    procedure(Value: string)
    begin
      FSnapshotFile := Value;
    end);
{$ENDIF}
end;

class procedure TFastMMDebugLog.SetActive(const Value: boolean);
begin
  if Value <> DebugModeActive then
    if Value then
    begin
      FastMM_DebugSupportLibraryName:=PChar(FDebudDLLName);
      if FRequireDebugSupport and (not FastMM_LoadDebugSupportLibrary) then
        raise Exception.CreateFmt('Could not load FastMM debug support DLL %s',
          [FDebudDLLName]);
      if not FastMM_EnterDebugMode then
        raise Exception.CreateFmt('Could not enable FastMM debug mode using %s',
          [FDebudDLLName]);
    end
    else
      FastMM_ExitDebugMode;
end;

class function TFastMMDebugLog.GetActive: boolean;
begin
  Result:=FastMM_DebugModeActive;
end;

{$IFDEF MEMLEAK_CHECK}
const
  cSnapshotCapacity = 8192;
  cStackCapacity = 16;

type
  TSnapshotBlock = record
    Number, ThreadID: Cardinal;
    Size: NativeInt;
    StackCount: Integer;
    Stack: array[0..cStackCapacity - 1] of NativeUInt;
  end;
  PSnapshotBuffer = ^TSnapshotBuffer;
  TSnapshotBuffer = record
    AfterAllocation: Cardinal;
    Count: Integer;
    Truncated: Boolean;
    Blocks: array[0..cSnapshotCapacity - 1] of TSnapshotBlock;
  end;

  TSnapshotMonitor = class(TInterfacedObject, IMemoryLeakMonitor)
  private
    // Each DUnitX resolution owns its samples. The whole-test monitor
    // calls PostTest repeatedly against the same PreTest baseline.
    FSetupStart, FTestStart, FTearDownStart: Int64;
    FSetupBytes, FTestBytes, FTearDownBytes: Int64;
    FFileName: string;
    FTestNumber: Integer;
    FStartAllocation: Cardinal;
    FStartHeapBytes: Int64;
  public
    constructor Create(const AFileName: string);
    procedure PreSetup;
    procedure PostSetup;
    procedure PreTest;
    procedure PostTest;
    procedure PreTearDown;
    procedure PostTearDown;
    function SetUpMemoryAllocated: Int64;
    function TestMemoryAllocated: Int64;
    function TearDownMemoryAllocated: Int64;
  end;

procedure CaptureBlock(const AInfo: TFastMM_WalkAllocatedBlocks_BlockInfo);
var
  LHeader: PFastMM_DebugBlockHeader;
  LBuffer: PSnapshotBuffer;
  LStackCount: Integer;
begin
  LHeader := AInfo.DebugInformation;
  if (LHeader = nil) or AInfo.BlockIsFree then
    Exit;
  LBuffer := AInfo.UserData;
  if LHeader.AllocationNumber <= LBuffer.AfterAllocation then
    Exit;
  if LBuffer.Count = cSnapshotCapacity then
  begin
    LBuffer.Truncated := True;
    Exit;
  end;
  // FastMM holds arena locks here. Store only scalars in OS-managed memory.
  LStackCount := LHeader.StackTraceEntryCount;
  if LStackCount > cStackCapacity then
    LStackCount := cStackCapacity;
  with LBuffer.Blocks[LBuffer.Count] do
  begin
    Number := LHeader.AllocationNumber;
    ThreadID := LHeader.AllocatedByThread;
    Size := LHeader.UserSize;
    StackCount := LStackCount;
    if StackCount > 0 then
      Move(LHeader.DebugFooter_AllocationStackTracePtr^, Stack[0],
        StackCount * SizeOf(NativeUInt));
  end;
  Inc(LBuffer.Count);
end;

procedure WriteSnapshot(const AFileName, AStage: string; ATestNumber: Integer;
  AStartAllocation: Cardinal; ACompareHeap: Boolean = False;
  AStartHeapBytes: Int64 = 0; AReportedDelta: Int64 = 0);
var
  LBuffer: PSnapshotBuffer;
  LEndHeapBytes: Int64;
  LComplete: Boolean;
  LFile: TextFile;
  I, J: Integer;
begin
  LBuffer := VirtualAlloc(nil, SizeOf(TSnapshotBuffer), MEM_COMMIT or MEM_RESERVE,
    PAGE_READWRITE);
  if LBuffer = nil then
    RaiseLastOSError;
  try
    LBuffer.AfterAllocation := AStartAllocation;
    LEndHeapBytes := 0;
    if ACompareHeap then
      LEndHeapBytes := FastMM_GetUsageSummary.AllocatedBytes;
    LComplete := FastMM_WalkBlocks(CaptureBlock, [], True, LBuffer);
    AssignFile(LFile, AFileName);
    Append(LFile);
    try
      WriteLn(LFile, '# test=', ATestNumber, ' stage=', AStage,
        ' after=', AStartAllocation, ' complete=', LComplete and not LBuffer.Truncated);
      if ACompareHeap then
        WriteLn(LFile, '# heap delta across whole test=', LEndHeapBytes - AStartHeapBytes,
          ' dunitx phase sum=', AReportedDelta);
      for I := 0 to LBuffer.Count - 1 do
        with LBuffer.Blocks[I] do
        begin
          Write(LFile, Number, ',', Size, ',', ThreadID);
          for J := 0 to StackCount - 1 do
            Write(LFile, ',', IntToHex(Stack[J], SizeOf(Pointer) * 2));
          WriteLn(LFile);
        end;
    finally
      CloseFile(LFile);
    end;
  finally
    VirtualFree(LBuffer, 0, MEM_RELEASE);
  end;
end;

constructor TSnapshotMonitor.Create(const AFileName: string);
begin
  inherited Create;
  FFileName := AFileName;
end;

procedure TSnapshotMonitor.PreSetup;
begin
  Inc(TFastMMDebugLog.FSnapshotTestNumber);
  FTestNumber := TFastMMDebugLog.FSnapshotTestNumber;
  FStartAllocation := FastMM_LastAllocationNumber;
  if FTestNumber = 1 then
    TFastMMDebugLog.FRunStartAllocation := FStartAllocation;
  FStartHeapBytes := FastMM_GetUsageSummary.AllocatedBytes;
  FSetupStart := FastMM_GetUsageSummary.AllocatedBytes;
end;

procedure TSnapshotMonitor.PostSetup;
begin
  FSetupBytes := Int64(FastMM_GetUsageSummary.AllocatedBytes) - FSetupStart;
  WriteSnapshot(FFileName, 'post-setup', FTestNumber, FStartAllocation);
end;

procedure TSnapshotMonitor.PreTest;
begin
  FTestStart := FastMM_GetUsageSummary.AllocatedBytes;
end;

procedure TSnapshotMonitor.PostTest;
begin
  FTestBytes := Int64(FastMM_GetUsageSummary.AllocatedBytes) - FTestStart;
  if FTestNumber <> 0 then
    WriteSnapshot(FFileName, 'post-test', FTestNumber, FStartAllocation);
end;

procedure TSnapshotMonitor.PreTearDown;
begin
  FTearDownStart := FastMM_GetUsageSummary.AllocatedBytes;
end;

procedure TSnapshotMonitor.PostTearDown;
begin
  FTearDownBytes := Int64(FastMM_GetUsageSummary.AllocatedBytes) - FTearDownStart;
  if FTestNumber = 0 then
    Exit;
  WriteSnapshot(FFileName, 'post-teardown', FTestNumber, FStartAllocation,
    True, FStartHeapBytes, FSetupBytes +
    FTestBytes + FTearDownBytes);
end;

function TSnapshotMonitor.SetUpMemoryAllocated: Int64;
begin
  Result := FSetupBytes;
end;

function TSnapshotMonitor.TestMemoryAllocated: Int64;
begin
  Result := FTestBytes;
end;

function TSnapshotMonitor.TearDownMemoryAllocated: Int64;
begin
  Result := FTearDownBytes;
end;
{$ENDIF}

class procedure TFastMMDebugLog.Configure;
{$IFDEF MEMLEAK_CHECK}
var
  LFactory: TActivatorDelegate<IMemoryLeakMonitor>;
  LFile: TextFile;
{$ENDIF}
begin
  FastMM_SetEventLogFilename(PChar(FReportFileName));
  FastMM_LogToFileEvents := FastMM_LogToFileEvents +
    [mmetUnexpectedMemoryLeakDetail, mmetUnexpectedMemoryLeakSummary];
{$IFDEF MEMLEAK_CHECK}
  FRequireDebugSupport := FRequireDebugSupport or (FSnapshotFile <> '');
  DebugModeActive := FActive or (FSnapshotFile <> '');
  if FSnapshotFile = '' then
    Exit;
  if SameText(ExpandFileName(FSnapshotFile), ExpandFileName(FReportFileName)) then
    raise Exception.Create('FastMM snapshots and shutdown events require separate files');
  AssignFile(LFile, FSnapshotFile);
  Rewrite(LFile);
  try
    System.WriteLn(LFile, '# allocation number, requested bytes, allocating thread, stack addresses');
  finally
    CloseFile(LFile);
  end;
  if FastMM_GetInstallationState <> mmisInstalled then
    raise Exception.Create('FastMM5 must be installed before enabling snapshots');
  LFactory :=
    function: IMemoryLeakMonitor
    begin
      Result := TSnapshotMonitor.Create(TFastMMDebugLog.FSnapshotFile);
    end;
  TDUnitXServiceLocator.DefaultContainer.RegisterType<IMemoryLeakMonitor>(LFactory);
{$ELSE}
  DebugModeActive := FActive;
{$ENDIF}
end;

class procedure TFastMMDebugLog.ReportAfterRun;
begin
{$IFDEF MEMLEAK_CHECK}
  if FSnapshotTestNumber > 0 then
    WriteSnapshot(FSnapshotFile, 'post-run', 0, FRunStartAllocation);
{$ENDIF}
end;

{$ENDIF}

end.
