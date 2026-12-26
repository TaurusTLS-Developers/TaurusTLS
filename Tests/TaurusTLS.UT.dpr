{ ****************************************************************************** }
{ *  TaurusTLS                                                                 * }
{ *           https://github.com/JPeterMugaas/TaurusTLS                        * }
{ *                                                                            * }
{ *  Copyright (c) 2024 - 2025 TaurusTLS Developers, All Rights Reserved       * }
{ *                                                                            * }
{ * Portions of this software are Copyright (c) 1993 – 2018,                   * }
{ * Chad Z. Hower (Kudzu) and the Indy Pit Crew – http://www.IndyProject.org/  * }
{ ****************************************************************************** }
program TaurusTLS.UT;

{$IFNDEF TESTINSIGHT}
{$APPTYPE CONSOLE}
{$ENDIF}

(*
{STRONGLINKTYPES directive is commented in this project
to avoid TaurusTLS.UT.Utils.TFastMM5Log class initialization on start-up.}

{$STRONGLINKTYPES ON}
*)

{$I TaurusTLSUTCompilerDefines.inc}

uses
  {$IFDEF USE_FASTMM5}
  FastMM5,
  {$IFDEF MEMLEAK_CHECK}
  DUnitX.MemoryLeakMonitor.FastMM5,
  {$ENDIF MEMLEAK_CHECK}
  {$ENDIF USE_FASTMM5}
  System.SysUtils,
  {$IFDEF TESTINSIGHT}
  TestInsight.DUnitX,
  {$ELSE}
  DUnitX.Loggers.Console,
  DUnitX.Loggers.Xml.NUnit,
  {$ENDIF }
  DUnitX.TestFramework,
  TaurusTLS.UT.Utils in 'TaurusTLS.UT.Utils.pas',
  TaurusTLS.UT.TestClasses in 'TaurusTLS.UT.TestClasses.pas',
  TaurusTLS.UT.Random in 'TaurusTLS.UT.Random.pas',
  TaurusTLS.UT.Headers.Bio in 'TaurusTLS.UT.Headers.Bio.pas',
  TaurusTLS.UT.SSLContainers in 'TaurusTLS.UT.SSLContainers.pas',
  TaurusTLS.UT.Encryptors in 'TaurusTLS.UT.Encryptors.pas',
  TaurusTLS.UT.Signers in 'TaurusTLS.UT.Signers.pas',
  TaurusTLS.UT.SSLContainersHelpers in 'TaurusTLS.UT.SSLContainersHelpers.pas',
  TaurusTLS.UT.Context in 'TaurusTLS.UT.Context.pas',
  TaurusTLS.UT.InputRanges in 'TaurusTLS.UT.InputRanges.pas',
  TaurusTLS.UT.FIPSProperties in 'TaurusTLS.UT.FIPSProperties.pas',
  TaurusTLS.UT.Loader in 'TaurusTLS.UT.Loader.pas',
  TaurusTLS.IT.IOHandlers in 'TaurusTLS.IT.IOHandlers.pas',
  TaurusTLS.UT.NTLM in 'TaurusTLS.UT.NTLM.pas',
  TaurusTLS.UT.FIPS in 'TaurusTLS.UT.FIPS.pas',
  TaurusTLS.UT.Utils.Tests in 'TaurusTLS.UT.Utils.Tests.pas';

{ keep comment here to protect the following conditional from being removed by the IDE when adding a unit }
{$IFNDEF TESTINSIGHT}
var
  runner: ITestRunner;
  results: IRunResults;
  logger: ITestLogger;
  nunitLogger : ITestLogger;
{$ENDIF}
begin
{$IFDEF TESTINSIGHT}
  TestInsight.DUnitX.RunRegisteredTests;
{$ELSE}
  try
    //Check command line options, will exit if invalid
{$IFDEF USE_FASTMM5}
    TFastMMDebugLog.InitializeOptions;
{$ENDIF}
    TDUnitX.CheckCommandLine;
    // Fixtures share mutable OpenSSL loader state even with static linking.
    TDUnitX.Options.MaxDegreeOfParallelism := 1;
{$IFDEF USE_FASTMM5}
    TFastMMDebugLog.Configure;
{$ENDIF}
    //Create the test runner
    runner := TDUnitX.CreateRunner;
    //Tell the runner to use RTTI to find Fixtures
    runner.UseRTTI := True;
    //When true, Assertions must be made during tests;
    runner.FailsOnNoAsserts := False;

    //tell the runner how we will log things
    //Log to the console window if desired
    if TDUnitX.Options.ConsoleMode <> TDunitXConsoleMode.Off then
    begin
      logger := TDUnitXConsoleLogger.Create(TDUnitX.Options.ConsoleMode = TDunitXConsoleMode.Quiet);
      runner.AddLogger(logger);
    end;
    //Generate an NUnit compatible XML File
    nunitLogger := TDUnitXXMLNUnitFileLogger.Create(TDUnitX.Options.XMLOutputFile);
    runner.AddLogger(nunitLogger);

    //Run tests
    results := runner.Execute;
    if not results.AllPassed then
      System.ExitCode := EXIT_ERRORS;
{$IFDEF USE_FASTMM5}
    TFastMMDebugLog.ReportAfterRun;
{$ENDIF}

    {$IFNDEF CI}
    //We don't want this happening when running under CI.
    if TDUnitX.Options.ExitBehavior = TDUnitXExitBehavior.Pause then
    begin
      System.Write('Done.. press <Enter> key to quit.');
      System.Readln;
    end;
    {$ENDIF}
  except
    on E: Exception do
      System.Writeln(E.ClassName, ': ', E.Message);
  end;
{$ENDIF}
end.
