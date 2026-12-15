unit TaurusTLS.UT.Loader;

{$I ..\Source\TaurusTLSCompilerDefines.inc}
{$I ..\Source\TaurusTLSLinkDefines.inc}

interface

uses
  System.SysUtils,
  System.Classes,
  System.IOUtils,
  DUnitX.TestFramework,
  DUnitX.Types,
  IdGlobal,
  IdCTypes,
  IdContext,
  TaurusTLSLoader,
  TaurusTLSExceptionHandlers,
  TaurusTLS_ResourceStrings,
  TaurusTLSConsts,
  TaurusTLS.UT.TestClasses,
  TaurusTLS;

type
  // Expected failures injected by lifecycle observers; safe to filter by class in the debugger.
  ELoaderObserverError = class(Exception);
  // Unexpected worker failures stay distinct from deliberately injected exceptions.
  ELoaderWorkerError = class(Exception);
  // Header cleanup tests retain the loader-error ancestry and a separate debugger filter.
  ELoaderHeaderCleanupError = class(ETaurusTLSLoaderError);

  // Base fixture providing shared setup, teardown, and temporary configuration file helpers.
  TLoaderBaseFixture = class(TOsslBaseFixture)
  protected
    FTempDir: string;
    FValidConfigFile: string;
    FInvalidSyntaxConfigFile: string;
    FOrigOpenSSLPath: string;
    FOrigSSLLibVersions: string;
    FOrigConfigFile: string;
    FOrigCurrentDir: string;
    FOrigConfEnv: string;
    FOrigModulesEnv: string;
    FHadConfEnv: Boolean;
    FHadModulesEnv: Boolean;
    FStateCaptured: Boolean;
    FLockHeld: Boolean;

    // Writes a configuration into the fixture's temporary directory.
    function CreateTempConfigFile(const AContent: string; const AFileName: string = ''): string;
    // Decodes validated hexadecimal byte pairs.
    function HexToBytes(const AHexStr: string): TBytes;
    // Decodes UTF-16LE test data, including embedded null characters.
    function HexToUnicodeString(const AHexStr: string): string;
  public
    // Captures state and establishes an isolated loader environment.
    [Setup]
    procedure Setup;
    // Unloads and restores configuration, paths, and environment.
    [TearDown]
    procedure Teardown;
  end;

  [TestFixture]
  [Category('Loader,Loader.Component')]
  TLoaderComponentFixture = class(TLoaderBaseFixture)
  private
    FContextLoadCount: Integer;
    FFailContextAt: Integer;
    procedure UnexpectedServerExecute(AContext: TIdContext);
    procedure LoadTestContext(ASender: TObject; AContext: TTaurusTLSContext;
      var ASkipDefaultLoader: Boolean);
  public
    // Fail a custom loader before publication, then retry without resetting OpenSSL.
    [Test]
    procedure Client_ContextFailureRetry;
    // Real Indy entry points must reject TLS setup errors before transport startup.
    [NamedTestCase('ClientNotLoaded', 'False,False')]
    [NamedTestCase('ServerNotLoaded', 'True,False')]
    [NamedTestCase('ClientMisconfigured', 'False,True')]
    [NamedTestCase('ServerMisconfigured', 'True,True')]
    procedure IOHandler_StartupFailure(const AServer, ALoaded: Boolean);
    // Default and SNI contexts form one transaction; Shutdown permits a fresh Init.
    [NamedTestCase('Default', '1')]
    [NamedTestCase('FirstSNI', '2')]
    [NamedTestCase('LastSNI', '3')]
    procedure Server_ContextFailureRetry(const AFailAt: Integer);
    // AutoLoad is opt-in; an already initialized runtime works with either setting.
    [NamedTestCase('Disabled', 'False')]
    [NamedTestCase('Enabled', 'True')]
    procedure Client_AutoLoad(const AEnabled: Boolean);
    [NamedTestCase('Disabled', 'False')]
    [NamedTestCase('Enabled', 'True')]
    procedure Server_AutoLoad(const AEnabled: Boolean);
    // Clones and server-created handlers inherit the owner's loading policy.
    [NamedTestCase('Disabled', 'False')]
    [NamedTestCase('Enabled', 'True')]
    procedure IOHandler_AutoLoadCopies(const AEnabled: Boolean);
    // A failed automatic load leaves no server context and permits an explicit reset.
    [Test]
    procedure Server_AutoLoadFailure;

    // Verifies context construction stays inactive and native initialization requires explicit loading.
    [Test]
    procedure Context_ExplicitReadiness;
    // Verifies components share status, metadata and global Unload; destruction does not unload.
    [Test]
    procedure Facade_SharedLifecycle;
    // Round-trips a component through a stream and checks automatic, disabled and designer loading.
    [NamedTestCase('Automatic', '0')]
    [NamedTestCase('Disabled', '1')]
    [NamedTestCase('Designer', '2')]
    procedure Facade_Startup(const AKind: Integer);
    // Verifies automatic startup converts a blocked Load returning False into an exception.
    [Test]
    procedure Facade_StartupFailure;
    // Streams settings and verifies only the running target is applied before an explicit Load.
    [Test]
    procedure Platform_DefaultsAndSelection;
    // Verifies scalar properties are public, share singleton configuration and reject changes while ready.
    [Test]
    procedure Platform_RuntimeConfiguration;
    // Round-trips all target settings and verifies collection assignment copies independent item values.
    [Test]
    procedure Platform_StreamingAndAssign;

    // Reject required empty platform settings in the designer and after streaming.
    [NamedTestCase('EnableWithoutFile', '0')]
    [NamedTestCase('ClearRequiredFile', '1')]
    [NamedTestCase('InvalidStream', '2')]
    procedure Platform_RequiredConfig(const AKind: Integer);

    // Rejects duplicate current or foreign targets before applying startup configuration.
    [NamedTestCase('Current', '0')]
    [NamedTestCase('OtherTarget', '1')]
    procedure Platform_DuplicateTargets(const AOther: Integer);
    // Allocates six distinct targets through all collection construction routes and rejects a seventh item.
    [NamedTestCase('Add', '0')]
    [NamedTestCase('BaseAdd', '1')]
    [NamedTestCase('Insert', '2')]
    [NamedTestCase('Constructor', '3')]
    procedure Platform_UniqueAdditions(const AKind: Integer);
    // Rejects duplicate item assignment or collection movement before changing either collection.
    [NamedTestCase('Assign', '0')]
    [NamedTestCase('Move', '1')]
    procedure Platform_DuplicateItemMutation(const AKind: Integer);
    // Rejects duplicate streamed targets, including omitted Win32 defaults, in every owner/runtime state.
    [NamedTestCase('RuntimeExplicit', 'False,0')]
    [NamedTestCase('RuntimeDefault', 'True,0')]
    [NamedTestCase('DesignerExplicit', 'False,1')]
    [NamedTestCase('DesignerDefault', 'True,1')]
    [NamedTestCase('ReadyExplicit', 'False,2')]
    [NamedTestCase('ReadyDefault', 'True,2')]
    [NamedTestCase('FailedExplicit', 'False,3')]
    [NamedTestCase('FailedDefault', 'True,3')]
    procedure Platform_DuplicateStreaming(const AOmitted: Boolean; const AState: Integer);

    // Verifies the stable target names, default suffix lists and minimum supported OpenSSL version.
    [Test]
    procedure Platform_SupportedTargets;
    // Checks stored suffix settings for every platform group, without loading OpenSSL.
    // All groups are editable on any host; static builds ignore these values at runtime.
    // These cases do not establish dynamic-loading support for the selected platform.
    [NamedTestCase('Windows32', 'tlpWindows32,-4;-3;')]
    {$IF DEFINED(WINDOWS) AND (DEFINED(CPUARM64) OR DEFINED(CPUAARCH64) OR DEFINED(ARM64EC))}
    [NamedTestCase('Windows64', 'tlpWindows64,-4-arm64;-3-arm64;')]
    {$ELSE}
    [NamedTestCase('Windows64', 'tlpWindows64,-4-x64;-3-x64;')]
    {$IFEND}
    [NamedTestCase('Linux', 'tlpLinux,.4:.3')]
    [NamedTestCase('MacOS', 'tlpMacOS,.4:.3')]
    [NamedTestCase('Android', 'tlpAndroid,.4:.3')]
    [NamedTestCase('iOS', 'tlpiOS,.4:.3')]
    procedure Platform_Versions(const ATargetName, AExpected: string);
    // Verifies changed runtime paths or versions are rejected while loaded without altering configuration.
{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    [NamedTestCase('Path', '0')]
    [NamedTestCase('Versions', '1')]
{$ENDIF}
    [NamedTestCase('Config', '2')]
    procedure Platform_ReadyMutation(const AKind: Integer);
    // Checks repeated Load shares readiness and failed loads require explicit Unload before retry.
    [Test]
    procedure Platform_DefaultReadyAndFailureReset;
    // Reads a second component from a stream and verifies ready or failed singleton state is preserved.
    [NamedTestCase('Ready', 'False')]
    [NamedTestCase('Failed', 'True')]
    procedure Platform_StreamingPreservesState(const AFailed: Boolean);
    // Streams empty or blank settings and verifies normal defaults replace inactive configuration.
    [NamedTestCase('Empty', 'False')]
    [NamedTestCase('BlankEntry', 'True')]
    procedure Platform_StreamingDefaults(const AEntry: Boolean);
    // Rejects runtime collection and item edits without mutation, both inactive and ready.
    [NamedTestCase('Add', '0')]
    [NamedTestCase('Insert', '1')]
    [NamedTestCase('Delete', '2')]
    [NamedTestCase('Clear', '3')]
    [NamedTestCase('Assign', '4')]
    [NamedTestCase('ItemAssign', '5')]
    [NamedTestCase('Target', '6')]
    [NamedTestCase('Path', '7')]
    [NamedTestCase('Config', '8')]
    [NamedTestCase('CustomVersions', '10')]
    [NamedTestCase('ItemIndex', '18')]
    [NamedTestCase('Detach', '19')]
    [NamedTestCase('MoveToRuntime', '20')]
    [NamedTestCase('CollectionProperty', '21')]
    [NamedTestCase('ItemCreate', '23')]
    [NamedTestCase('BaseClear', '24')]
    [NamedTestCase('BaseDelete', '25')]
    procedure Platform_RuntimeMutation(const AOperation: Integer);
  end;

  // Group 1: Configuration file path validation, syntax errors, and expansion tests.
  [TestFixture]
  [Category('Loader,Loader.Config')]
  TLoaderConfigFixture = class(TLoaderBaseFixture)
  public
    // Tests that ConfigFile is initially empty and loader is not loaded.
    [Test]
    procedure Config_Initial;

    // Missing optional explicit files are skipped; required files and invalid contents remain strict.
    [NamedTestCase('OptionalEmpty', 'False,0')]
    [NamedTestCase('RequiredEmpty', 'True,0')]
    [NamedTestCase('OptionalValid', 'False,1')]
    [NamedTestCase('RequiredValid', 'True,1')]
    [NamedTestCase('OptionalMissing', 'False,2')]
    [NamedTestCase('RequiredMissing', 'True,2')]
    [NamedTestCase('OptionalInvalid', 'False,3')]
    [NamedTestCase('RequiredInvalid', 'True,3')]
    [NamedTestCase('OptionalDirectory', 'False,4')]
    [NamedTestCase('RequiredDirectory', 'True,4')]
    procedure Config_RequiredPolicy(const ARequired: Boolean; const AKind: Integer);

    // A failed preflight requires explicit reset; ready settings cannot change.
    [Test]
    procedure Config_RequiredRecovery;


    // Tests that ConfigFile accepts valid path formats prior to loading.
    [Test]
    procedure Config_SetValid;

    // Tests that ConfigFile rejects invalid platform path characters.
    // 'bad'#0'path.cnf'
    [NamedTestCase('EmbeddedNull', '620061006400000070006100740068002E0063006E006600')]
    {$IFDEF MSWINDOWS}
    // 'bad|path.cnf'
    [NamedTestCase('Pipe',         '6200610064007C0070006100740068002E0063006E006600')]
    // 'bad<path.cnf'
    [NamedTestCase('LessAngle',    '6200610064003C0070006100740068002E0063006E006600')]
    // 'bad>path.cnf'
    [NamedTestCase('GreaterAngle', '6200610064003E0070006100740068002E0063006E006600')]
    // 'bad?path.cnf'
    [NamedTestCase('QuestionMark', '6200610064003F0070006100740068002E0063006E006600')]
    // 'bad*path.cnf'
    [NamedTestCase('Asterisk',     '6200610064002A0070006100740068002E0063006E006600')]
    // 'bad"path.cnf'
    [NamedTestCase('DoubleQuote',  '620061006400220070006100740068002E0063006E006600')]
    {$ENDIF}
    procedure Config_InvalidChars(const AHexPath: string);

    // Tests that passing a directory path to ConfigFile is rejected on Load.
    [Test]
    procedure Config_RejectDir;

    // Tests that passing a non-existent file path to ConfigFile is rejected on Load.
    [Test]
    procedure Config_RejectMissing;

    // Tests that loading with a valid configuration file succeeds.
    [Test]
    procedure Config_ValidLoad;

    // Tests that malformed configuration syntax raises ETaurusTLSConfigFileLoadError.
    [Test]
    procedure Config_InvalidSyntax;

    // Verifies recovery from missing-file and directory path failures.
    [NamedTestCase('MissingFile', '0')]
    [NamedTestCase('Directory', '1')]
    procedure Config_PathFailureRecovery(const APathKind: Integer);

    // Tests that Unload clears the active effective configuration filename.
    [Test]
    procedure Config_UnloadClears;

    // Tests that relative configuration paths expand to absolute paths on Load.
    [NamedTestCase('SubDir', 'sub/test.cnf')]
    [NamedTestCase('CurrentDir', './test.cnf')]
    procedure Config_RelativePath(const ARelPath: string);

    // Tests that configuration paths containing Unicode characters are supported.
    [NamedTestCase('Accents', 'Conf_éà_Üñîçødé.cnf')]
    [NamedTestCase('Cyrillic', 'Конфиг_Тест.cnf')]
    procedure Config_UnicodePath(const AUnicodeFileName: string);
  end;

  // Group 2: Repeated load/unload calls, state persistence, mutation guards, and circuit breaker tests.
  [TestFixture]
  [Category('Loader,Loader.Lifecycle')]
  TLoaderLifecycleFixture = class(TLoaderBaseFixture)
  public
    {$IFDEF OPENSSL_STATIC_LINK_MODEL}
    // Verifies that the static loader instance is non-nil, uninitialized, and inert.
    [Test]
    procedure Static_State;
    {$ENDIF}

    // Tests that a second Load succeeds without repeating initialization.
    [Test]
    procedure Life_DoubleLoad;

    // Verifies stable readiness states through failure, reset, and successful loading.
    [Test]
    procedure State_Lifecycle;

    // Check raw numeric metadata and repeat loading after native cleanup.
    [Test]
    procedure Life_VersionNumber;

    // Verifies concurrent queries share one loader and concurrent action registrations are retained.
    [NamedTestCase('Queries', '0')]
    [NamedTestCase('Registrations', '1')]
    procedure Life_ConcurrentSingleton(const ARegister: Integer);

    // Competing Load callers wait for one initialization and share its ready result.
    [NamedTestCase('Workers2', '2')]
    [NamedTestCase('Workers3', '3')]
    [NamedTestCase('Workers15', '15')]
    [NamedTestCase('Workers32', '32')]
    procedure Life_ConcurrentLoad(const AWorkerCount: Integer);

    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    // Each header's aliases raise while unloaded and work after loading/reloading.
    [NamedTestCase('Native', '0')]
    [NamedTestCase('ASN1', '1')]
    [NamedTestCase('Configuration', '2')]
    [NamedTestCase('CertificateTransparency', '3')]
    [NamedTestCase('PKCS7', '4')]
    [NamedTestCase('SSL', '5')]
    [NamedTestCase('X509', '6')]
    [NamedTestCase('X509Verification', '7')]
    [NamedTestCase('X509Extensions', '8')]
    [NamedTestCase('X509Policy', '9')]
    procedure Stack_AliasesLifecycle(const AHeader: Integer);
    // Restores native and legacy stack routines from nil or the unloaded stub.
    [NamedTestCase('NilBindings', 'False')]
    [NamedTestCase('UnboundStubBindings', 'True')]
    procedure Stack_Rebind(const AStartWithStub: Boolean);
    // A repeated binding pass preserves a caller's valid replacement routine.
    [Test]
    procedure Stack_PreservesExistingBindings;
    // Loaded values must describe the chosen installation and restore the original inputs.
    [NamedTestCase('AbsoluteDirectory', 'False')]
    [NamedTestCase('RelativeDirectory', 'True')]
    procedure Life_EffectiveLibrarySettings(const ARelative: Boolean);
    // A matching crypto library must not be paired with another suffix candidate.
    [Test]
    procedure Life_RejectMixedSuffixes;
    {$IFDEF UNITTEST}
    // Model an OS loader returning SSL from elsewhere despite an absolute request.
    [Test]
    procedure Life_RejectForeignSSLDirectory;
    {$ENDIF}
    // Verifies missing libraries fail without dispatching actions and permit explicit recovery.
    [Test]
    procedure Life_MissingLibraries;
    {$IFDEF MSWINDOWS}
    // Verifies a crypto-only deployment releases its partial library handle after failure.
    [Test]
    procedure Life_PartialLibrary;
    {$ENDIF}
    {$ENDIF}

    {$IFDEF UNITTEST}
    // Reset clears test state and spare buffers while preserving identity and unit actions.
    [Test]
    procedure Life_TestReset;
    {$ENDIF}

    // Tests that successive Unload calls are safe no-ops.
    [Test]
    procedure Life_DoubleUnload;

    // Tests that repeated Load calls preserve the active configuration.
    [Test]
    procedure Life_PreserveConfig;

    // Tests that failure circuit breaker persists until explicit Unload.
    [Test]
    procedure Life_CircuitBreaker;

    // Tests that ConfigFile modification is rejected while loaded.
    [Test]
    procedure Life_RejectConfigWhenLoaded;

    // Tests that property mutation while failed is accepted, but Load remains blocked.
    [NamedTestCase('ConfigFile', '0')]
    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    [NamedTestCase('OpenSSLPath', '1')]
    [NamedTestCase('SSLLibVersions', '2')]
    {$ENDIF}
    procedure Life_MutateWhenFailed(const APropId: Integer);
  end;

  // Group 3: Lifecycle action callbacks, execution ordering, and rollback tests.
  [TestFixture]
  [Category('Loader,Loader.Callbacks')]
  TLoaderCallbacksFixture = class(TLoaderBaseFixture)
  public
    // Initializes the base fixture and resets callback observers and diagnostics injection.
    [Setup]
    procedure Setup;
    // Disables callback observers before restoring the base fixture state.
    [TearDown]
    procedure Teardown;

    // Verifies that OpenSSL routines remain callable during load and unload callbacks in both linking models.
    [Test]
    procedure CB_DispatchLive;

    // Tests that action callbacks execute in strict reverse registration order on unload.
    [Test]
    procedure CB_ReverseUnload;

    // Tests that double load and unload cycles do not duplicate callback triggers.
    [Test]
    procedure CB_NoDuplicates;

    // Tests that granular rollback fires only for executed callbacks on load failure.
    [Test]
    procedure CB_RollbackOnFail;

    // Tests that internal failure teardown preserves FailedToLoad diagnostics.
    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    [Test]
    procedure CB_PreserveDiag;
    {$ENDIF}

    // Verifies that callback failure blocks retries until explicit Unload.
    [Test]
    procedure CB_FailureRecovery;

    // Verifies recursive public lifecycle calls raise without altering the outer operation.
    [NamedTestCase('LoadDuringLoad', '1,0')]
    [NamedTestCase('UnloadDuringLoad', '1,1')]
    [NamedTestCase('RollbackDuringLoad', '1,2')]
    [NamedTestCase('LoadDuringUnload', '2,0')]
    [NamedTestCase('UnloadDuringUnload', '2,1')]
    [NamedTestCase('RollbackDuringUnload', '2,2')]
    [NamedTestCase('RegisterDuringLoad', '1,3')]
    [NamedTestCase('RegisterDuringUnload', '2,3')]
    [NamedTestCase('UnregisterDuringLoad', '1,4')]
    [NamedTestCase('UnregisterDuringUnload', '2,4')]
    procedure State_Recursive(const APhase, AOperation: Integer);

    // Ready registration runs immediately; failed registration queues until reset.
    [NamedTestCase('Ready', '0')]
    [NamedTestCase('Failed', '1')]
    procedure CB_RegistrationState(const AFailed: Integer);
    [NamedTestCase('Inactive', '0')]
    [NamedTestCase('Ready', '1')]
    [NamedTestCase('Failed', '2')]
    procedure CB_Unregister(const AState: Integer);
    [Test]
    procedure CB_RegistrationIdentity;
    [NamedTestCase('Load', '0')]
    [NamedTestCase('Unload', '1')]
    procedure CB_ImmediateFailure(const AUnload: Integer);
    [NamedTestCase('LoadDuringAdd', '0,0')]
    [NamedTestCase('UnloadDuringAdd', '0,1')]
    [NamedTestCase('RegisterDuringAdd', '0,2')]
    [NamedTestCase('UnregisterDuringAdd', '0,3')]
    [NamedTestCase('LoadDuringRemove', '1,0')]
    [NamedTestCase('UnloadDuringRemove', '1,1')]
    [NamedTestCase('RegisterDuringRemove', '1,2')]
    [NamedTestCase('UnregisterDuringRemove', '1,3')]
    procedure CB_ImmediateReentry(const AUnload, AOperation: Integer);
    [NamedTestCase('Register', '0')]
    [NamedTestCase('Unregister', '1')]
    procedure CB_ConcurrentMutation(const ARemove: Integer);

    // Concurrent workers register/remove distinct actions once without changing readiness.
    // Worker count and initial readiness are supplied by each test case; no stress loops.
    [NamedTestCase('Inactive2', '2,0')]
    [NamedTestCase('Ready2', '2,1')]
    [NamedTestCase('Inactive3', '3,0')]
    [NamedTestCase('Ready3', '3,1')]
    [NamedTestCase('Inactive15', '15,0')]
    [NamedTestCase('Ready15', '15,1')]
    [NamedTestCase('Inactive32', '32,0')]
    [NamedTestCase('Ready32', '32,1')]
    procedure CB_ConcurrentActions(const AWorkerCount, AReady: Integer);

    // Verifies an uncaught recursive-call error fails initialization and permits later recovery.
    [Test]
    procedure State_RecursiveFailure;

    // Verifies readiness queries on another thread do not wait for a loading callback.
    [Test]
    procedure State_ReadDuringLoad;

    // Verifies readiness queries on another thread do not wait for an unloading callback.
    [Test]
    procedure State_ReadDuringUnload;

    // Verifies changed values are rejected and repeated inputs are safe during callbacks.
    [NamedTestCase('LoadConfigChange', '1,0,0')]
    [NamedTestCase('UnloadConfigChange', '2,0,0')]
    [NamedTestCase('RollbackConfigChange', '3,0,0')]
    [NamedTestCase('LoadConfigRepeat', '1,0,1')]
    [NamedTestCase('UnloadConfigRepeat', '2,0,1')]
    [NamedTestCase('RollbackConfigRepeat', '3,0,1')]
    [NamedTestCase('LoadPathChange', '1,1,0')]
    [NamedTestCase('UnloadPathChange', '2,1,0')]
    [NamedTestCase('RollbackPathChange', '3,1,0')]
    [NamedTestCase('LoadPathRepeat', '1,1,1')]
    [NamedTestCase('UnloadPathRepeat', '2,1,1')]
    [NamedTestCase('RollbackPathRepeat', '3,1,1')]
    [NamedTestCase('LoadVersionsChange', '1,2,0')]
    [NamedTestCase('UnloadVersionsChange', '2,2,0')]
    [NamedTestCase('RollbackVersionsChange', '3,2,0')]
    [NamedTestCase('LoadVersionsRepeat', '1,2,1')]
    [NamedTestCase('UnloadVersionsRepeat', '2,2,1')]
    [NamedTestCase('RollbackVersionsRepeat', '3,2,1')]
    [NamedTestCase('LoadRequiredChange', '1,3,0')]
    [NamedTestCase('UnloadRequiredChange', '2,3,0')]
    [NamedTestCase('RollbackRequiredChange', '3,3,0')]
    [NamedTestCase('LoadRequiredRepeat', '1,3,1')]
    [NamedTestCase('UnloadRequiredRepeat', '2,3,1')]
    [NamedTestCase('RollbackRequiredRepeat', '3,3,1')]
    procedure Config_CallbackMutation(const APhase, AProperty, ARepeat: Integer);

    // Verifies effective filename publication follows successful readiness.
    [NamedTestCase('Absolute', '0')]
    [NamedTestCase('Relative', '1')]
    procedure Config_Publication(const ARelative: Integer);

    // Verifies rollback retains configured input without publishing a ready filename.
    [Test]
    procedure Config_RollbackPublication;

    // Verifies metadata and compatibility queries never initialize OpenSSL.
    [Test]
    procedure Info_Passive;

    // Verifies modern metadata values, callback visibility, and cleanup.
    [Test]
    procedure Info_NativeValues;

    // Verifies configuration directories remain fixed after changing the working directory.
    [NamedTestCase('Absolute', '0')]
    [NamedTestCase('Relative', '1')]
    [NamedTestCase('UnicodeDirectory', '2')]
    procedure Info_ConfigDirectory(const AKind: Integer);

    // Verifies direct and compatibility loads share TLS initialization and ownership.
    [Test]
    procedure Runtime_SharedLifecycle;

    // Verifies loader failure rollback and TLS context recovery after an explicit reset.
    [Test]
    procedure Runtime_ActionFailure;

    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    // Verifies unavailable native metadata is represented by empty values.
    [NamedTestCase('NullResult', '0')]
    [NamedTestCase('MissingSymbol', '1')]
    procedure Info_Unavailable(const AKind: Integer);

    // Verifies empty and relative native discovery filenames have stable directory semantics.
    [NamedTestCase('Empty', '0')]
    [NamedTestCase('Relative', '1')]
    [NamedTestCase('Missing', '2')]
    [NamedTestCase('Malformed', '3')]
    [NamedTestCase('Directory', '4')]
    procedure Info_Discovery(const AKind: Integer);

    // An explicit optional file must not invoke discovery, even if defaults exist.
    [NamedTestCase('ValidDefault', 'False')]
    [NamedTestCase('InvalidDefault', 'True')]
    procedure Config_NoFallback(const AInvalidDefault: Boolean);

    // Verifies native crypto/SSL initialization failure occurs before runtime callbacks.
    [NamedTestCase('Crypto', '0')]
    [NamedTestCase('SSL', '1')]
    procedure Runtime_InitFailure(const AKind: Integer);
    {$ENDIF}

    // Verifies unload-action failures do not prevent later action cleanup.
    [Test]
    procedure Life_UnloadActionFailure;

    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    // Verifies all symbol resetters run and readiness fails when cleanup raises.
    [NamedTestCase('SingleFailure', '0')]
    [NamedTestCase('MultipleFailures', '1')]
    procedure Life_UnloaderFailure(const ASecondFailure: Integer);

    // Verifies a load exception survives a subsequent header-cleanup exception.
    [Test]
    procedure Life_PreserveLoadError;
    {$ENDIF}
  end;

implementation

uses
  {$IFDEF MSWINDOWS}
  Winapi.Windows,
  {$ELSE}
  Posix.Stdlib,
  Posix.Unistd,
  {$ENDIF}
  System.SyncObjs,
  System.TypInfo,
  IdTCPClient,
  IdTCPServer,
  TaurusTLS.UT.Utils,
  {$IFDEF UNITTEST}
  TaurusTLSLoader.TestHooks,
  {$ENDIF}
  TaurusTLSHeaders_crypto,
  TaurusTLSHeaders_conf,
  TaurusTLSHeaders_ssl,
  TaurusTLSHeaders_stack,
  TaurusTLSHeaders_asn1,
  TaurusTLSHeaders_ct,
  TaurusTLSHeaders_pkcs7,
  TaurusTLSHeaders_x509,
  TaurusTLSHeaders_x509_vfy,
  TaurusTLSHeaders_x509v3,
  TaurusTLSHeaders_types;

type
  TAutoLoadIOHandlerAccess = class(TTaurusTLSIOHandlerSocket)
  public
    function LoadIfEnabled: Boolean;
    procedure InitializeTLS;
  end;

  TLoaderComponentAccess = class(TTaurusTLSLoader)
  public
    procedure FinishStreaming;
    procedure MarkDesigning;
    procedure MarkRuntime;
  end;

function TAutoLoadIOHandlerAccess.LoadIfEnabled: Boolean;
begin
  Result := TryAutoLoad;
end;

procedure TAutoLoadIOHandlerAccess.InitializeTLS;
begin
  Init;
end;

procedure TLoaderComponentAccess.FinishStreaming;
begin
  Loaded;
end;

procedure TLoaderComponentAccess.MarkDesigning;
begin
  SetDesigning(True);
end;

procedure TLoaderComponentAccess.MarkRuntime;
begin
  SetDesigning(False);
end;

procedure TLoaderComponentFixture.Context_ExplicitReadiness;
var
  LContext: TTaurusTLSContext;
begin
  LContext := TTaurusTLSContext.Create;
  try
    Assert.IsFalse(Loader.IsLoaded, 'Construction must not load OpenSSL');
    Assert.WillRaise(
      procedure
      begin
        LContext.InitContext(sslCtxClient);
      end, ETaurusTLSLoaderError);
    Assert.IsFalse(Loader.IsLoaded, 'Readiness failure must not load OpenSSL');
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load);
    LContext.UseSystemRootCACertificateStore := False;
    LContext.InitContext(sslCtxClient);
  finally
    LContext.Free;
  end;
end;

procedure TLoaderComponentFixture.Facade_SharedLifecycle;
var
  LFirst, LSecond: TTaurusTLSLoader;
begin
  LFirst := TTaurusTLSLoader.Create(nil);
  LSecond := TTaurusTLSLoader.Create(nil);
  try
    Assert.IsTrue(LFirst.LoadOnStart);
    Assert.IsFalse(Loader.IsLoaded, 'Programmatic construction must stay inactive');
    LFirst.OpenSSLPath := Loader.OpenSSLPath;
    LFirst.SSLLibVersions := Loader.SSLLibVersions;
    LFirst.ConfigFile := FValidConfigFile;
    Assert.AreEqual(FValidConfigFile, LSecond.ConfigFile, 'Runtime scalar settings are shared');
    LSecond.OpenSSLPath := Loader.OpenSSLPath;
    LSecond.SSLLibVersions := Loader.SSLLibVersions;
    LSecond.ConfigFile := FValidConfigFile;
    Assert.IsFalse(Loader.IsLoaded, 'Setters must not load');
    Assert.IsTrue(LFirst.Load);
    Assert.IsTrue(LSecond.IsLoaded);
    Assert.AreEqual(Ord(Loader.State), Ord(LSecond.State));
    Assert.AreEqual(Loader.Version, LSecond.Version);
    Assert.AreEqual(Loader.ConfigDirectory, LSecond.ConfigDirectory);
    Assert.AreEqual(Loader.ModulesDirectory, LSecond.ModulesDirectory);
    Assert.AreEqual(Loader.EnginesDirectory, LSecond.EnginesDirectory);
    Assert.IsTrue(Loader.FailedToLoad = LSecond.FailedToLoad);
    Assert.IsTrue(LSecond.Load);
    LFirst.Free;
    LFirst := nil;
    Assert.IsTrue(Loader.IsLoaded, 'Facade destruction must not unload');
    LSecond.Unload;
    Assert.IsFalse(Loader.IsLoaded, 'One Unload is global after repeated Load');
  finally
    LSecond.Free;
    LFirst.Free;
  end;
end;

procedure TLoaderComponentFixture.Facade_Startup(const AKind: Integer);
var
  LSource, LComponent: TLoaderComponentAccess;
  LStream: TMemoryStream;
begin
  LSource := TLoaderComponentAccess.Create(nil);
  try
    LSource.MarkDesigning;
    LStream := TMemoryStream.Create;
    try
      with LSource.PlatformSettings.Add do
      begin
        Target := TTaurusTLSLoader.CurrentTarget;
        OpenSSLPath := Loader.OpenSSLPath;
        CustomSSLLibVersions := Loader.SSLLibVersions;
        ConfigFile := FValidConfigFile;
      end;
      LSource.LoadOnStart := AKind <> 1;
      LStream.WriteComponent(LSource);
      Assert.IsFalse(Loader.IsLoaded, 'Writing properties must not load');
      LStream.Position := 0;
      LComponent := TLoaderComponentAccess.Create(nil);
      try
        if AKind = 2 then
          LComponent.MarkDesigning;
        LStream.ReadComponent(LComponent);
        Assert.AreEqual(AKind = 0, Loader.IsLoaded);
        Assert.AreEqual(AKind <> 1, LComponent.LoadOnStart);
        if AKind <> 2 then
          Assert.AreEqual(FValidConfigFile, LComponent.ConfigFile);
        if AKind = 2 then
        begin
          Assert.WillRaise(
            procedure
            begin
              LComponent.Load;
            end, ETaurusTLSLoaderError);
          Assert.IsFalse(Loader.IsLoaded, 'Explicit design-time Load must stay inactive');
        end;
      finally
        LComponent.Free;
      end;
    finally
      LStream.Free;
    end;
  finally
    LSource.Free;
  end;
end;

procedure TLoaderComponentFixture.Facade_StartupFailure;
var
  LComponent: TLoaderComponentAccess;
begin
  LComponent := TLoaderComponentAccess.Create(nil);
  try
    // A failed configuration trips the circuit breaker. The following automatic
    // load returns False and must become a visible startup exception.
    LComponent.OpenSSLPath := Loader.OpenSSLPath;
    LComponent.SSLLibVersions := Loader.SSLLibVersions;
    LComponent.ConfigFile := TPath.Combine(FTempDir, 'missing.cnf');
    LComponent.RequireConfigFile := True;
    Assert.WillRaise(
      procedure
      begin
        LComponent.Load;
      end, ETaurusTLSConfigFilePathError);
    Assert.WillRaise(
      procedure
      begin
        LComponent.FinishStreaming;
      end, ETaurusTLSLoaderError);
    Assert.AreEqual(Ord(lsLoadedFailed), Ord(Loader.State));
  finally
    LComponent.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_DefaultsAndSelection;
var
  LSource, LTarget: TLoaderComponentAccess;
  LStream: TMemoryStream;
  LSetting: TTaurusTLSPlatformSetting;
begin
  LSource := TLoaderComponentAccess.Create(nil);
  LTarget := TLoaderComponentAccess.Create(nil);
  LStream := TMemoryStream.Create;
  try
    Assert.AreEqual(0, LSource.PlatformSettings.Count);
    LSource.MarkDesigning;
    LSource.LoadOnStart := False;
    LSetting := LSource.PlatformSettings.Add;
    if TTaurusTLSLoader.CurrentTarget = tlpWindows32 then
      LSetting.Target := tlpLinux
    else
      LSetting.Target := tlpWindows32;
    LSetting.ConfigFile := 'foreign-config.cnf';
    LSetting := LSource.PlatformSettings.Add;
    LSetting.Target := TTaurusTLSLoader.CurrentTarget;
    LSetting.OpenSSLPath := Loader.OpenSSLPath;
    LSetting.ConfigFile := FValidConfigFile;
    LSetting.CustomSSLLibVersions := Loader.SSLLibVersions;
    Assert.AreEqual('', Loader.ConfigFile, 'Design settings must stay local');
    LStream.WriteComponent(LSource);
    LStream.Position := 0;
    LStream.ReadComponent(LTarget);
    Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
    Assert.IsFalse(Loader.IsLoaded, 'Disabled automatic loading still restores configuration');
    Assert.IsTrue(LTarget.Load);
  finally
    LStream.Free;
    LTarget.Free;
    LSource.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_RuntimeConfiguration;
var
  LFirst, LSecond: TTaurusTLSLoader;
begin
  LFirst := TTaurusTLSLoader.Create(nil);
  LSecond := TTaurusTLSLoader.Create(nil);
  try
    Assert.IsTrue(GetPropInfo(LFirst.ClassInfo, 'PlatformSettings') <> nil);
    Assert.IsTrue(GetPropInfo(LFirst.ClassInfo, 'LoadOnStart') <> nil);
    Assert.IsTrue(GetPropInfo(LFirst.ClassInfo, 'OpenSSLPath') = nil);
    Assert.IsTrue(GetPropInfo(LFirst.ClassInfo, 'SSLLibVersions') = nil);
    Assert.IsTrue(GetPropInfo(LFirst.ClassInfo, 'ConfigFile') = nil);
    LFirst.ConfigFile := FValidConfigFile;
    Assert.AreEqual(FValidConfigFile, LSecond.ConfigFile);
    Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
    Assert.IsFalse(Loader.IsLoaded);
    Assert.IsTrue(LSecond.Load);
    Assert.WillRaise(
      procedure
      begin
        LFirst.ConfigFile := FInvalidSyntaxConfigFile;
      end, ETaurusTLSConfigFilePathError);
    Assert.AreEqual(FValidConfigFile, LFirst.ConfigFile);
  finally
    LSecond.Free;
    LFirst.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_RequiredConfig(const AKind: Integer);
var
  LComponent: TLoaderComponentAccess;
  LItem: TTaurusTLSPlatformSetting;
  LText: TStringStream;
  LBinary: TMemoryStream;
begin
  LComponent := TLoaderComponentAccess.Create(nil);
  try
    LComponent.MarkDesigning;
    if AKind = 2 then
    begin
      // Property setters defer validation while a form is being streamed.
      // Loaded must reject the completed invalid item even with loading disabled.
      LText := TStringStream.Create('object Loader: TTaurusTLSLoader' + sLineBreak +
        '  LoadOnStart = False' + sLineBreak +
        '  PlatformSettings = <item' + sLineBreak +
        '    RequireConfigFile = True' + sLineBreak +
        '  end>' + sLineBreak + 'end');
      try
        LBinary := TMemoryStream.Create;
        try
          ObjectTextToBinary(LText, LBinary);
          LBinary.Position := 0;
          Assert.WillRaise(
            procedure
            begin
              LBinary.ReadComponent(LComponent);
            end, ETaurusTLSConfigFilePathError);
        finally
          LBinary.Free;
        end;
      finally
        LText.Free;
      end;
    end
    else
    begin
      LItem := LComponent.PlatformSettings.Add;
      Assert.IsFalse(LItem.RequireConfigFile);
      if AKind = 0 then
      begin
        Assert.WillRaise(
          procedure
          begin
            LItem.RequireConfigFile := True;
          end, ETaurusTLSConfigFilePathError);
        Assert.IsFalse(LItem.RequireConfigFile, 'Rejected edits must preserve the item');
      end
      else
      begin
        LItem.ConfigFile := 'deployment.cnf';
        LItem.RequireConfigFile := True;
        Assert.WillRaise(
          procedure
          begin
            LItem.ConfigFile := '';
          end, ETaurusTLSConfigFilePathError);
        Assert.AreEqual('deployment.cnf', LItem.ConfigFile);
      end;
    end;
    Assert.IsFalse(Loader.IsLoaded, 'Design-time validation must not load OpenSSL');
  finally
    LComponent.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_StreamingAndAssign;
var
  LSource, LTarget: TLoaderComponentAccess;
  LStream: TMemoryStream;
  LText: TStringStream;
  LPlatform: TTaurusTLSPlatform;
  LSetting: TTaurusTLSPlatformSetting;
  I: Integer;
begin
  LSource := TLoaderComponentAccess.Create(nil);
  try
    LTarget := TLoaderComponentAccess.Create(nil);
    try
      LSource.MarkDesigning;
      LSource.LoadOnStart := False;
      LSource.ConfigFile := 'runtime-only.cnf';
      for LPlatform := Low(TTaurusTLSPlatform) to High(TTaurusTLSPlatform) do
      begin
        LSetting := LSource.PlatformSettings.Add;
        LSetting.Target := LPlatform;
        Assert.IsFalse(LSetting.RequireConfigFile, 'Missing streamed properties default to False');
        LSetting.ConfigFile := 'config-' + IntToStr(Ord(LPlatform)) + '.cnf';
        LSetting.RequireConfigFile := Odd(Ord(LPlatform));
        LSetting.OpenSSLPath := 'library-' + IntToStr(Ord(LPlatform));
        LSetting.CustomSSLLibVersions := 'stored-even-if-inactive';
      end;
      LStream := TMemoryStream.Create;
      try
        LStream.WriteComponent(LSource);
        LText := TStringStream.Create('');
        try
          LStream.Position := 0;
          ObjectBinaryToText(LStream, LText);
          for LPlatform := Low(TTaurusTLSPlatform) to High(TTaurusTLSPlatform) do
            Assert.IsTrue(Pos('Target = ' + GetEnumName(TypeInfo(TTaurusTLSPlatform),
              Ord(LPlatform)), LText.DataString) > 0,
              'Every Target must be explicit in the form stream, including Windows32');
        finally
          LText.Free;
        end;
        LStream.Position := 0;
        LStream.ReadComponent(LTarget);
      finally
        LStream.Free;
      end;
      Assert.AreEqual(Ord(High(TTaurusTLSPlatform)) + 1, LTarget.PlatformSettings.Count);
      Assert.IsFalse(LTarget.LoadOnStart);
      for I := 0 to LSource.PlatformSettings.Count - 1 do
      begin
        Assert.AreEqual(Ord(LSource.PlatformSettings[I].Target), Ord(LTarget.PlatformSettings[I].Target));
        Assert.IsTrue(LSource.PlatformSettings[I].RequireConfigFile = LTarget.PlatformSettings[I].RequireConfigFile);
        Assert.AreEqual(LSource.PlatformSettings[I].ConfigFile, LTarget.PlatformSettings[I].ConfigFile);
        Assert.AreEqual(LSource.PlatformSettings[I].OpenSSLPath, LTarget.PlatformSettings[I].OpenSSLPath);
        Assert.AreEqual('stored-even-if-inactive', LTarget.PlatformSettings[I].CustomSSLLibVersions);
      end;
      Assert.AreEqual('config-' + IntToStr(Ord(TTaurusTLSLoader.CurrentTarget)) + '.cnf',
        LTarget.ConfigFile, 'Only published platform settings must be streamed');
      LTarget.MarkDesigning;
      LTarget.PlatformSettings := LSource.PlatformSettings;
      LSource.PlatformSettings[0].CustomSSLLibVersions := 'changed-source';
      Assert.AreEqual('stored-even-if-inactive', LTarget.PlatformSettings[0].CustomSSLLibVersions,
        'Assign must copy independent item values');
      Assert.IsFalse(Loader.IsLoaded);
      Assert.IsTrue(LTarget.RequireConfigFile = Odd(Ord(TTaurusTLSLoader.CurrentTarget)));
      Assert.IsTrue(LTarget.PlatformSettings[0].RequireConfigFile = LSource.PlatformSettings[0].RequireConfigFile,
        'Assign must copy the configuration requirement');
      Assert.AreEqual(LTarget.ConfigFile, Loader.ConfigFile);
    finally
      LTarget.Free;
    end;
  finally
    LSource.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_DuplicateTargets(const AOther: Integer);
var
  LComponent: TLoaderComponentAccess;
  LTarget, LOriginalTarget: TTaurusTLSPlatform;
  LItem: TTaurusTLSPlatformSetting;
begin
  LComponent := TLoaderComponentAccess.Create(nil);
  try
    LComponent.MarkDesigning;
    LTarget := TTaurusTLSLoader.CurrentTarget;
    if AOther <> 0 then
      if LTarget = tlpWindows32 then LTarget := tlpLinux else LTarget := tlpWindows32;
    LComponent.PlatformSettings.Add.Target := LTarget;
    LItem := LComponent.PlatformSettings.Add;
    LOriginalTarget := LItem.Target;
    LItem.ConfigFile := 'original.cnf';
    Assert.WillRaise(
      procedure
      begin
        LItem.Target := LTarget;
      end, ETaurusTLSLoaderError);
    Assert.AreEqual(Ord(LOriginalTarget), Ord(LItem.Target));
    Assert.AreEqual('original.cnf', LItem.ConfigFile);
    Assert.AreEqual(2, LComponent.PlatformSettings.Count);
    LComponent.PlatformSettings.Validate;
    Assert.IsFalse(Loader.IsLoaded);
    Assert.AreEqual('', Loader.ConfigFile);
  finally
    LComponent.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_UniqueAdditions(const AKind: Integer);
var
  LComponent: TLoaderComponentAccess;
  LItem: TTaurusTLSPlatformSetting;
  LSeen: set of TTaurusTLSPlatform;
  I, LCount: Integer;

  function AddItem: TTaurusTLSPlatformSetting;
  begin
    case AKind of
      0: Result := LComponent.PlatformSettings.Add;
      1: Result := TTaurusTLSPlatformSetting(TCollection(LComponent.PlatformSettings).Add);
      2: Result := TTaurusTLSPlatformSetting(LComponent.PlatformSettings.Insert(0));
    else
      Result := TTaurusTLSPlatformSetting.Create(LComponent.PlatformSettings);
    end;
  end;

begin
  LComponent := TLoaderComponentAccess.Create(nil);
  try
    LComponent.MarkDesigning;
    LCount := Ord(High(TTaurusTLSPlatform)) - Ord(Low(TTaurusTLSPlatform)) + 1;
    LSeen := [];
    for I := 1 to LCount do
    begin
      LItem := AddItem;
      if I = 1 then
        Assert.AreEqual(Ord(tlpWindows32), Ord(LItem.Target));
      Assert.IsFalse(LItem.Target in LSeen);
      Include(LSeen, LItem.Target);
    end;
    Assert.WillRaise(
      procedure
      begin
        case AKind of
          0: LComponent.PlatformSettings.Add;
          1: TCollection(LComponent.PlatformSettings).Add;
          2: LComponent.PlatformSettings.Insert(0);
        else
          TTaurusTLSPlatformSetting.Create(LComponent.PlatformSettings);
        end;
      end, ETaurusTLSLoaderError);
    Assert.AreEqual(LCount, LComponent.PlatformSettings.Count);
    LComponent.PlatformSettings.Validate;
    // A removed target becomes available again even when its item was not last.
    LComponent.PlatformSettings.Delete(0);
    LItem := AddItem;
    Assert.IsTrue(LItem.Target in LSeen);
    LComponent.PlatformSettings.Validate;
    Assert.AreEqual(LCount, LComponent.PlatformSettings.Count);
  finally
    LComponent.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_DuplicateItemMutation(const AKind: Integer);
var
  LComponent, LOther: TLoaderComponentAccess;
  LItem, LSource: TTaurusTLSPlatformSetting;
begin
  LComponent := TLoaderComponentAccess.Create(nil);
  LOther := TLoaderComponentAccess.Create(nil);
  try
    LComponent.MarkDesigning;
    LOther.MarkDesigning;
    LComponent.PlatformSettings.Add.Target := tlpWindows32;
    LItem := LComponent.PlatformSettings.Add;
    LItem.Target := tlpLinux;
    LItem.ConfigFile := 'original.cnf';
    LSource := LOther.PlatformSettings.Add;
    LSource.Target := tlpWindows32;
    LSource.ConfigFile := 'source.cnf';
    Assert.WillRaise(
      procedure
      begin
        if AKind = 0 then
          LItem.Assign(LSource)
        else
          LSource.Collection := LComponent.PlatformSettings;
      end, ETaurusTLSLoaderError);
    Assert.AreEqual(2, LComponent.PlatformSettings.Count);
    Assert.AreEqual(1, LOther.PlatformSettings.Count);
    Assert.IsTrue(LSource.Collection = LOther.PlatformSettings);
    Assert.AreEqual(Ord(tlpLinux), Ord(LItem.Target));
    Assert.AreEqual('original.cnf', LItem.ConfigFile);
    Assert.AreEqual('source.cnf', LSource.ConfigFile);
    LComponent.PlatformSettings.Validate;
    LOther.PlatformSettings.Validate;
    // Same-item and same-collection assignment must preserve the contents.
    LItem.Assign(LItem);
    LComponent.PlatformSettings.Assign(LComponent.PlatformSettings);
    Assert.AreEqual(2, LComponent.PlatformSettings.Count);
    Assert.AreEqual('original.cnf', LComponent.PlatformSettings[1].ConfigFile);
    // A nonconflicting move is still supported.
    LSource.Target := tlpWindows64;
    LSource.Collection := LComponent.PlatformSettings;
    Assert.AreEqual(0, LOther.PlatformSettings.Count);
    Assert.AreEqual(3, LComponent.PlatformSettings.Count);
    LComponent.PlatformSettings.Validate;
  finally
    LOther.Free;
    LComponent.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_DuplicateStreaming(
  const AOmitted: Boolean; const AState: Integer);
var
  LSource, LTarget: TLoaderComponentAccess;
  LBinary: TMemoryStream;
  LText: TStringStream;
  LConfig: string;
  LState: TTaurusTLSLoaderState;
  LRejected: Boolean;
begin
  LSource := TLoaderComponentAccess.Create(nil);
  LTarget := TLoaderComponentAccess.Create(nil);
  LBinary := TMemoryStream.Create;
  LText := TStringStream.Create('');
  try
    LSource.MarkDesigning;
    LSource.LoadOnStart := False;
    LSource.PlatformSettings.Add.Target := tlpWindows32;
    LSource.PlatformSettings.Add.Target := tlpLinux;
    LBinary.WriteComponent(LSource);
    LBinary.Position := 0;
    ObjectBinaryToText(LBinary, LText);
    if AOmitted then
      LConfig := ''
    else
      LConfig := 'Target = tlpWindows32';
    LConfig := StringReplace(LText.DataString, 'Target = tlpLinux', LConfig, []);
    LText.Free;
    LText := nil;
    LText := TStringStream.Create(LConfig);
    LBinary.Clear;
    ObjectTextToBinary(LText, LBinary);
    LBinary.Position := 0;
    case AState of
      1: LTarget.MarkDesigning;
      2:
        begin
          Loader.ConfigFile := FValidConfigFile;
          Assert.IsTrue(Loader.Load);
        end;
      3:
        begin
          Loader.ConfigFile := FInvalidSyntaxConfigFile;
          Assert.WillRaiseAny(
            procedure
            begin
              Loader.Load;
            end);
          Assert.AreEqual(Ord(lsLoadedFailed), Ord(Loader.State));
        end;
    end;
    LConfig := Loader.ConfigFile;
    LState := Loader.State;
    LRejected := False;
    try
      LBinary.ReadComponent(LTarget);
    except
      on E: Exception do
      begin
        LRejected := True;
        Assert.IsTrue(Pos('Duplicate TaurusTLS platform setting:', E.Message) > 0,
          'Streaming must report the duplicate target: ' + E.Message);
      end;
    end;
    Assert.IsTrue(LRejected, 'Duplicate streamed targets must be rejected');
    Assert.AreEqual(Ord(LState), Ord(Loader.State));
    Assert.AreEqual(LConfig, Loader.ConfigFile);
  finally
    LText.Free;
    LBinary.Free;
    LTarget.Free;
    LSource.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_SupportedTargets;
const
  CExpectedTargets: array[0..5] of string = (
    'tlpAndroid', 'tlpiOS', 'tlpMacOS', 'tlpLinux',
    'tlpWindows32', 'tlpWindows64');
var
  I: Integer;
begin
  Assert.AreEqual(Length(CExpectedTargets), Ord(High(TTaurusTLSPlatform)) + 1);
  for I := 0 to High(CExpectedTargets) do
    Assert.AreEqual(CExpectedTargets[I], GetEnumName(TypeInfo(TTaurusTLSPlatform), I));
  Assert.AreEqual('-4;-3;', COpenSSLDefaultWin32Versions);
  Assert.AreEqual('-4-x64;-3-x64;', COpenSSLDefaultWin64Versions);
  Assert.AreEqual('-4-arm64;-3-arm64;', COpenSSLDefaultARM64Versions);
  Assert.AreEqual('.4:.3', COpenSSLDefaultPosixVersions);
{$IFNDEF OPENSSL_NO_MIN_VERSION}
  Assert.IsTrue(min_supported_ssl_version >= $30000000,
    'The minimum supported version must use OpenSSL encoding for 3.0.0 or later');
{$ENDIF}
end;

procedure TLoaderComponentFixture.LoadTestContext(ASender: TObject;
  AContext: TTaurusTLSContext; var ASkipDefaultLoader: Boolean);
var
  I: Integer;
  LServer: TTaurusTLSServerIOHandler;
begin
  Inc(FContextLoadCount);
  Assert.IsNotNull(AContext.Context, 'The candidate already has a native context');
  // Callbacks see their candidate, but no context is published on the owner yet.
  if ASender is TTaurusTLSServerIOHandler then
  begin
    LServer := TTaurusTLSServerIOHandler(ASender);
    Assert.IsNull(LServer.SSLContext);
    for I := 0 to LServer.Certificates.Count - 1 do
      Assert.IsNull(LServer.Certificates[I].Context);
  end
  else
    Assert.IsNull(TTaurusTLSIOHandlerSocket(ASender).SSLContext);
  ASkipDefaultLoader := True;
  if FContextLoadCount = FFailContextAt then
    raise EInvalidOperation.Create('Injected context loading failure');
end;

procedure TLoaderComponentFixture.UnexpectedServerExecute(AContext: TIdContext);
begin
  Assert.Fail('A startup failure must not create a connection worker');
end;

procedure TLoaderComponentFixture.IOHandler_StartupFailure(
  const AServer, ALoaded: Boolean);
var
  LClient: TIdTCPClient;
  LServer: TIdTCPServer;
  LClientIO: TTaurusTLSIOHandlerSocket;
  LServerIO: TTaurusTLSServerIOHandler;
  LExpected: ExceptClass;
begin
  Loader.ConfigFile := FValidConfigFile;
  FContextLoadCount := 0;
  FFailContextAt := 1;
  if ALoaded then
  begin
    Assert.IsTrue(Load);
    LExpected := EInvalidOperation;
  end
  else
    LExpected := ETaurusTLSLibraryNotLoaded;
  if AServer then
  begin
    LServer := TIdTCPServer.Create(nil);
    try
      LServerIO := TTaurusTLSServerIOHandler.Create(LServer);
      LServerIO.OnContextLoaderCustom := LoadTestContext;
      LServer.IOHandler := LServerIO;
      LServer.DefaultPort := 0;
      LServer.OnExecute := UnexpectedServerExecute;
      Assert.WillRaise(
        procedure
        begin
          LServer.Active := True;
        end, LExpected);
      Assert.IsFalse(LServer.Active, 'The server must fail before starting listeners');
      Assert.IsNull(LServerIO.SSLContext);
    finally
      LServer.Free;
    end;
  end
  else
  begin
    LClient := TIdTCPClient.Create(nil);
    try
      LClientIO := TTaurusTLSIOHandlerSocket.Create(LClient);
      LClientIO.PassThrough := True;
      LClientIO.OnContextLoaderCustom := LoadTestContext;
      LClient.IOHandler := LClientIO;
      LClient.Host := '127.0.0.1';
      LClient.Port := 1;
      Assert.WillRaise(
        procedure
        begin
          LClient.Connect;
        end, LExpected);
      Assert.IsFalse(LClient.Connected, 'Plaintext must not suppress TLS initialization errors');
      Assert.IsNull(LClientIO.SSLContext);
    finally
      LClient.Free;
    end;
  end;
end;

procedure TLoaderComponentFixture.Client_ContextFailureRetry;
var
  LHandler: TAutoLoadIOHandlerAccess;
  LContext: TTaurusTLSContext;
begin
  Loader.ConfigFile := FValidConfigFile;
  FContextLoadCount := 0;
  FFailContextAt := 1;
  LHandler := TAutoLoadIOHandlerAccess.Create(nil);
  try
    LHandler.AutoLoad := True;
    LHandler.PassThrough := True;
    LHandler.OnContextLoaderCustom := LoadTestContext;
    Assert.WillRaise(
      procedure
      begin
        LHandler.InitializeTLS;
      end, EInvalidOperation);
    Assert.IsNull(LHandler.SSLContext, 'A failed candidate must not be retained');
    Assert.IsTrue(Loader.IsLoaded, 'Context failure must not unload OpenSSL');

    FFailContextAt := 0;
    LHandler.InitializeTLS;
    LContext := LHandler.SSLContext;
    Assert.IsNotNull(LContext.Context);
    LHandler.InitializeTLS;
    Assert.IsTrue(LHandler.SSLContext = LContext, 'Repeated Init reuses a complete context');
    Assert.AreEqual(2, FContextLoadCount, 'Repeated Init must not repeat custom loading');
  finally
    LHandler.Free;
  end;
end;

procedure TLoaderComponentFixture.Server_ContextFailureRetry(const AFailAt: Integer);
var
  LHandler: TTaurusTLSServerIOHandler;
  I: Integer;
begin
  Loader.ConfigFile := FValidConfigFile;
  FContextLoadCount := 0;
  FFailContextAt := AFailAt;
  LHandler := TTaurusTLSServerIOHandler.Create(nil);
  try
    LHandler.AutoLoad := True;
    LHandler.OnContextLoaderCustom := LoadTestContext;
    LHandler.Certificates.AddX509File;
    LHandler.Certificates.AddX509File;
    Assert.WillRaise(
      procedure
      begin
        LHandler.Init;
      end, EInvalidOperation);
    Assert.IsNull(LHandler.SSLContext);
    for I := 0 to LHandler.Certificates.Count - 1 do
      Assert.IsNull(LHandler.Certificates[I].Context, 'All SNI candidates must roll back');
    Assert.IsTrue(Loader.IsLoaded);

    FFailContextAt := 0;
    FContextLoadCount := 0;
    LHandler.Init;
    Assert.IsNotNull(LHandler.SSLContext.Context);
    for I := 0 to LHandler.Certificates.Count - 1 do
      Assert.IsNotNull(LHandler.Certificates[I].Context.Context);
    LHandler.Init;
    Assert.AreEqual(3, FContextLoadCount, 'Repeated Init reuses the complete set');
    LHandler.Shutdown;
    Assert.IsNull(LHandler.SSLContext);
    for I := 0 to LHandler.Certificates.Count - 1 do
      Assert.IsNull(LHandler.Certificates[I].Context);
    LHandler.Init;
    Assert.AreEqual(6, FContextLoadCount, 'Reactivation builds a fresh complete set');
  finally
    LHandler.Free;
  end;
end;

procedure TLoaderComponentFixture.Client_AutoLoad(const AEnabled: Boolean);
var
  LHandler: TAutoLoadIOHandlerAccess;
begin
  Loader.ConfigFile := FValidConfigFile;
  LHandler := TAutoLoadIOHandlerAccess.Create(nil);
  try
    Assert.IsFalse(LHandler.AutoLoad, 'Client autoload must default to False');
    LHandler.AutoLoad := AEnabled;
    if AEnabled then
      LHandler.InitializeTLS
    else
    begin
      Assert.WillRaise(
        procedure
        begin
          LHandler.InitializeTLS;
        end, ETaurusTLSLibraryNotLoaded);
      Assert.IsNull(LHandler.SSLContext, 'Rejected initialization must leave no context');
      Assert.IsFalse(Loader.IsLoaded, 'The shared runtime must remain inactive');
      Assert.IsTrue(Load, 'Explicit initialization must still be supported');
      LHandler.InitializeTLS;
    end;
    Assert.IsTrue(Loader.IsLoaded, 'OpenSSL must be ready before creating a context');
    Assert.IsNotNull(LHandler.SSLContext, 'The handler must create its TLS context');
  finally
    // Destroy native consumers before the base fixture unloads the shared runtime.
    LHandler.Free;
  end;
end;

procedure TLoaderComponentFixture.Server_AutoLoad(const AEnabled: Boolean);
var
  LHandler: TTaurusTLSServerIOHandler;
begin
  Loader.ConfigFile := FValidConfigFile;
  LHandler := TTaurusTLSServerIOHandler.Create(nil);
  try
    Assert.IsFalse(LHandler.AutoLoad, 'Server autoload must default to False');
    LHandler.AutoLoad := AEnabled;
    if not AEnabled then
    begin
      Assert.WillRaise(
        procedure
        begin
          LHandler.Init;
        end, ETaurusTLSLibraryNotLoaded, 'Disabled autoload requires explicit initialization');
      Assert.IsFalse(Loader.IsLoaded, 'A rejected initialization must not load OpenSSL');
      Assert.IsNull(LHandler.SSLContext, 'Readiness failure must not allocate a context');
      Assert.IsTrue(Load, 'Explicit initialization must still be supported');
    end;
    // This is the entry point Indy invokes before socket binding and listener events.
    LHandler.Init;
    Assert.IsTrue(Loader.IsLoaded, 'The runtime must be ready after server initialization');
    Assert.IsNotNull(LHandler.SSLContext, 'The server must create its TLS context');
  finally
    LHandler.Free;
  end;
end;

procedure TLoaderComponentFixture.IOHandler_AutoLoadCopies(const AEnabled: Boolean);
var
  LClient, LCopy: TTaurusTLSIOHandlerSocket;
  LServer: TTaurusTLSServerIOHandler;

  procedure CheckAndFree(const AHandler: TTaurusTLSIOHandlerSocket);
  begin
    try
      Assert.IsTrue(AHandler.AutoLoad = AEnabled,
        'A generated handler must preserve the source AutoLoad setting');
    finally
      AHandler.Free;
    end;
  end;

begin
  LClient := TTaurusTLSIOHandlerSocket.Create(nil);
  try
    LClient.AutoLoad := AEnabled;
    LCopy := TTaurusTLSIOHandlerSocket(LClient.Clone);
    CheckAndFree(LCopy);
  finally
    LClient.Free;
  end;

  LServer := TTaurusTLSServerIOHandler.Create(nil);
  try
    LServer.AutoLoad := AEnabled;
    CheckAndFree(TTaurusTLSIOHandlerSocket(LServer.MakeClientIOHandler));
    CheckAndFree(TTaurusTLSIOHandlerSocket(LServer.MakeFTPSvrPort));
    CheckAndFree(TTaurusTLSIOHandlerSocket(LServer.MakeFTPSvrPasv));
  finally
    LServer.Free;
  end;
  Assert.IsFalse(Loader.IsLoaded, 'Copying loading policy must not initialize OpenSSL');
end;

procedure TLoaderComponentFixture.Server_AutoLoadFailure;
var
  LHandler: TTaurusTLSServerIOHandler;
begin
  Loader.ConfigFile := TPath.Combine(FTempDir, 'missing-autoload.cnf');
  Loader.RequireConfigFile := True;
  LHandler := TTaurusTLSServerIOHandler.Create(nil);
  try
    LHandler.AutoLoad := True;
    Assert.WillRaise(
      procedure
      begin
        LHandler.Init;
      end, ETaurusTLSConfigFilePathError, 'Configuration errors must propagate');
    Assert.IsNull(LHandler.SSLContext, 'Failed autoload must not leave a partial context');

    // Keep the loader's normal failure/reset contract; AutoLoad does not bypass it.
    Loader.ConfigFile := FValidConfigFile;
    Assert.WillRaise(
      procedure
      begin
        LHandler.Init;
      end, ETaurusTLSCouldNotLoadSSLLibrary, 'The failed loader must block automatic retry');
    Unload;
    LHandler.Init;
    Assert.IsNotNull(LHandler.SSLContext, 'Initialization must recover after an explicit reset');
  finally
    LHandler.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_Versions(const ATargetName, AExpected: string);
var
  LOwner: TLoaderComponentAccess;
  LItem: TTaurusTLSPlatformSetting;
begin
  LOwner := TLoaderComponentAccess.Create(nil);
  try
    LOwner.MarkDesigning;
    LItem := LOwner.PlatformSettings.Add;
    LItem.Target := TTaurusTLSPlatform(GetEnumValue(TypeInfo(TTaurusTLSPlatform), ATargetName));
    Assert.AreEqual(AExpected, LItem.ResolveSSLLibVersions);
    LItem.CustomSSLLibVersions := 'customer-first;customer-second';
    Assert.AreEqual('customer-first;customer-second', LItem.ResolveSSLLibVersions,
      'Custom suffixes and their order must be passed through unchanged');
    LItem.CustomSSLLibVersions := '""';
    Assert.AreEqual('""', LItem.ResolveSSLLibVersions);
    LItem.CustomSSLLibVersions := '';
    Assert.AreEqual(AExpected, LItem.ResolveSSLLibVersions, 'Empty must restore loader defaults');
    Assert.IsTrue(GetPropInfo(LItem.ClassInfo, 'VersionMode') = nil);
    Assert.IsTrue(GetPropInfo(LItem.ClassInfo, 'LibraryVersions') = nil);
    Assert.IsFalse(Loader.IsLoaded);
  finally
    LOwner.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_ReadyMutation(const AKind: Integer);
var
  LComponent: TTaurusTLSLoader;
  LPath, LVersions: string;
begin
  LComponent := TTaurusTLSLoader.Create(nil);
  try
    LComponent.ConfigFile := FValidConfigFile;
    Assert.IsTrue(LComponent.Load);
    LPath := Loader.OpenSSLPath;
    LVersions := Loader.SSLLibVersions;
    Assert.WillRaise(
      procedure
      begin
        case AKind of
          0: LComponent.OpenSSLPath := TPath.Combine(FTempDir, 'different');
          1: LComponent.SSLLibVersions := 'different-suffix';
          2: LComponent.ConfigFile := FInvalidSyntaxConfigFile;
        end;
      end, ETaurusTLSConfigFilePathError);
    Assert.AreEqual(LPath, Loader.OpenSSLPath);
    Assert.AreEqual(LVersions, Loader.SSLLibVersions);
    Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
    Assert.IsTrue(LComponent.Load);
  finally
    LComponent.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_DefaultReadyAndFailureReset;
var
  LFirst, LSecond: TTaurusTLSLoader;
begin
  LFirst := TTaurusTLSLoader.Create(nil);
  LSecond := TTaurusTLSLoader.Create(nil);
  try
    LFirst.ConfigFile := FValidConfigFile;
    Assert.IsTrue(LFirst.Load);
    Assert.IsTrue(LSecond.Load, 'Empty facade must reuse the ready singleton');
    LFirst.Unload;
    LFirst.ConfigFile := TPath.Combine(FTempDir, 'missing-retry.cnf');
    LFirst.RequireConfigFile := True;
    Assert.WillRaise(
      procedure
      begin
        LFirst.Load;
      end, ETaurusTLSConfigFilePathError);
    LSecond.ConfigFile := FValidConfigFile;
    Assert.IsFalse(LFirst.Load, 'Configuration changes must not reset failure');
    Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
    LFirst.Unload;
    Assert.IsTrue(LSecond.Load);
  finally
    LSecond.Free;
    LFirst.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_StreamingPreservesState(const AFailed: Boolean);
var
  LSource, LTarget: TLoaderComponentAccess;
  LStream: TMemoryStream;
  LConfig, LPath, LVersions: string;
begin
  if AFailed then
  begin
    Loader.ConfigFile := TPath.Combine(FTempDir, 'missing-streaming.cnf');
    Loader.RequireConfigFile := True;
    Assert.WillRaise(
      procedure
      begin
        Loader.Load;
      end, ETaurusTLSConfigFilePathError);
  end
  else
  begin
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load);
  end;
  LConfig := Loader.ConfigFile;
  LPath := Loader.OpenSSLPath;
  LVersions := Loader.SSLLibVersions;
  LSource := TLoaderComponentAccess.Create(nil);
  LTarget := TLoaderComponentAccess.Create(nil);
  LStream := TMemoryStream.Create;
  try
    LSource.MarkDesigning;
    with LSource.PlatformSettings.Add do
    begin
      Target := TTaurusTLSLoader.CurrentTarget;
      ConfigFile := FInvalidSyntaxConfigFile;
      OpenSSLPath := 'different-library-directory';
    end;
    LStream.WriteComponent(LSource);
    LStream.Position := 0;
    if AFailed then
      Assert.WillRaise(
        procedure
        begin
          LStream.ReadComponent(LTarget);
        end, ETaurusTLSLoaderError)
    else
      LStream.ReadComponent(LTarget);
    Assert.AreEqual(LConfig, Loader.ConfigFile);
    Assert.AreEqual(LPath, Loader.OpenSSLPath);
    Assert.AreEqual(LVersions, Loader.SSLLibVersions);
    Assert.AreEqual(not AFailed, Loader.IsLoaded);
  finally
    LStream.Free;
    LTarget.Free;
    LSource.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_StreamingDefaults(const AEntry: Boolean);
var
  LSource, LTarget: TLoaderComponentAccess;
  LStream: TMemoryStream;
begin
  Loader.ConfigFile := FValidConfigFile;
  LSource := TLoaderComponentAccess.Create(nil);
  LTarget := TLoaderComponentAccess.Create(nil);
  LStream := TMemoryStream.Create;
  try
    LSource.MarkDesigning;
    LSource.LoadOnStart := False;
    if AEntry then
      LSource.PlatformSettings.Add.Target := TTaurusTLSLoader.CurrentTarget;
    LStream.WriteComponent(LSource);
    LStream.Position := 0;
    LStream.ReadComponent(LTarget);
    Assert.AreEqual('', Loader.ConfigFile);
    Assert.AreEqual('', Loader.OpenSSLPath);
{$IFDEF OPENSSL_STATIC_LINK_MODEL}
    Assert.AreEqual('', Loader.SSLLibVersions);
{$ELSE}
    Assert.AreEqual(DefaultLibVersions, Loader.SSLLibVersions);
{$ENDIF}
    Assert.IsFalse(Loader.IsLoaded);
  finally
    LStream.Free;
    LTarget.Free;
    LSource.Free;
  end;
end;

procedure TLoaderComponentFixture.Platform_RuntimeMutation(const AOperation: Integer);
var
  LComponent, LOther: TLoaderComponentAccess;
  LItem: TTaurusTLSPlatformSetting;
  LReady: Integer;
begin
  LComponent := TLoaderComponentAccess.Create(nil);
  LOther := TLoaderComponentAccess.Create(nil);
  try
    LComponent.MarkDesigning;
    LOther.MarkDesigning;
    LItem := LComponent.PlatformSettings.Add;
    LItem.Target := tlpWindows32;
    LItem.ConfigFile := 'original.cnf';
    LComponent.PlatformSettings.Add.Target := tlpLinux;
    LOther.PlatformSettings.Add.Target := tlpWindows64;
    LComponent.MarkRuntime;
    LOther.MarkRuntime;
    for LReady := 0 to 1 do
    begin
      if LReady <> 0 then
      begin
        Loader.ConfigFile := FValidConfigFile;
        Assert.IsTrue(Loader.Load);
      end;
      Assert.WillRaise(
        procedure
        begin
          case AOperation of
            0: LComponent.PlatformSettings.Add;
            1: LComponent.PlatformSettings.Insert(0);
            2: LComponent.PlatformSettings.Delete(0);
            3: LComponent.PlatformSettings.Clear;
            4: LComponent.PlatformSettings.Assign(LOther.PlatformSettings);
            5: LItem.Assign(LOther.PlatformSettings[0]);
            6: LItem.Target := tlpWindows64;
            7: LItem.OpenSSLPath := 'changed';
            8: LItem.ConfigFile := 'changed.cnf';
            10: LItem.CustomSSLLibVersions := 'changed';
            18: LItem.Index := 1;
            19: LItem.Collection := nil;
            20:
              begin
                LOther.MarkDesigning;
                try
                  LOther.PlatformSettings[0].Collection := LComponent.PlatformSettings;
                finally
                  LOther.MarkRuntime;
                end;
              end;
            21: LComponent.PlatformSettings := LOther.PlatformSettings;
            23: TTaurusTLSPlatformSetting.Create(LComponent.PlatformSettings);
            24: TCollection(LComponent.PlatformSettings).Clear;
            25: TCollection(LComponent.PlatformSettings).Delete(0);
          end;
        end, ETaurusTLSLoaderError);
      Assert.AreEqual(2, LComponent.PlatformSettings.Count);
      Assert.IsTrue(LItem = LComponent.PlatformSettings[0]);
      Assert.AreEqual(Ord(tlpWindows32), Ord(LItem.Target));
      Assert.AreEqual('', LItem.OpenSSLPath);
      Assert.AreEqual('original.cnf', LItem.ConfigFile);
      Assert.AreEqual('', LItem.CustomSSLLibVersions);
      Assert.AreEqual(1, LOther.PlatformSettings.Count);
      Assert.AreEqual(LReady <> 0, Loader.IsLoaded);
    end;
  finally
    // Destruction must release runtime collections without guard exceptions.
    LOther.Free;
    LComponent.Free;
  end;
end;

var
  GLoaderTestLock: TObject;

{ Environment changes are process-wide. The runner must execute these fixtures
  sequentially with other OpenSSL fixtures. The monitor also serializes this base. }

/// <summary>Captures an environment variable without losing its unset state.</summary>
function ReadTestEnv(const AName: string; out AValue: string): Boolean;
{$IFDEF MSWINDOWS}
var
  LSize: DWORD;
begin
  SetLastError(ERROR_SUCCESS);
  LSize := Winapi.Windows.GetEnvironmentVariable(PChar(AName), nil, 0);
  Result := (LSize > 0) or (GetLastError <> ERROR_ENVVAR_NOT_FOUND);
  AValue := System.SysUtils.GetEnvironmentVariable(AName);
end;
{$ELSE}
var
  LValue: MarshaledAString;
begin
  LValue := Posix.Stdlib.getenv(MarshaledAString(UTF8String(AName)));
  Result := LValue <> nil;
  if Result then
    AValue := UTF8ToString(LValue)
  else
    AValue := '';
end;
{$ENDIF}

/// <summary>Sets or removes an environment variable using the platform API.</summary>
procedure WriteTestEnv(const AName, AValue: string; AExists: Boolean);
{$IFDEF MSWINDOWS}
var
  LValue: PChar;
begin
  if AExists then
    LValue := PChar(AValue)
  else
    LValue := nil;
  if not Winapi.Windows.SetEnvironmentVariable(PChar(AName), LValue) then
    RaiseLastOSError;
end;
{$ELSE}
var
  LResult: Integer;
begin
  if AExists then
    LResult := Posix.Stdlib.setenv(MarshaledAString(UTF8String(AName)),
      MarshaledAString(UTF8String(AValue)), 1)
  else
    LResult := Posix.Stdlib.unsetenv(MarshaledAString(UTF8String(AName)));
  if LResult <> 0 then
    raise EInOutError.CreateFmt('Cannot update environment variable %s', [AName]);
end;
{$ENDIF}

const
  cMinimalValidOpenSSLConfig =
    'openssl_conf = default_conf' + sLineBreak +
    sLineBreak +
    '[default_conf]' + sLineBreak +
    'ssl_conf = ssl_sect' + sLineBreak +
    sLineBreak +
    '[ssl_sect]' + sLineBreak +
    'system_default = system_default_sect' + sLineBreak +
    sLineBreak +
    '[system_default_sect]' + sLineBreak +
    'MinProtocol = TLSv1.2' + sLineBreak;

  cMinimalInvalidOpenSSLConfig =
    '[invalid_syntax' + sLineBreak +
    '= broken ===' + sLineBreak;

{ TLoaderBaseFixture }

function TLoaderBaseFixture.HexToBytes(const AHexStr: string): TBytes;
var
  lLen: NativeUInt;
begin
  Assert.IsNotEmpty(AHexStr, 'Parameter ''AHexStr'' must not be empty.');
  lLen := Length(AHexStr);
  Assert.IsFalse(Odd(lLen mod 2), 'HEX String must be divisible by 2.');
  lLen := lLen div 2;
  SetLength(Result, lLen);
  Assert.AreEqual(Integer(lLen),
    HexToBin(PChar(AHexStr), 0, Result, 0, lLen), 'Invalid hexadecimal test data');
end;

function TLoaderBaseFixture.HexToUnicodeString(const AHexStr: string): string;
var
  LBytes: TBytes;
begin
  LBytes := HexToBytes(AHexStr);
  Assert.IsFalse(Odd(Length(LBytes)), 'UTF-16LE requires complete code units');
  Result := TEncoding.Unicode.GetString(LBytes);
end;

procedure TLoaderBaseFixture.Setup;
begin
  TMonitor.Enter(GLoaderTestLock);
  FLockHeld := True;
  try
    ResetRuntime;
    SetupFromCmd;
    Assert.IsNotNull(Loader);
    Assert.IsFalse(Loader.IsLoaded, 'Loader fixtures require exclusive loader ownership');
    FOrigOpenSSLPath := Loader.OpenSSLPath;
    FOrigSSLLibVersions := Loader.SSLLibVersions;
    FOrigConfigFile := Loader.ConfigFile;
    FOrigCurrentDir := GetCurrentDir;
    FHadConfEnv := ReadTestEnv('OPENSSL_CONF', FOrigConfEnv);
    FHadModulesEnv := ReadTestEnv('OPENSSL_MODULES', FOrigModulesEnv);
    FStateCaptured := True;
    Loader.Unload;
    SetupFromCmd;
    // Lifecycle tests select isolated configs instead of the command-line config.
    Loader.ConfigFile := '';

    FTempDir := TPath.Combine(TPath.GetTempPath, 'TaurusTLS_UT_Loader_' + TGuid.NewGuid.ToString);
    TDirectory.CreateDirectory(FTempDir);
    FValidConfigFile := CreateTempConfigFile(cMinimalValidOpenSSLConfig);
    FInvalidSyntaxConfigFile := CreateTempConfigFile(cMinimalInvalidOpenSSLConfig);
    WriteTestEnv('OPENSSL_CONF', FValidConfigFile, True);
    { No external providers are required by this suite. Prevent machine-specific
      OPENSSL_MODULES values from affecting discovery. }
    WriteTestEnv('OPENSSL_MODULES', FTempDir, True);
  except
    try
      Teardown;
    except
      on E: Exception do
        Log(TLogLevel.Error, 'Loader fixture setup cleanup: ' + E.Message);
    end;
    raise;
  end;
end;

procedure TLoaderBaseFixture.Teardown;
begin
  try
    if FStateCaptured then
    try
      Loader.Unload;
    finally
      try
        Loader.ConfigFile := FOrigConfigFile;
      finally
        try
          Loader.OpenSSLPath := FOrigOpenSSLPath;
        finally
          try
            Loader.SSLLibVersions := FOrigSSLLibVersions;
          finally
            try
              if not SetCurrentDir(FOrigCurrentDir) then
                raise EInOutError.Create('Cannot restore current directory');
            finally
              try
                WriteTestEnv('OPENSSL_CONF', FOrigConfEnv, FHadConfEnv);
              finally
                WriteTestEnv('OPENSSL_MODULES', FOrigModulesEnv, FHadModulesEnv);
              end;
            end;
          end;
        end;
      end;
    end;
  finally
    FStateCaptured := False;
    try
      if (FTempDir <> '') and TDirectory.Exists(FTempDir) then
        TDirectory.Delete(FTempDir, True);
    finally
      // DUnitX measures each test through teardown, not through fixture destruction.
      // Release captured strings here so their lifetime belongs to this test.
      FTempDir := '';
      FValidConfigFile := '';
      FInvalidSyntaxConfigFile := '';
      FOrigOpenSSLPath := '';
      FOrigSSLLibVersions := '';
      FOrigConfigFile := '';
      FOrigCurrentDir := '';
      FOrigConfEnv := '';
      FOrigModulesEnv := '';
      try
        ResetRuntime;
      finally
        if FLockHeld then
        begin
          FLockHeld := False;
          TMonitor.Exit(GLoaderTestLock);
        end;
      end;
    end;
  end;
end;

function TLoaderBaseFixture.CreateTempConfigFile(const AContent,
  AFileName: string): string;
var
  LName: string;
begin
  if AFileName = '' then
    LName := 'cfg_' + TGuid.NewGuid.ToString + '.cnf'
  else
    LName := AFileName;
  Result := TPath.Combine(FTempDir, LName);
  TFile.WriteAllText(Result, AContent);
end;

{ TLoaderConfigFixture }

procedure TLoaderConfigFixture.Config_Initial;
begin
  Assert.IsNotNull(Loader);
  Assert.IsFalse(Loader.IsLoaded);
  Assert.AreEqual('', Loader.ConfigFile);
  Assert.IsFalse(Loader.RequireConfigFile);
end;

procedure TLoaderConfigFixture.Config_RequiredPolicy(
  const ARequired: Boolean; const AKind: Integer);
var
  LExpected: ExceptClass;
  LConfigured: string;
begin
  Assert.IsFalse(Loader.RequireConfigFile, 'Old applications must retain the optional policy');
  Loader.RequireConfigFile := ARequired;
  case AKind of
    0: Loader.ConfigFile := '';
    1: Loader.ConfigFile := FValidConfigFile;
    2: Loader.ConfigFile := TPath.Combine(FTempDir, 'missing.cnf');
    3: Loader.ConfigFile := FInvalidSyntaxConfigFile;
    4: Loader.ConfigFile := FTempDir;
  end;
  LConfigured := Loader.ConfigFile;
  if ((AKind in [0, 2]) and not ARequired) or (AKind = 1) then
    Assert.IsTrue(Loader.Load)
  else
  begin
    LExpected := ETaurusTLSConfigFilePathError;
    if AKind = 3 then
      LExpected := ETaurusTLSConfigFileLoadError;
    Assert.WillRaise(
      procedure
      begin
        Loader.Load;
      end, LExpected);
    Assert.IsTrue(Loader.State = lsLoadedFailed);
  end;
  if (AKind = 2) and not ARequired then
  begin
    Assert.AreEqual('', Loader.ConfigFile, 'Missing explicit input must not select a default file');
    Assert.AreEqual('', Loader.ConfigDirectory);
  end;
  Loader.Unload;
  Assert.AreEqual(LConfigured, Loader.ConfigFile, 'Unload must preserve even a missing optional filename');
  Assert.IsTrue(Loader.RequireConfigFile = ARequired,
    'Unload must retain the configured requirement');
end;

procedure TLoaderConfigFixture.Config_RequiredRecovery;
var
  LComponent: TTaurusTLSLoader;
begin
  LComponent := TTaurusTLSLoader.Create(nil);
  try
    Assert.IsFalse(LComponent.RequireConfigFile);
    LComponent.RequireConfigFile := True;
    Assert.IsTrue(Loader.RequireConfigFile, 'The component must use the shared policy');
    Loader.ConfigFile := '';
{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    // A bad library path must not hide the missing required filename. This proves
    // validation happens before library discovery as well as native initialization.
    Loader.OpenSSLPath := TPath.Combine(FTempDir, 'no-libraries');
{$ENDIF}
    Assert.WillRaiseWithMessage(
      procedure
      begin
        LComponent.Load;
      end, ETaurusTLSConfigFilePathError, RSOSSLConfigFileRequired);
    LComponent.RequireConfigFile := False;
    Assert.IsFalse(Loader.Load, 'Changing policy must not bypass the failure circuit breaker');
    ResetRuntime;
    Assert.IsFalse(Loader.RequireConfigFile, 'Reset must restore the default policy');
    SetupFromCmd;
    Loader.ConfigFile := FValidConfigFile;
    LComponent.RequireConfigFile := True;
    Assert.IsTrue(Loader.Load);
    LComponent.RequireConfigFile := True; // Repeating the configured value is safe.
    Assert.WillRaise(
      procedure
      begin
        LComponent.RequireConfigFile := False;
      end, ETaurusTLSConfigFilePathError);
    Assert.IsTrue(Loader.RequireConfigFile);
  finally
    LComponent.Free;
    Loader.Unload;
  end;
end;

procedure TLoaderConfigFixture.Config_SetValid;
var
  LPath: string;
begin
  LPath := 'some_relative/config.cnf';
  Loader.ConfigFile := LPath;
  Assert.AreEqual(LPath, Loader.ConfigFile);
  Assert.IsTrue(Loader.State = lsNotLoaded, 'Selecting a config must not load OpenSSL');
  Assert.IsFalse(Loader.IsLoaded);
  Loader.ConfigFile := '';
end;

procedure TLoaderConfigFixture.Config_InvalidChars(const AHexPath: string);
var
  LPath: string;
begin
  LPath := HexToUnicodeString(AHexPath);
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.ConfigFile := LPath;
    end,
    ETaurusTLSConfigFilePathError,
    Format(RSOSSLConfigFilePathInvalid, [LPath])
  );
end;

procedure TLoaderConfigFixture.Config_RejectDir;
var
  LNormalizedDir: string;
begin
  LNormalizedDir := TPath.GetFullPath(FTempDir);
  Loader.ConfigFile := FTempDir;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Load;
    end,
    ETaurusTLSConfigFilePathError,
    Format(RSOSSLConfigFileIsDirectory, [LNormalizedDir])
  );
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.IsLoaded);
end;

procedure TLoaderConfigFixture.Config_RejectMissing;
var
  LNonExistent: string;
  LNormalized: string;
begin
  LNonExistent := TPath.Combine(FTempDir, 'does_not_exist_' + TGuid.NewGuid.ToString + '.cnf');
  LNormalized := TPath.GetFullPath(LNonExistent);
  Loader.ConfigFile := LNonExistent;
  Loader.RequireConfigFile := True;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Load;
    end,
    ETaurusTLSConfigFilePathError,
    Format(RSOSSLConfigFileNotFound, [LNormalized])
  );
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.IsLoaded);
end;

procedure TLoaderConfigFixture.Config_ValidLoad;
var
  LNormalized: string;
begin
  LNormalized := TPath.GetFullPath(FValidConfigFile);
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load, 'Loader.Load with valid config failed');
  try
    Assert.IsTrue(Loader.IsLoaded);
    Assert.AreEqual(LNormalized, Loader.ConfigFile);
  finally
    Loader.Unload;
  end;
end;

procedure TLoaderConfigFixture.Config_InvalidSyntax;
var
  LNormalized: string;
  LExMsgExpected: string;
begin
  LNormalized := TPath.GetFullPath(FInvalidSyntaxConfigFile);
  LExMsgExpected := Format(RSOSSLConfigFileLoadFailed, [LNormalized]);
  Loader.ConfigFile := FInvalidSyntaxConfigFile;

  try
    Loader.Load;
    Assert.Fail('Expected ETaurusTLSConfigFileLoadError was not raised');
  except
    on E: ETaurusTLSConfigFileLoadError do
    begin
      Assert.IsTrue(E.Message.StartsWith(LExMsgExpected),
        Format('Exception message "%s" should start with "%s"', [E.Message, LExMsgExpected]));
    end;
  end;

  // Circuit breaker: subsequent call immediately returns False without re-attempting
  Assert.IsFalse(Loader.IsLoaded, 'Loader must not be in loaded state after failure');
  Assert.IsFalse(Loader.Load, 'Subsequent Load must return False due to FFailedToLoad circuit breaker');
end;

procedure TLoaderConfigFixture.Config_UnloadClears;
var
  LDefaultConfig: PIdAnsiChar;
  LExpectedPath: string;
begin
  Loader.ConfigFile := '';
  Assert.IsTrue(Loader.Load, 'Loader.Load failed');
  try
    Assert.IsTrue(Loader.IsLoaded);
    // Query the candidate using the native environment, then expect metadata
    // only if that file exists and was successfully applied.
    // Query the native API because its C-runtime environment may differ from
    // the environment seen by Delphi, especially when launched from the IDE.
    LExpectedPath := '';
    LDefaultConfig := CONF_get1_default_config_file();
    if Assigned(LDefaultConfig) then
    try
      LExpectedPath := UTF8ToString(LDefaultConfig);
    finally
      OPENSSL_free(LDefaultConfig);
    end;
    if LExpectedPath <> '' then
    begin
      LExpectedPath := TPath.GetFullPath(LExpectedPath);
      if not TFile.Exists(LExpectedPath) then
        LExpectedPath := '';
    end;
    Assert.AreEqual(LExpectedPath, Loader.ConfigFile,
      'Loader must report the resolved native discovery result');
  finally
    Loader.Unload;
  end;
  Assert.IsFalse(Loader.IsLoaded);
  Assert.AreEqual('', Loader.ConfigFile);
end;

procedure TLoaderConfigFixture.Config_RelativePath(const ARelPath: string);
var
  LFullPath: string;
  LSubDir: string;
  LNormalized: string;
begin
  LFullPath := TPath.GetFullPath(TPath.Combine(FTempDir, ARelPath));
  LSubDir := TPath.GetDirectoryName(LFullPath);
  if not TDirectory.Exists(LSubDir) then
    TDirectory.CreateDirectory(LSubDir);

  TFile.WriteAllText(LFullPath, cMinimalValidOpenSSLConfig);

  Assert.IsTrue(SetCurrentDir(FTempDir), 'Cannot set relative-path test directory');
  // The OS may report a physical directory instead of its temporary-path alias.
  LNormalized := TPath.GetFullPath(TPath.Combine(GetCurrentDir, ARelPath));
  Loader.ConfigFile := ARelPath;
  Assert.IsTrue(Loader.Load, 'Load failed for relative config path');
  try
    Assert.IsTrue(Loader.IsLoaded);
    Assert.AreEqual(LNormalized, Loader.ConfigFile);
  finally
    Loader.Unload;
  end;
end;

procedure TLoaderConfigFixture.Config_UnicodePath(const AUnicodeFileName: string);
var
  LFilePath: string;
  LNormalized: string;
begin
  LFilePath := CreateTempConfigFile(cMinimalValidOpenSSLConfig, AUnicodeFileName);
  LNormalized := TPath.GetFullPath(LFilePath);

  Loader.ConfigFile := LFilePath;
  Assert.IsTrue(Loader.Load, 'Load failed with Unicode config filename');
  try
    Assert.IsTrue(Loader.IsLoaded);
    Assert.AreEqual(LNormalized, Loader.ConfigFile);
  finally
    Loader.Unload;
  end;
end;

procedure TLoaderConfigFixture.Config_PathFailureRecovery(const APathKind: Integer);
begin
  Loader.RequireConfigFile := True;
  if APathKind = 0 then
    Loader.ConfigFile := TPath.Combine(FTempDir, 'missing.cnf')
  else
    Loader.ConfigFile := FTempDir;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, ETaurusTLSConfigFilePathError);
  Assert.IsFalse(Loader.IsLoaded);
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsFalse(Loader.Load, 'Correcting a path must not reset the circuit breaker');
  Loader.Unload;
  Assert.IsTrue(Loader.Load, 'Explicit Unload must permit a corrected path to load');
  Assert.IsTrue(Loader.IsLoaded);
end;

{ TLoaderLifecycleFixture }

{$IFDEF OPENSSL_STATIC_LINK_MODEL}
procedure TLoaderLifecycleFixture.Static_State;
var
  LLoader: IOpenSSLLoader;
begin
  LLoader := GetOpenSSLLoader;
  Assert.IsNotNull(LLoader, 'Static loader instance must be available');
  Assert.IsFalse(LLoader.IsLoaded, 'Static loader must not be loaded before Load is called');
  Assert.AreEqual('', LLoader.OpenSSLPath, 'OpenSSLPath must be empty in static mode');
  Assert.AreEqual('', LLoader.SSLLibVersions, 'SSLLibVersions must be empty in static mode');
  LLoader.OpenSSLPath := 'ignored-static-path';
  LLoader.SSLLibVersions := 'ignored-static-versions';
  Assert.AreEqual('', LLoader.OpenSSLPath);
  Assert.AreEqual('', LLoader.SSLLibVersions);
  Assert.IsTrue(LLoader.State = lsNotLoaded, 'Inert setters must not initialize OpenSSL');
  Assert.AreEqual(0, LLoader.FailedToLoad.Count, 'FailedToLoad must be empty in static mode');
end;
{$ENDIF}

procedure TLoaderLifecycleFixture.State_Lifecycle;
begin
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsFalse(Loader.IsLoaded);
  Loader.ConfigFile := FInvalidSyntaxConfigFile;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, ETaurusTLSConfigFileLoadError);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.IsLoaded);
  // Binding diagnostics are independent of the circuit breaker.
  Loader.FailedToLoad.Clear;
  Assert.IsTrue(Loader.State = lsLoadedFailed,
    'Clearing binding diagnostics must not clear failure state');
  Assert.IsFalse(Loader.IsLoaded);
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsFalse(Loader.Load);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Loader.Unload;
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(Loader.State = lsLoadedReady);
  Assert.IsTrue(Loader.IsLoaded);
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(Loader.State = lsLoadedReady);
  Loader.Unload(False);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.Load);
  Loader.Unload;
  Loader.Unload;
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsFalse(Loader.IsLoaded);
end;

procedure TLoaderLifecycleFixture.Life_VersionNumber;
var
  I: Integer;
  LVersion: TIdC_ULONG;
begin
  Loader.ConfigFile := FValidConfigFile;
  for I := 1 to 3 do
  begin
    Assert.IsTrue(Loader.VersionNumber = 0, 'Inactive metadata must be zero');
    Assert.IsTrue(Loader.Load, 'Each load must initialize a usable runtime');
    try
      LVersion := OpenSSL_version_num();
      Assert.IsTrue(Loader.VersionNumber = LVersion,
        'VersionNumber must retain the raw native value without shifting');
    finally
      Loader.Unload;
    end;
    Assert.IsTrue(Loader.VersionNumber = 0, 'Unload must clear numeric metadata');
  end;
end;

procedure TLoaderLifecycleFixture.Life_DoubleLoad;
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load, 'Initial Load failed');
  try
    Assert.IsTrue(Loader.IsLoaded);
    Assert.IsTrue(Loader.Load, 'Second Load call should succeed idempotently');
    Assert.IsTrue(Loader.IsLoaded);
  finally
    Loader.Unload;
  end;
end;


procedure TLoaderLifecycleFixture.Life_DoubleUnload;
begin
  Loader.Unload;
  Loader.Unload;
  Assert.IsFalse(Loader.IsLoaded);

  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load, 'Load failed');
  Loader.Unload;
  Assert.IsFalse(Loader.IsLoaded);
  Loader.Unload;
  Assert.IsFalse(Loader.IsLoaded);
end;

procedure TLoaderLifecycleFixture.Life_PreserveConfig;
var
  LNormalized: string;
begin
  LNormalized := TPath.GetFullPath(FValidConfigFile);
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load, 'Initial Load failed');
  try
    Assert.AreEqual(LNormalized, Loader.ConfigFile);
    Assert.IsTrue(Loader.Load, 'Second Load should succeed');
    Assert.AreEqual(LNormalized, Loader.ConfigFile, 'Effective config must be preserved on second Load');
  finally
    Loader.Unload;
  end;
end;

procedure TLoaderLifecycleFixture.Life_CircuitBreaker;
begin
  Loader.ConfigFile := FInvalidSyntaxConfigFile;
  try
    Loader.Load;
    Assert.Fail('Expected ETaurusTLSConfigFileLoadError was not raised');
  except
    on ETaurusTLSConfigFileLoadError do ;
  end;

  Assert.IsFalse(Loader.IsLoaded, 'Loader must not be loaded after failure');
  Assert.IsFalse(Loader.Load, 'Subsequent Load must return False while failure state is active');

  Loader.Unload;
  Assert.IsFalse(Loader.IsLoaded);

  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load, 'Load should succeed after explicit Unload resets failure state');
  try
    Assert.IsTrue(Loader.IsLoaded);
  finally
    Loader.Unload;
  end;
end;

procedure TLoaderLifecycleFixture.Life_RejectConfigWhenLoaded;
begin
  // Load with default/empty configuration
  Loader.ConfigFile := '';
  Assert.IsTrue(Loader.Load, 'Initial Load failed');
  try
    Assert.IsTrue(Loader.IsLoaded);
    Assert.WillRaiseWithMessage(
      procedure
      begin
        // Attempt to assign a new configuration while loaded
        Loader.ConfigFile := FValidConfigFile;
      end,
      ETaurusTLSConfigFilePathError,
      RSOSSLConfigFileAlreadyLoaded
    );
  finally
    Loader.Unload;
  end;
end;

procedure TLoaderLifecycleFixture.Life_MutateWhenFailed(const APropId: Integer);
{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
var
  LOrigPath: string;
  LOrigVersions: string;
{$ENDIF}
begin
  Loader.ConfigFile := FInvalidSyntaxConfigFile;
  try
    Loader.Load;
    Assert.Fail('Expected ETaurusTLSConfigFileLoadError was not raised');
  except
    on ETaurusTLSConfigFileLoadError do ;
  end;

  Assert.IsFalse(Loader.IsLoaded, 'Loader must not be in loaded state after failure');

  case APropId of
    0:
      begin
        Loader.ConfigFile := FValidConfigFile;
        Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
      end;
    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    1:
      begin
        LOrigPath := Loader.OpenSSLPath;
        try
          Loader.OpenSSLPath := FTempDir;
          Assert.AreEqual(IncludeTrailingPathDelimiter(FTempDir), Loader.OpenSSLPath);
        finally
          Loader.OpenSSLPath := LOrigPath; // Restore valid library path
        end;
      end;
    2:
      begin
        LOrigVersions := Loader.SSLLibVersions;
        try
          Loader.SSLLibVersions := DefaultLibVersions;
          Assert.AreEqual(DefaultLibVersions, Loader.SSLLibVersions);
        finally
          Loader.SSLLibVersions := LOrigVersions; // Restore valid versions
        end;
      end;
    {$ENDIF}
  end;

  Assert.IsTrue(Loader.State = lsLoadedFailed, 'Changing a property must not reset failure');
  Assert.IsFalse(Loader.Load, 'Subsequent Load must return False while circuit breaker is active');

  Loader.Unload;
  Assert.IsFalse(Loader.IsLoaded);

  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load, 'Load should succeed after explicit Unload resets failure state');
  try
    Assert.IsTrue(Loader.IsLoaded);
  finally
    Loader.Unload;
  end;
end;

{ TLoaderCallbacksFixture }

var
  TTestCallbackLog: TStringList = nil;
  {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  GTestSymbolInjectorActive: Boolean = False;
  GTestCleanupFaultActive: Boolean = False;
  GTestSecondCleanupFaultActive: Boolean = False;
  GTestCleanupTailCount: Integer = 0;
  GTestInfoUnavailable: Integer = 0;
  GTestDiscoveryOverride: Boolean = False;
  GTestDiscoveryFile: string = '';
  GTestDiscoveryCalls: Integer = 0;
  GTestTrackInitOptions: Boolean = False;
  GTestInitOptions: TIdC_UINT64 = 0;
  GTestNativeInitCrypto: function(opts: TIdC_UINT64;
    const settings: POPENSSL_INIT_SETTINGS): TIdC_INT; cdecl;

  GTestSSLInitFailure: Boolean = False;
  GTestCryptoInitFailure: Boolean = False;
  // Borrow the binding context supplied by the loader, valid until header cleanup.
  GTestCryptoLibrary: TIdLibHandle = IdNilHandle;
  GTestHeaderVersion: TIdC_UINT = 0;
  {$ENDIF}

type
  TActionRegistrationProbe = class
  public
    LoadCount, UnloadCount: Integer;
    ReadyOnLoad, ReadyOnUnload, NativeOnLoad, NativeOnUnload: Boolean;
    FailOnLoad, FailOnUnload, Reenter, ReenterOnUnload, ReentryRejected: Boolean;
    Operation: Integer;
    Name: string;
    Log: TStringList;
    Entered, ReleaseGate: TEvent;
    procedure Action(AAction: TOpenSSLLoadAction);
  end;

  TTestRuntimeObserver = class
  public
    class var Active: Boolean;
    class var ThrowOnLoad: Boolean;
    class var LoadCount: Integer;
    class procedure ActionProc(AAction: TOpenSSLLoadAction);
  end;

  TConcurrentRegistrationObserver = class
  public
    class var Active: Boolean;
    class var ActionLoadCount: Integer;
    class var ActionUnloadCount: Integer;
    class procedure ActionProc(AAction: TOpenSSLLoadAction);
  end;

  TTestCallbackObserverA = class
  public
    class var Active: Boolean;
    class var VerifyHandlesLive: Boolean;
    class var LoadState: TTaurusTLSLoaderState;
    class var UnloadState: TTaurusTLSLoaderState;
    class var LoadedOnLoad: Boolean;
    class var LoadedOnUnload: Boolean;
    class var RecursivePhase: Integer;
    class var RecursiveOperation: Integer;
    class var RecursiveRejected: Boolean;
    class var PropagateRecursive: Boolean;
    class var QueryDone: TEvent;
    class var QueryThread: TThread;
    class var QueryAction: TOpenSSLLoadAction;
    class var QueryCompleted: Boolean;
    class var QueryError: string;
    class var QueryState: TTaurusTLSLoaderState;
    class var QueryLoaded: Boolean;
    class var ConfigOnLoad: string;
    class var ConfigOnUnload: string;
    class var MetadataEmptyOnLoad: Boolean;
    class var MetadataEmptyOnUnload: Boolean;
    class var ProbePhase: Integer;
    class var ProbeProperty: Integer;
    class var ProbeValue: string;
    class var ProbeCompleted: Boolean;
    class var ProbeRejected: Boolean;
    class var ProbeError: string;
    class var ProbeResult: string;
    /// <summary>Records lifecycle actions and optionally verifies that OpenSSL routines remain callable.</summary>
    /// <param name="AAction">The load or unload action dispatched by the loader.</param>
    class procedure ActionProc(AAction: TOpenSSLLoadAction);
  end;

  TTestCallbackObserverB = class
  public
    class var Active: Boolean;
    class var ThrowOnLoad: Boolean;
    class var ThrowOnUnload: Boolean;
    /// <summary>Records lifecycle actions or raises a simulated load failure to exercise rollback.</summary>
    /// <param name="AAction">The load or unload action dispatched by the loader.</param>
    class procedure ActionProc(AAction: TOpenSSLLoadAction);
  end;

class procedure TConcurrentRegistrationObserver.ActionProc(AAction: TOpenSSLLoadAction);
begin
  if not Active then
    Exit;
  case AAction of
    osaLoad: Inc(ActionLoadCount);
    osaUnload: Inc(ActionUnloadCount);
  end;
end;

// Exercise the deprecated compatibility API deliberately.
{$I TaurusTLSSymbolDeprecatedOff.inc}
{$IFDEF FPC}{$WARN 5044 OFF}{$ENDIF}
function LoaderMetadataIsEmpty: Boolean;
var
  LLoader: IOpenSSLLoader;
begin
  LLoader := GetOpenSSLLoader;
  Result := (LLoader.VersionNumber = 0) and
    (LLoader.Version = '') and (LLoader.ConfigDirectory = '') and
    (LLoader.ModulesDirectory = '') and (LLoader.EnginesDirectory = '') and
    (OpenSSLVersion = '') and (OpenSSLDir = '') and
    (OpenSSLModulesDir = '') and (OpenSSLEnginesDir = '');
end;

{$I TaurusTLSSymbolDeprecatedOn.inc}

procedure TActionRegistrationProbe.Action(AAction: TOpenSSLLoadAction);
begin
  if AAction = osaLoad then
  begin
    TInterlocked.Increment(LoadCount);
    ReadyOnLoad := GetOpenSSLLoader.IsLoaded;
    NativeOnLoad := OpenSSL_version_num() > 0;
    if Assigned(Log) then
      Log.Add(Name + ':Load');
    if FailOnLoad then
      raise ELoaderObserverError.Create('Immediate load failure');
  end
  else
  begin
    TInterlocked.Increment(UnloadCount);
    ReadyOnUnload := GetOpenSSLLoader.IsLoaded;
    NativeOnUnload := OpenSSL_version_num() > 0;
    if Assigned(Log) then
      Log.Add(Name + ':Unload');
    if FailOnUnload then
      raise ELoaderObserverError.Create('Immediate unload failure');
  end;
  if Reenter and (ReenterOnUnload = (AAction = osaUnload)) then
  try
    case Operation of
      0: GetOpenSSLLoader.Load;
      1: GetOpenSSLLoader.Unload;
      2: Register_SSLLoaderAction(Action);
      3: UnRegister_SSLLoaderAction(Action);
    end;
  except
    on E: ETaurusTLSLoaderError do
      ReentryRejected := True;
  end;
  if Assigned(Entered) then
  begin
    Entered.SetEvent;
    if ReleaseGate.WaitFor(10000) <> wrSignaled then
      raise ELoaderWorkerError.Create('Immediate callback release timed out');
  end;
end;

class procedure TTestRuntimeObserver.ActionProc(AAction: TOpenSSLLoadAction);
begin
  if not Active or (AAction <> osaLoad) then
    Exit;
  Inc(LoadCount);
  if ThrowOnLoad then
    raise ELoaderObserverError.Create('Simulated TLS runtime action failure');
end;

class procedure TTestCallbackObserverA.ActionProc(AAction: TOpenSSLLoadAction);
begin
  if not Active then
    Exit;

  if AAction = osaLoad then
  begin
    LoadState := GetOpenSSLLoader.State;
    LoadedOnLoad := GetOpenSSLLoader.IsLoaded;
    ConfigOnLoad := GetOpenSSLLoader.ConfigFile;
    MetadataEmptyOnLoad := LoaderMetadataIsEmpty;
  end
  else
  begin
    UnloadState := GetOpenSSLLoader.State;
    LoadedOnUnload := GetOpenSSLLoader.IsLoaded;
    ConfigOnUnload := GetOpenSSLLoader.ConfigFile;
    MetadataEmptyOnUnload := LoaderMetadataIsEmpty;
  end;

  if Assigned(QueryDone) and (AAction = QueryAction) then
  begin
    QueryThread := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          try
            QueryState := GetOpenSSLLoader.State;
            QueryLoaded := GetOpenSSLLoader.IsLoaded;
          except
            on E: Exception do
              QueryError := E.ClassName + ': ' + E.Message;
          end;
        finally
          QueryDone.SetEvent;
        end;
      end);
    QueryThread.FreeOnTerminate := False;
    QueryThread.Start;
    // Unload suppresses callback exceptions: assert this result in the test instead.
    QueryCompleted := QueryDone.WaitFor(5000) = wrSignaled;
  end;

  if ((ProbePhase = 1) and (AAction = osaLoad)) or
    ((ProbePhase = 2) and (AAction = osaUnload)) then
  begin
    try
      case ProbeProperty of
        0: GetOpenSSLLoader.ConfigFile := ProbeValue;
        1: GetOpenSSLLoader.OpenSSLPath := ProbeValue;
        2: GetOpenSSLLoader.SSLLibVersions := ProbeValue;
        3: GetOpenSSLLoader.RequireConfigFile := ProbeValue = 'True';
      end;
    except
      on E: ETaurusTLSConfigFilePathError do
      begin
        ProbeRejected := True;
        ProbeError := E.Message;
      end;
    end;
    case ProbeProperty of
      0: ProbeResult := GetOpenSSLLoader.ConfigFile;
      1: ProbeResult := GetOpenSSLLoader.OpenSSLPath;
      2: ProbeResult := GetOpenSSLLoader.SSLLibVersions;
      3: if GetOpenSSLLoader.RequireConfigFile then
           ProbeResult := 'True'
         else
           ProbeResult := 'False';
    end;
    // Unload callbacks suppress unexpected errors; record completion explicitly.
    ProbeCompleted := True;
  end;

  if ((RecursivePhase = 1) and (AAction = osaLoad)) or
    ((RecursivePhase = 2) and (AAction = osaUnload)) then
  try
    case RecursiveOperation of
      0: GetOpenSSLLoader.Load;
      1: GetOpenSSLLoader.Unload;
      2: GetOpenSSLLoader.Unload(False);
      3: Register_SSLLoaderAction(TTestCallbackObserverB.ActionProc);
      4: UnRegister_SSLLoaderAction(TTestCallbackObserverB.ActionProc);
    end;
  except
    on E: ETaurusTLSLoaderError do
    begin
      RecursiveRejected := True;
      if PropagateRecursive then
        raise;
    end;
  end;

  if VerifyHandlesLive then
  begin
    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    Assert.IsTrue(Assigned(OpenSSL_version_num), 'Version routine must remain bound');
    {$ENDIF}
    if OpenSSL_version_num() >= min_supported_ssl_version then
    begin
      if AAction = osaLoad then
        TTestCallbackLog.Add('A:Load:Live')
      else
        TTestCallbackLog.Add('A:Unload:Live');
    end
    else
    begin
      if AAction = osaLoad then
        TTestCallbackLog.Add('A:Load:Dead')
      else
        TTestCallbackLog.Add('A:Unload:Dead');
    end;
  end
  else
  begin
    if AAction = osaLoad then
      TTestCallbackLog.Add('A:Load')
    else
      TTestCallbackLog.Add('A:Unload');
  end;
end;

class procedure TTestCallbackObserverB.ActionProc(AAction: TOpenSSLLoadAction);
begin
  if not Active then
    Exit;

  if (AAction = osaLoad) and ThrowOnLoad then
    raise ELoaderObserverError.Create('Simulated action failure in Observer B');

  if AAction = osaLoad then
    TTestCallbackLog.Add('B:Load')
  else
  begin
    TTestCallbackLog.Add('B:Unload');
    if ThrowOnUnload then
      raise ELoaderObserverError.Create('Simulated unload action failure in Observer B');
  end;
end;

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
/// <summary>Adds a synthetic missing-symbol diagnostic when injection is enabled.</summary>
/// <param name="ADllHandle">The library handle supplied by the header-binding dispatcher; unused.</param>
/// <param name="LibVersion">The library version supplied by the dispatcher; unused.</param>
/// <param name="AFailed">The diagnostic list that receives the synthetic entry, if assigned.</param>
procedure TestSymbolInjectorLoadProc(const ADllHandle: TIdLibHandle; LibVersion: TIdC_UINT; const AFailed: TStringList);
begin
  if GTestSymbolInjectorActive and Assigned(AFailed) then
    AFailed.Add('Fake_Diagnostic_Symbol');
end;
{$ENDIF}

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
{$I TaurusTLSUnusedParamOff.inc}
function TestUnavailableInfo(AKind: TIdC_INT): PIdAnsiChar; cdecl;
begin
  Result := nil;
end;

function TestDefaultConfigFile: PIdAnsiChar; cdecl;
begin
  Inc(GTestDiscoveryCalls);
  if GTestDiscoveryFile = '' then
    Result := nil
  else
    Result := CRYPTO_strdup(PIdAnsiChar(UTF8String(GTestDiscoveryFile)), nil, 0);
end;

function TestTrackedCryptoInit(opts: TIdC_UINT64;
  const settings: POPENSSL_INIT_SETTINGS): TIdC_INT; cdecl;
begin
  GTestInitOptions := opts;
  Result := GTestNativeInitCrypto(opts, settings);
end;

function TestSSLInit(opts: TIdC_UINT64;
  const settings: POPENSSL_INIT_SETTINGS): TIdC_INT; cdecl;
begin
  Result := 0;
end;

procedure TestRuntimeBindings(const ADllHandle: TIdLibHandle;
  LibVersion: TIdC_UINT; const AFailed: TStringList);
begin
  // Capture the same handle and version passed to every crypto header binder.
  // Stack tests can reuse this context without OS-specific module lookup.
  GTestCryptoLibrary := ADllHandle;
  GTestHeaderVersion := LibVersion;
  case GTestInfoUnavailable of
    1: OPENSSL_info := TestUnavailableInfo;
    2:
      begin
        OPENSSL_info := TestUnavailableInfo;
        AFailed.Add('OPENSSL_info');
      end;
  end;
  if GTestDiscoveryOverride then
    CONF_get1_default_config_file := TestDefaultConfigFile;
  if GTestTrackInitOptions then
  begin
    GTestNativeInitCrypto := OPENSSL_init_crypto;
    OPENSSL_init_crypto := TestTrackedCryptoInit;
  end;
  if GTestCryptoInitFailure then
    OPENSSL_init_crypto := TestSSLInit;
end;

procedure TestSSLBindings(const ADllHandle: TIdLibHandle;
  LibVersion: TIdC_UINT; const AFailed: TStringList);
begin
  if GTestSSLInitFailure then
    OPENSSL_init_ssl := TestSSLInit;
end;
{$I TaurusTLSUnusedParamOn.inc}

/// <summary>Records that cleanup continues past injected header-unloader failures.</summary>
procedure TestCleanupTail;
begin
  GTestNativeInitCrypto := nil;
  GTestCryptoLibrary := IdNilHandle;
  GTestHeaderVersion := 0;
  if GTestCleanupFaultActive then
    Inc(GTestCleanupTailCount);
end;

/// <summary>Injects a later cleanup error to verify preservation of the first error.</summary>
procedure TestSecondCleanupFault;
begin
  if GTestSecondCleanupFaultActive then
    raise ELoaderHeaderCleanupError.Create('Secondary header cleanup failure');
end;

/// <summary>Injects the first header cleanup error before the remaining resetters.</summary>
procedure TestCleanupFault;
begin
  if GTestCleanupFaultActive then
    raise ELoaderHeaderCleanupError.Create('Primary header cleanup failure');
end;
{$ENDIF}

procedure TLoaderCallbacksFixture.Setup;
begin
  inherited Setup;
  {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  GTestSymbolInjectorActive := False;
  GTestCleanupFaultActive := False;
  GTestSecondCleanupFaultActive := False;
  GTestCleanupTailCount := 0;
  {$ENDIF}
  if Assigned(TTestCallbackLog) then
    TTestCallbackLog.Clear;
  TTestCallbackObserverA.Active := False;
  TTestCallbackObserverA.VerifyHandlesLive := False;
  TTestCallbackObserverA.LoadState := lsLoadedFailed;
  TTestCallbackObserverA.UnloadState := lsLoadedFailed;
  TTestCallbackObserverA.RecursivePhase := 0;
  TTestCallbackObserverA.RecursiveRejected := False;
  TTestCallbackObserverA.PropagateRecursive := False;
  TTestCallbackObserverA.QueryAction := osaLoad;
  TTestCallbackObserverA.QueryCompleted := False;
  TTestCallbackObserverA.QueryError := '';
  TTestCallbackObserverA.QueryState := lsLoadedFailed;
  TTestCallbackObserverA.QueryLoaded := True;
  TTestCallbackObserverA.ConfigOnLoad := '';
  TTestCallbackObserverA.ConfigOnUnload := '';
  TTestCallbackObserverA.ProbePhase := 0;
  TTestCallbackObserverA.ProbeCompleted := False;
  TTestCallbackObserverA.ProbeRejected := False;
  TTestCallbackObserverA.ProbeError := '';
  TTestCallbackObserverA.ProbeResult := '';
  TTestCallbackObserverB.Active := False;
  TTestCallbackObserverB.ThrowOnLoad := False;
  TTestCallbackObserverB.ThrowOnUnload := False;
  TTestCallbackObserverA.MetadataEmptyOnLoad := False;
  TTestCallbackObserverA.MetadataEmptyOnUnload := False;
  TTestRuntimeObserver.Active := False;
  TTestRuntimeObserver.ThrowOnLoad := False;
  TTestRuntimeObserver.LoadCount := 0;
  {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  GTestInfoUnavailable := 0;
  GTestDiscoveryOverride := False;
  GTestDiscoveryFile := '';
  GTestSSLInitFailure := False;
  GTestCryptoInitFailure := False;
  {$ENDIF}
end;

procedure TLoaderCallbacksFixture.Teardown;
begin
  TTestRuntimeObserver.Active := False;
  TTestRuntimeObserver.ThrowOnLoad := False;
  {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  GTestInfoUnavailable := 0;
  GTestDiscoveryOverride := False;
  GTestSSLInitFailure := False;
  GTestCryptoInitFailure := False;
  {$ENDIF}
  {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  GTestCleanupFaultActive := False;
  GTestSecondCleanupFaultActive := False;
  GTestSymbolInjectorActive := False;
  {$ENDIF}
  TTestCallbackObserverB.ThrowOnUnload := False;
  if Assigned(TTestCallbackObserverA.QueryThread) then
  begin
    // The outer lifecycle operation has released its lock before teardown.
    TTestCallbackObserverA.QueryThread.WaitFor;
    FreeAndNil(TTestCallbackObserverA.QueryThread);
  end;
  FreeAndNil(TTestCallbackObserverA.QueryDone);
  TTestCallbackObserverA.Active := False;
  TTestCallbackObserverA.VerifyHandlesLive := False;
  TTestCallbackObserverB.Active := False;
  TTestCallbackObserverB.ThrowOnLoad := False;
  try
    inherited Teardown;
  finally
    // Observations are asserted in the test body. Do not retain them until the
    // next setup, where their release would be charged to a different test.
    TTestCallbackLog.Clear;
    TTestCallbackObserverA.QueryError := '';
    TTestCallbackObserverA.ConfigOnLoad := '';
    TTestCallbackObserverA.ConfigOnUnload := '';
    TTestCallbackObserverA.ProbeValue := '';
    TTestCallbackObserverA.ProbeError := '';
    TTestCallbackObserverA.ProbeResult := '';
    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    GTestDiscoveryFile := '';
    {$ENDIF}
  end;
end;

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
procedure TLoaderLifecycleFixture.Stack_AliasesLifecycle(const AHeader: Integer);
type
  TCreateStack = function: Pointer; cdecl;
  TCountItems = function(AStack: Pointer): TIdC_INT; cdecl;
  TFreeStack = procedure(AStack: Pointer); cdecl;
var
  CreateStack: TCreateStack;
  CountItems: TCountItems;
  FreeStack: TFreeStack;
  LCycle: Integer;

  procedure ReadCurrentBindings;
  begin
    // Every header exposes the same C stack operations with different element
    // pointer types. Normalize those signatures only for this shared test.
    // Read them again after each transition: cached copies would hide a missing
    // unload reset or retain the startup stub after a successful load.
    case AHeader of
      0:
        begin
          @CreateStack := @OPENSSL_sk_new_null;
          @CountItems := @OPENSSL_sk_num;
          @FreeStack := @OPENSSL_sk_free;
        end;
      1:
        begin
          @CreateStack := @sk_ASN1_OBJECT_new_null;
          @CountItems := @sk_ASN1_OBJECT_num;
          @FreeStack := @sk_ASN1_OBJECT_free;
        end;
      2:
        begin
          @CreateStack := @sk_CONF_VALUE_new_null;
          @CountItems := @sk_CONF_VALUE_num;
          @FreeStack := @sk_CONF_VALUE_free;
        end;
      3:
        begin
          @CreateStack := @sk_SCT_new_null;
          @CountItems := @sk_SCT_num;
          @FreeStack := @sk_SCT_free;
        end;
      4:
        begin
          @CreateStack := @sk_PKCS7_SIGNER_INFO_new_null;
          @CountItems := @sk_PKCS7_SIGNER_INFO_num;
          @FreeStack := @sk_PKCS7_SIGNER_INFO_free;
        end;
      5:
        begin
          @CreateStack := @sk_SSL_CIPHER_new_null;
          @CountItems := @sk_SSL_CIPHER_num;
          @FreeStack := @sk_SSL_CIPHER_free;
        end;
      6:
        begin
          @CreateStack := @sk_X509_new_null;
          @CountItems := @sk_X509_num;
          @FreeStack := @sk_X509_free;
        end;
      7:
        begin
          @CreateStack := @sk_X509_OBJECT_new_null;
          @CountItems := @sk_X509_OBJECT_num;
          @FreeStack := @sk_X509_OBJECT_free;
        end;
      8:
        begin
          @CreateStack := @sk_GENERAL_NAME_new_null;
          @CountItems := @sk_GENERAL_NAME_num;
          @FreeStack := @sk_GENERAL_NAME_free;
        end;
      9:
        begin
          @CreateStack := @sk_X509_POLICY_NODE_new_null;
          @CountItems := @sk_X509_POLICY_NODE_num;
          @FreeStack := @sk_X509_POLICY_NODE_free;
        end;
    else
      Assert.Fail('Unknown stack header test case');
    end;
  end;

  procedure AssertAliasesAreUnbound;
  begin
    ReadCurrentBindings;
    Assert.IsTrue(@CreateStack = @ErrUnBound,
      'Stack creation must point to ErrUnBound while unloaded');
    Assert.IsTrue(@CountItems = @ErrUnBound,
      'Stack counting must point to ErrUnBound while unloaded');
    Assert.IsTrue(@FreeStack = @ErrUnBound,
      'Stack cleanup must point to ErrUnBound while unloaded');
    Assert.WillRaise(
      procedure
      begin
        CreateStack();
      end, ETaurusTLSLibraryNotLoaded,
      'Calling an unloaded stack alias must raise a library-not-loaded exception');
  end;

  procedure AssertEmptyStackCanBeCreated;
  var
    LStack: Pointer;
  begin
    ReadCurrentBindings;
    LStack := CreateStack();
    Assert.IsNotNull(LStack, 'The loaded alias must create a stack');
    try
      Assert.AreEqual(0, CountItems(LStack), 'A new stack must be empty');
    finally
      FreeStack(LStack);
    end;
  end;

begin
  Loader.ConfigFile := FValidConfigFile;
  AssertAliasesAreUnbound;

  // The second cycle verifies that aliases recover after unloading, as well
  // as during the first explicit load. Retire each stack before unloading.
  for LCycle := 1 to 2 do
  begin
    Assert.IsTrue(Load, 'OpenSSL must load before using the stack aliases');
    AssertEmptyStackCanBeCreated;

    Unload;
    AssertAliasesAreUnbound;
  end;
end;

procedure TLoaderLifecycleFixture.Stack_Rebind(const AStartWithStub: Boolean);
var
  LDiagnostics: TStringList;
  LOriginalNum, LOriginalZero, LOriginalSet: Pointer;
  LStack: POPENSSL_STACK;
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Load, 'OpenSSL must be loaded before testing individual bindings');

  // The loader's header callback records the binding context on every load.
  // Use it directly so this test depends on dynamic binding, not the target OS.
  Assert.IsTrue(GTestCryptoLibrary <> IdNilHandle,
    'The loader must supply a crypto library handle to its header callbacks');
  LOriginalNum := @OPENSSL_sk_num;
  LOriginalZero := @OPENSSL_sk_zero;
  LOriginalSet := @sk_set;
  LDiagnostics := TStringList.Create;
  try
    // Simulate both possible starting states. These three entries cover a
    // normal native binding, the formerly inverted zero guard, and a legacy alias.
    if AStartWithStub then
    begin
      @OPENSSL_sk_num := @ErrUnBound;
      @OPENSSL_sk_zero := @ErrUnBound;
      @sk_set := @ErrUnBound;
    end
    else
    begin
      @OPENSSL_sk_num := nil;
      @OPENSSL_sk_zero := nil;
      @sk_set := nil;
    end;

    LoadStackFunctions(GTestCryptoLibrary, GTestHeaderVersion, LDiagnostics);

    Assert.IsTrue(@OPENSSL_sk_num = LOriginalNum, 'Restore the native count routine');
    Assert.IsTrue(@OPENSSL_sk_zero = LOriginalZero, 'Restore the native zero routine');
    Assert.IsTrue(@sk_set = LOriginalSet, 'Restore the legacy compatibility routine');
    Assert.AreEqual(0, LDiagnostics.Count, 'Rebinding supported APIs must succeed');

    // Exercise the restored routines, rather than checking their addresses alone.
    LStack := OPENSSL_sk_new_null();
    Assert.IsNotNull(LStack, 'Create a stack for the rebound routines');
    try
      OPENSSL_sk_zero(LStack);
      Assert.AreEqual(0, OPENSSL_sk_num(LStack), 'The rebound routines must be callable');
    finally
      OPENSSL_sk_free(LStack);
    end;
  finally
    // Restore every changed global even when an assertion fails.
    @OPENSSL_sk_num := LOriginalNum;
    @OPENSSL_sk_zero := LOriginalZero;
    @sk_set := LOriginalSet;
    LDiagnostics.Free;
  end;
end;

procedure TLoaderLifecycleFixture.Stack_PreservesExistingBindings;
var
  LDiagnostics: TStringList;
  LOriginalSet: Pointer;
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Load, 'OpenSSL must be loaded before checking repeated binding');
  Assert.IsTrue(GTestCryptoLibrary <> IdNilHandle,
    'The loader must supply a crypto library handle to its header callbacks');

  LOriginalSet := @sk_set;
  LDiagnostics := TStringList.Create;
  try
    // The legacy alias normally uses a Pascal compatibility wrapper. Supply
    // the equivalent native routine as an existing, valid binding instead.
    // Rebinding it would replace this choice with the compatibility wrapper.
    sk_set := OPENSSL_sk_set;

    LoadStackFunctions(GTestCryptoLibrary, GTestHeaderVersion, LDiagnostics);

    Assert.IsTrue(@sk_set = @OPENSSL_sk_set,
      'Repeated binding must preserve an already assigned routine');
    Assert.AreEqual(0, LDiagnostics.Count, 'Repeated binding must not add failures');
  finally
    @sk_set := LOriginalSet;
    LDiagnostics.Free;
  end;
end;


procedure TLoaderLifecycleFixture.Life_EffectiveLibrarySettings(const ARelative: Boolean);
var
  LDirectory, LSuffix, LInputPath, LInputVersions: string;
  LCandidates: TStringList;
  LOriginalDirectory: string;
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  LDirectory := Loader.OpenSSLPath;
  LSuffix := Loader.SSLLibVersions;
  Loader.Unload;

  Assert.IsTrue(TPath.IsPathRooted(LDirectory), 'Loaded directory must be absolute');
  Assert.IsTrue(TDirectory.Exists(LDirectory), 'Loaded directory must exist');

  LOriginalDirectory := GetCurrentDir;
  try
    LInputPath := LDirectory;
    if ARelative then
    begin
      // Force the same drive: otherwise ExtractRelativePath can return an absolute
      // path and the test silently skips the relative-directory behavior.
      Assert.IsTrue(SetCurrentDir(ExtractFileDir(ExcludeTrailingPathDelimiter(LDirectory))));
      LInputPath := ExtractRelativePath(IncludeTrailingPathDelimiter(GetCurrentDir), LDirectory);
      Assert.IsFalse(TPath.IsPathRooted(LInputPath), 'This case must use a relative directory');
    end;
    LCandidates := TStringList.Create;
    try
      LCandidates.Delimiter := DirListDelimiter;
      LCandidates.StrictDelimiter := True;
      LCandidates.Add('_missing_taurustls_candidate');
      LCandidates.Add(LSuffix);
      LInputVersions := LCandidates.DelimitedText;
    finally
      LCandidates.Free;
    end;

    Loader.OpenSSLPath := LInputPath;
    LInputPath := Loader.OpenSSLPath; // Setter retains its trailing-delimiter convention.
    Loader.SSLLibVersions := LInputVersions;
    Assert.IsTrue(Loader.Load);
    Assert.AreEqual(LDirectory, Loader.OpenSSLPath, 'Ready state exposes the actual installation');
    Assert.AreEqual(LSuffix, Loader.SSLLibVersions, 'Ready state exposes only the selected suffix');
    // Repeating configured inputs is safe even when the getters expose effective values.
    Loader.OpenSSLPath := LInputPath;
    Loader.SSLLibVersions := LInputVersions;
    Loader.Unload;
    Assert.AreEqual(LInputPath, Loader.OpenSSLPath, 'Unload retains the search input');
    Assert.AreEqual(LInputVersions, Loader.SSLLibVersions, 'Unload retains every suffix candidate');

    Assert.IsTrue(Loader.Load, 'Reload must reuse the preserved configuration');
    Assert.AreEqual(LDirectory, Loader.OpenSSLPath);
    Assert.AreEqual(LSuffix, Loader.SSLLibVersions);
  finally
    Loader.Unload;
    Assert.IsTrue(SetCurrentDir(LOriginalDirectory));
  end;
end;

procedure TLoaderLifecycleFixture.Life_RejectMixedSuffixes;
var
  LDirectory, LSuffix, LCryptoName, LSSLName, LOtherSSLName: string;
  LInputVersions: string;
  LCandidates: TStringList;
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  LDirectory := Loader.OpenSSLPath;
  LSuffix := Loader.SSLLibVersions;
  Loader.Unload;

  // Use copies of the same working binaries. Only their filenames differ, so
  // this checks pairing policy without requiring a second OpenSSL distribution.
{$IFDEF OSX}
  LCryptoName := CLibCryptoBase + LSuffix + LibSuffix;
  LSSLName := CLibSSLBase + LSuffix + LibSuffix;
  LOtherSSLName := CLibSSLBase + '_other_candidate' + LibSuffix;
{$ELSE}
  LCryptoName := CLibCryptoBase + LibSuffix + LSuffix;
  LSSLName := CLibSSLBase + LibSuffix + LSuffix;
  LOtherSSLName := CLibSSLBase + LibSuffix + '_other_candidate';
{$ENDIF}
{$IFDEF WINDOWS}
  // Windows appends .dll when loading these extensionless candidate names.
  if ExtractFileExt(LCryptoName) = '' then
    LCryptoName := LCryptoName + '.dll';
  if ExtractFileExt(LSSLName) = '' then
    LSSLName := LSSLName + '.dll';
  LOtherSSLName := LOtherSSLName + '.dll';
{$ENDIF}
  TFile.Copy(TPath.Combine(LDirectory, LCryptoName), TPath.Combine(FTempDir, LCryptoName));
  TFile.Copy(TPath.Combine(LDirectory, LSSLName), TPath.Combine(FTempDir, LOtherSSLName));
  LCandidates := TStringList.Create;
  try
    LCandidates.Delimiter := DirListDelimiter;
    LCandidates.StrictDelimiter := True;
    LCandidates.Add(LSuffix);
    LCandidates.Add('_other_candidate');
    LInputVersions := LCandidates.DelimitedText;
  finally
    LCandidates.Free;
  end;
  Loader.OpenSSLPath := FTempDir;
  Loader.SSLLibVersions := LInputVersions;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, ETaurusTLSLoaderError, 'SSL must use the suffix selected for crypto');
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound, 'Pairing failure must not publish bindings');
  Assert.AreEqual(IncludeTrailingPathDelimiter(FTempDir), Loader.OpenSSLPath);
  Assert.AreEqual(LInputVersions, Loader.SSLLibVersions, 'Failure must retain the candidate list');

  // Supply the correct pair and explicitly reset the circuit breaker.
  TFile.Copy(TPath.Combine(LDirectory, LSSLName), TPath.Combine(FTempDir, LSSLName));
  Assert.IsFalse(Loader.Load, 'Changing the deployment does not reset a previous failure');
  Loader.Unload;
  Assert.IsTrue(Loader.Load, 'The correct pair must work after reset');
  Assert.AreEqual(LSuffix, Loader.SSLLibVersions);
end;


{$IFDEF UNITTEST}
procedure ReportForeignSSLFileName(const ASymbol: string; var AFileName: string);
begin
  // The OS may reuse an already loaded module. Model that result without
  // depending on platform-specific reuse rules or requiring symlink privileges.
  if ASymbol = 'SSL_new' then
    AFileName := TPath.Combine(TPath.Combine(ExtractFileDir(AFileName),
      'foreign-installation'), ExtractFileName(AFileName));
end;

procedure TLoaderLifecycleFixture.Life_RejectForeignSSLDirectory;
var
  LInputPath, LInputVersions, LDirectory: string;
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  LDirectory := Loader.OpenSSLPath;
  Loader.Unload;
  LInputPath := Loader.OpenSSLPath;
  LInputVersions := Loader.SSLLibVersions;
  Loader.ConfigFile := FValidConfigFile;
  OnLoaderLibraryFileName := ReportForeignSSLFileName;
  try
    Assert.WillRaiseWithMessage(
      procedure
      begin
        Loader.Load;
      end, ETaurusTLSLoaderError, Format(RSOSSLPairedLibraryPathMismatch,
        [LDirectory, IncludeTrailingPathDelimiter(TPath.Combine(LDirectory, 'foreign-installation'))]));
  finally
    OnLoaderLibraryFileName := nil;
  end;
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound, 'No headers may bind to a rejected pair');
  Assert.AreEqual(LInputPath, Loader.OpenSSLPath);
  Assert.AreEqual(LInputVersions, Loader.SSLLibVersions);
  Assert.IsFalse(Loader.Load, 'A rejected installation must trip the circuit breaker');
  Loader.Unload;
  Assert.IsTrue(Loader.Load, 'Reset must permit recovery after the foreign module is gone');
end;
{$ENDIF}

procedure TLoaderLifecycleFixture.Life_MissingLibraries;
begin
  Loader.OpenSSLPath := FTempDir;
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsFalse(Loader.Load);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.IsLoaded);
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound, 'Headers must remain unbound');
  Loader.OpenSSLPath := FOrigOpenSSLPath;
  Assert.IsFalse(Loader.Load, 'A path change must not reset failure state');
  Loader.Unload;
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsTrue(Loader.Load, 'Explicit reset permits loading from the restored path');
end;

{$IFDEF MSWINDOWS}
procedure TLoaderLifecycleFixture.Life_PartialLibrary;
var
  LCryptoFiles: TArray<string>;
  LDistributionPath: string;
  LSourceFile: string;
  LCopyFile: string;
begin
  // The saved original path is for teardown; SetupFromCmd selects this test's path.
  LDistributionPath := Loader.OpenSSLPath;
  Assert.IsTrue(LDistributionPath <> '',
    'Partial-library test requires an OpenSSL distribution directory configured with -osp');
  LCryptoFiles := TDirectory.GetFiles(LDistributionPath, 'libcrypto*.dll');
  Assert.IsTrue(Length(LCryptoFiles) > 0, 'Test distribution must contain a crypto DLL');
  LSourceFile := LCryptoFiles[0];
  LCopyFile := TPath.Combine(FTempDir, TPath.GetFileName(LSourceFile));
  TFile.Copy(LSourceFile, LCopyFile);
  Loader.OpenSSLPath := FTempDir;
  Loader.ConfigFile := FValidConfigFile;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, ETaurusTLSLoaderError, 'Crypto without matching SSL must raise a loader error');
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.IsLoaded);
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound, 'Headers must not bind after partial discovery');
  Assert.IsTrue(Winapi.Windows.GetModuleHandle(PChar(LCopyFile)) = 0,
    'Rollback must release the partially loaded crypto DLL');
  TFile.Delete(LCopyFile);
  Loader.OpenSSLPath := LDistributionPath;
  Assert.IsFalse(Loader.Load);
  Loader.Unload;
  Assert.IsTrue(Loader.Load, 'Recovery must work after the partial load is cleaned up');
end;
{$ENDIF}
{$ENDIF}

{$IFDEF UNITTEST}
procedure TLoaderLifecycleFixture.Life_TestReset;
var
  LOriginal: IOpenSSLLoader;
  LPath, LVersions: string;
  LProbe: TActionRegistrationProbe;
begin
  LOriginal := Loader;
  LPath := Loader.OpenSSLPath;
  LVersions := Loader.SSLLibVersions;
  LProbe := TActionRegistrationProbe.Create;
  try
    Register_SSLLoaderAction(LProbe.Action);
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load);
    Loader.FailedToLoad.Add('Test-only diagnostic');

    ResetOpenSSLLoaderForTests;
    Assert.IsTrue(LOriginal = GetOpenSSLLoader, 'Existing interfaces must still refer to the singleton');
    Assert.IsTrue(Loader.State = lsNotLoaded);
    Assert.AreEqual('', Loader.ConfigFile);
    Assert.AreEqual('', Loader.Version);
    Assert.AreEqual('', Loader.ConfigDirectory);
    Assert.AreEqual('', Loader.ModulesDirectory);
    Assert.AreEqual('', Loader.EnginesDirectory);
    Assert.AreEqual(0, Loader.FailedToLoad.Count);
    Assert.AreEqual(0, Loader.FailedToLoad.Capacity, 'Reset must release the diagnostic buffer');
    Assert.AreEqual('', Loader.OpenSSLPath);
{$IFDEF OPENSSL_STATIC_LINK_MODEL}
    Assert.AreEqual('', Loader.SSLLibVersions);
{$ELSE}
    Assert.AreEqual(DefaultLibVersions, Loader.SSLLibVersions);
    Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound);
{$ENDIF}
    Assert.AreEqual(1, LProbe.UnloadCount, 'Reset must dispatch normal cleanup');

    Loader.OpenSSLPath := LPath;
    Loader.SSLLibVersions := LVersions;
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Header registrations must survive a reset');
    Assert.AreEqual(2, LProbe.LoadCount, 'Registered lifecycle actions must survive a reset');
  finally
    UnRegister_SSLLoaderAction(LProbe.Action);
    LProbe.Free;
  end;
end;
{$ENDIF}

procedure TLoaderCallbacksFixture.CB_DispatchLive;
begin
  TTestCallbackLog.Clear;
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverA.VerifyHandlesLive := True;
  try
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Load failed');
    try
      Assert.AreEqual(1, TTestCallbackLog.Count);
      Assert.AreEqual('A:Load:Live', TTestCallbackLog[0]);
      Assert.IsTrue(TTestCallbackObserverA.LoadState = lsNotLoaded);
      Assert.IsFalse(TTestCallbackObserverA.LoadedOnLoad);
      Assert.IsTrue(Loader.State = lsLoadedReady);
    finally
      Loader.Unload;
    end;

    Assert.AreEqual(2, TTestCallbackLog.Count);
    Assert.AreEqual('A:Unload:Live', TTestCallbackLog[1]);
    Assert.IsTrue(TTestCallbackObserverA.UnloadState = lsNotLoaded);
    Assert.IsFalse(TTestCallbackObserverA.LoadedOnUnload);
    Assert.IsTrue(Loader.State = lsNotLoaded);
  finally
    TTestCallbackObserverA.Active := False;
    TTestCallbackObserverA.VerifyHandlesLive := False;
  end;
end;

procedure TLoaderCallbacksFixture.CB_ReverseUnload;
begin
  TTestCallbackLog.Clear;
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  try
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Load failed');
    try
      Assert.AreEqual(2, TTestCallbackLog.Count);
      Assert.AreEqual('A:Load', TTestCallbackLog[0]);
      Assert.AreEqual('B:Load', TTestCallbackLog[1]);
    finally
      Loader.Unload;
    end;

    Assert.AreEqual(4, TTestCallbackLog.Count);
    Assert.AreEqual('A:Load', TTestCallbackLog[0]);
    Assert.AreEqual('B:Load', TTestCallbackLog[1]);
    Assert.AreEqual('B:Unload', TTestCallbackLog[2]);
    Assert.AreEqual('A:Unload', TTestCallbackLog[3]);
  finally
    TTestCallbackObserverA.Active := False;
    TTestCallbackObserverB.Active := False;
  end;
end;

procedure TLoaderCallbacksFixture.CB_NoDuplicates;
begin
  TTestCallbackLog.Clear;
  TTestCallbackObserverA.Active := True;
  try
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Initial Load failed');
    Assert.IsTrue(Loader.Load, 'Second Load call should succeed');

    Assert.AreEqual(1, TTestCallbackLog.Count);
    Assert.AreEqual('A:Load', TTestCallbackLog[0]);

    Loader.Unload;
    Loader.Unload;

    Assert.AreEqual(2, TTestCallbackLog.Count);
    Assert.AreEqual('A:Load', TTestCallbackLog[0]);
    Assert.AreEqual('A:Unload', TTestCallbackLog[1]);
    Assert.IsTrue(Loader.Load, 'A new load cycle must succeed');
    Loader.Unload;
    Assert.AreEqual(4, TTestCallbackLog.Count);
    Assert.AreEqual('A:Load', TTestCallbackLog[2]);
    Assert.AreEqual('A:Unload', TTestCallbackLog[3]);
  finally
    TTestCallbackObserverA.Active := False;
    Loader.Unload;
  end;
end;

procedure TLoaderCallbacksFixture.CB_RollbackOnFail;
begin
  TTestCallbackLog.Clear;
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  TTestCallbackObserverB.ThrowOnLoad := True;
  try
    Loader.ConfigFile := FValidConfigFile;
    try
      Loader.Load;
      Assert.Fail('Expected exception from Observer B was not raised');
    except
      on E: Exception do
        Assert.AreEqual('Simulated action failure in Observer B', E.Message);
    end;

    Assert.AreEqual(2, TTestCallbackLog.Count);
    Assert.AreEqual('A:Load', TTestCallbackLog[0]);
    Assert.AreEqual('A:Unload', TTestCallbackLog[1]);
    Assert.IsTrue(TTestCallbackObserverA.UnloadState = lsNotLoaded);
    Assert.IsFalse(TTestCallbackObserverA.LoadedOnUnload);
    Assert.IsTrue(Loader.State = lsLoadedFailed);
    Assert.IsFalse(Loader.IsLoaded);
  finally
    TTestCallbackObserverB.ThrowOnLoad := False;
    TTestCallbackObserverA.Active := False;
    TTestCallbackObserverB.Active := False;
    Loader.Unload;
  end;
end;

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
procedure TLoaderCallbacksFixture.CB_PreserveDiag;
begin
  GTestSymbolInjectorActive := True;
  try
    Loader.ConfigFile := FInvalidSyntaxConfigFile;
    try
      Loader.Load;
    except
      on ETaurusTLSConfigFileLoadError do ;
    end;

    Assert.IsTrue(Loader.FailedToLoad.IndexOf('Fake_Diagnostic_Symbol') >= 0,
      'Internal failure teardown must preserve FailedToLoad diagnostics');

    Loader.Unload;
    Assert.AreEqual(0, Loader.FailedToLoad.Count,
      'Public Unload must clear FailedToLoad diagnostics');
  finally
    GTestSymbolInjectorActive := False;
    Loader.Unload;
  end;
end;

{$ENDIF}

procedure TLoaderCallbacksFixture.CB_FailureRecovery;
begin
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  TTestCallbackObserverB.ThrowOnLoad := True;
  Loader.ConfigFile := FValidConfigFile;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Load;
    end,
    ELoaderObserverError, 'Simulated action failure in Observer B');
  Assert.IsFalse(Loader.IsLoaded);
  Assert.AreEqual(2, TTestCallbackLog.Count);
  TTestCallbackObserverB.ThrowOnLoad := False;
  Assert.IsFalse(Loader.Load, 'Callback failure must trip the circuit breaker');
  Assert.AreEqual(2, TTestCallbackLog.Count, 'Blocked load must not dispatch callbacks');
  Loader.Unload;
  Assert.IsTrue(Loader.Load, 'Explicit Unload must permit recovery');
  Loader.Unload;
  Assert.AreEqual(6, TTestCallbackLog.Count);
  Assert.AreEqual('A:Load', TTestCallbackLog[2]);
  Assert.AreEqual('B:Load', TTestCallbackLog[3]);
  Assert.AreEqual('B:Unload', TTestCallbackLog[4]);
  Assert.AreEqual('A:Unload', TTestCallbackLog[5]);
end;

procedure TLoaderCallbacksFixture.Config_CallbackMutation(
  const APhase, AProperty, ARepeat: Integer);
var
  LOriginalValue: string;
  LRejectExpected: Boolean;
begin
  Loader.ConfigFile := FValidConfigFile;
  case AProperty of
    0: LOriginalValue := Loader.ConfigFile;
    1: LOriginalValue := Loader.OpenSSLPath;
    2: LOriginalValue := Loader.SSLLibVersions;
    3: if Loader.RequireConfigFile then
         LOriginalValue := 'True'
       else
         LOriginalValue := 'False';
  end;
  TTestCallbackObserverA.Active := True;
  if APhase = 1 then
    TTestCallbackObserverA.ProbePhase := 1
  else
    TTestCallbackObserverA.ProbePhase := 2;
  TTestCallbackObserverA.ProbeProperty := AProperty;
  if ARepeat <> 0 then
    TTestCallbackObserverA.ProbeValue := LOriginalValue
  else
    case AProperty of
      0: TTestCallbackObserverA.ProbeValue := TPath.Combine(FTempDir, 'replacement.cnf');
      1: TTestCallbackObserverA.ProbeValue := FTempDir;
      2: TTestCallbackObserverA.ProbeValue := 'replacement-version';
      3: TTestCallbackObserverA.ProbeValue := 'True';
    end;

  if APhase = 3 then
  begin
    TTestCallbackObserverB.Active := True;
    TTestCallbackObserverB.ThrowOnLoad := True;
    Assert.WillRaiseWithMessage(
      procedure
      begin
        Loader.Load;
      end, ELoaderObserverError, 'Simulated action failure in Observer B');
    Assert.IsTrue(Loader.State = lsLoadedFailed);
    Assert.IsFalse(Loader.Load, 'Rejected mutation must not permit a retry');
  end
  else
  begin
    Assert.IsTrue(Loader.Load);
    Assert.IsTrue(Loader.State = lsLoadedReady);
    Loader.Unload;
    Assert.IsTrue(Loader.State = lsNotLoaded);
  end;

  Assert.IsTrue(TTestCallbackObserverA.ProbeCompleted, 'Property probe must finish');
  LRejectExpected := ARepeat = 0;
  {$IFDEF OPENSSL_STATIC_LINK_MODEL}
  LRejectExpected := LRejectExpected and (AProperty in [0, 3]);
  {$ENDIF}
  Assert.IsTrue(TTestCallbackObserverA.ProbeRejected = LRejectExpected,
    'Changed active properties are rejected; repeated inputs and static path/version setters are safe');
  if LRejectExpected then
    Assert.AreEqual(RSOSSLConfigFileAlreadyLoaded, TTestCallbackObserverA.ProbeError);
  Assert.AreEqual(LOriginalValue, TTestCallbackObserverA.ProbeResult,
    'Callbacks must not replace configured values');
  Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
end;

procedure TLoaderCallbacksFixture.Config_Publication(const ARelative: Integer);
var
  LInput: string;
  LExpected: string;
begin
  if ARelative <> 0 then
  begin
    Assert.IsTrue(SetCurrentDir(FTempDir));
    LInput := TPath.GetFileName(FValidConfigFile);
    LExpected := TPath.GetFullPath(TPath.Combine(GetCurrentDir, LInput));
  end
  else
  begin
    LInput := FValidConfigFile;
    LExpected := TPath.GetFullPath(LInput);
  end;
  Loader.ConfigFile := LInput;
  TTestCallbackObserverA.Active := True;
  Assert.IsTrue(Loader.Load);
  Assert.AreEqual(LInput, TTestCallbackObserverA.ConfigOnLoad,
    'Initialization callbacks see configured input before readiness');
  Assert.IsTrue(TTestCallbackObserverA.LoadState = lsNotLoaded);
  Assert.AreEqual(LExpected, Loader.ConfigFile, 'Ready state exposes the effective full filename');
  Loader.Unload;
  Assert.AreEqual(LInput, TTestCallbackObserverA.ConfigOnUnload);
  Assert.IsTrue(TTestCallbackObserverA.UnloadState = lsNotLoaded);
  Assert.AreEqual(LInput, Loader.ConfigFile, 'Unload retains the configured input');
end;

procedure TLoaderCallbacksFixture.Config_RollbackPublication;
var
  LInput: string;
begin
  Assert.IsTrue(SetCurrentDir(FTempDir));
  LInput := TPath.GetFileName(FValidConfigFile);
  Loader.ConfigFile := LInput;
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  TTestCallbackObserverB.ThrowOnLoad := True;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Load;
    end, ELoaderObserverError, 'Simulated action failure in Observer B');
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.AreEqual(LInput, TTestCallbackObserverA.ConfigOnLoad);
  Assert.AreEqual(LInput, TTestCallbackObserverA.ConfigOnUnload);
  Assert.AreEqual(LInput, Loader.ConfigFile);
  Assert.IsTrue(TTestCallbackObserverA.UnloadState = lsNotLoaded);
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.Load);
  Loader.Unload;
  TTestCallbackObserverB.ThrowOnLoad := False;
  Assert.IsTrue(Loader.Load);
  Assert.AreEqual(TPath.GetFullPath(FValidConfigFile), Loader.ConfigFile);
end;

procedure TLoaderCallbacksFixture.State_Recursive(const APhase, AOperation: Integer);
begin
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverA.RecursivePhase := APhase;
  TTestCallbackObserverA.RecursiveOperation := AOperation;
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(Loader.State = lsLoadedReady);
  Loader.Unload;
  Assert.IsTrue(TTestCallbackObserverA.RecursiveRejected,
    'Recursive lifecycle calls must raise ETaurusTLSLoaderError');
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.AreEqual(2, TTestCallbackLog.Count, 'Only the outer operation dispatches callbacks');
end;

procedure TLoaderCallbacksFixture.CB_RegistrationState(const AFailed: Integer);
var
  LProbe: TActionRegistrationProbe;
begin
  LProbe := TActionRegistrationProbe.Create;
  try
    Loader.ConfigFile := FValidConfigFile;
    if AFailed <> 0 then
    begin
      TTestCallbackObserverB.Active := True;
      TTestCallbackObserverB.ThrowOnLoad := True;
      Assert.WillRaise(
        procedure
        begin
          Loader.Load;
        end, ELoaderObserverError, 'The fixture must enter failed state before testing registration');
      TTestCallbackObserverB.ThrowOnLoad := False;
      Register_SSLLoaderAction(LProbe.Action);
      Assert.IsTrue(Loader.State = lsLoadedFailed, 'Registration must preserve failure state');
      Assert.AreEqual(0, LProbe.LoadCount, 'Failed-state registration must defer initialization');
      Assert.IsFalse(Loader.Load, 'Registration must not reset the failed-state breaker');
      Assert.AreEqual(0, LProbe.LoadCount, 'A blocked retry must not invoke the queued callback');
      UnRegister_SSLLoaderAction(LProbe.Action);
      Assert.AreEqual(0, LProbe.UnloadCount, 'Removing an uninitialized action must not invoke cleanup');
      Register_SSLLoaderAction(LProbe.Action);
      Loader.Unload;
      Assert.AreEqual(0, LProbe.UnloadCount, 'Reset must not clean up an action that never initialized');
      Assert.IsTrue(Loader.Load, 'Explicit reset must initialize the queued action on the next load');
      Assert.AreEqual(1, LProbe.LoadCount, 'The queued action must initialize exactly once');
    end
    else
    begin
      Assert.IsTrue(Loader.Load, 'The fixture must be ready before late registration');
      Register_SSLLoaderAction(LProbe.Action);
      Assert.AreEqual(1, LProbe.LoadCount, 'Ready registration must run osaLoad immediately');
      Assert.IsTrue(LProbe.ReadyOnLoad and LProbe.NativeOnLoad,
        'Immediate initialization must see ready state and callable native APIs');
      Assert.IsTrue(Loader.Load, 'A repeated Load must remain successful');
      Assert.AreEqual(1, LProbe.LoadCount, 'Repeated Load must not redispatch the added callback');
    end;
    UnRegister_SSLLoaderAction(LProbe.Action);
    Assert.AreEqual(1, LProbe.UnloadCount,
      'Ready removal must clean up the initialized action exactly once');
    if AFailed = 0 then
      Assert.IsTrue(LProbe.ReadyOnUnload and LProbe.NativeOnUnload,
        'Immediate cleanup must retain ready state and callable native APIs');
    Loader.Unload;
    Assert.IsTrue(Loader.Load, 'Explicit reset must allow the following load cycle');
    Assert.AreEqual(1, LProbe.LoadCount,
      'Removed callbacks must not appear in a later load cycle');
  finally
    UnRegister_SSLLoaderAction(LProbe.Action);
    LProbe.Free;
  end;
end;

procedure TLoaderCallbacksFixture.CB_Unregister(const AState: Integer);
var
  LProbe: TActionRegistrationProbe;
begin
  LProbe := TActionRegistrationProbe.Create;
  try
    Loader.ConfigFile := FValidConfigFile;
    Register_SSLLoaderAction(LProbe.Action);
    if AState = 1 then
      Assert.IsTrue(Loader.Load, 'Ready removal requires an initialized callback')
    else if AState = 2 then
    begin
      TTestCallbackObserverB.Active := True;
      TTestCallbackObserverB.ThrowOnLoad := True;
      Assert.WillRaise(
        procedure
        begin
          Loader.Load;
        end, ELoaderObserverError, 'The earlier action must fail before the new probe is initialized');
      TTestCallbackObserverB.ThrowOnLoad := False;
    end;
    UnRegister_SSLLoaderAction(LProbe.Action);
    UnRegister_SSLLoaderAction(LProbe.Action);
    Assert.AreEqual(Integer(Ord(AState = 1)), LProbe.UnloadCount,
      'Only initialized actions receive cleanup, and repeated removal is a no-op');
    Loader.Unload;
    Assert.IsTrue(Loader.Load, 'Removal must leave later lifecycle cycles usable');
    Assert.AreEqual(Integer(Ord(AState = 1)), LProbe.LoadCount,
      'An action removed while inactive, ready or failed must not be dispatched again');
  finally
    UnRegister_SSLLoaderAction(LProbe.Action);
    LProbe.Free;
  end;
end;

procedure TLoaderCallbacksFixture.CB_RegistrationIdentity;
var
  LFirst, LSecond: TActionRegistrationProbe;
  LLog: TStringList;
begin
  LFirst := TActionRegistrationProbe.Create;
  LSecond := TActionRegistrationProbe.Create;
  LLog := TStringList.Create;
  try
    LFirst.Name := 'A';
    LSecond.Name := 'B';
    LFirst.Log := LLog;
    LSecond.Log := LLog;
    Loader.ConfigFile := FValidConfigFile;
    Register_SSLLoaderAction(nil);
    UnRegister_SSLLoaderAction(nil);
    UnRegister_SSLLoaderAction(LFirst.Action);
    Assert.IsTrue(Loader.Load, 'Missing and nil removals must not disturb lifecycle actions');
    Register_SSLLoaderAction(LFirst.Action);
    Register_SSLLoaderAction(LFirst.Action);
    Register_SSLLoaderAction(LSecond.Action);
    UnRegister_SSLLoaderAction(LFirst.Action);
    Assert.AreEqual(1, LFirst.UnloadCount, 'One removal must remove only one duplicate registration');
    Assert.AreEqual(0, LSecond.UnloadCount, 'Equal method code on a different instance must remain registered');
    Loader.Unload;
    Assert.AreEqual(2, LFirst.UnloadCount, 'The remaining duplicate must participate in normal unload');
    Assert.AreEqual(1, LSecond.UnloadCount, 'A different instance must retain its cleanup callback');
    Assert.AreEqual('B:Unload', LLog[LLog.Count - 2], 'Remaining callbacks must clean up in reverse registration order');
    Assert.AreEqual('A:Unload', LLog[LLog.Count - 1], 'Removal must preserve indexes of earlier callbacks');
    Assert.IsTrue(Loader.Load, 'The registry must remain valid after removing a duplicate');
    Assert.AreEqual(3, LFirst.LoadCount, 'Only the remaining duplicate must run on reload');
    Assert.AreEqual(2, LSecond.LoadCount, 'The second instance must survive the removal and reload');
  finally
    UnRegister_SSLLoaderAction(LSecond.Action);
    UnRegister_SSLLoaderAction(LFirst.Action);
    UnRegister_SSLLoaderAction(LFirst.Action);
    LLog.Free;
    LSecond.Free;
    LFirst.Free;
  end;
end;

procedure TLoaderCallbacksFixture.CB_ImmediateFailure(const AUnload: Integer);
var
  LProbe: TActionRegistrationProbe;
begin
  LProbe := TActionRegistrationProbe.Create;
  try
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Immediate failure tests require a ready runtime');
    if AUnload = 0 then
    begin
      LProbe.FailOnLoad := True;
      Assert.WillRaise(
        procedure
        begin
          Register_SSLLoaderAction(LProbe.Action);
        end, ELoaderObserverError, 'Immediate initialization must propagate the original callback exception');
      UnRegister_SSLLoaderAction(LProbe.Action);
      Assert.AreEqual(0, LProbe.UnloadCount, 'An initialization that failed must not leave a registered action');
      LProbe.FailOnLoad := False;
    end
    else
    begin
      Register_SSLLoaderAction(LProbe.Action);
      LProbe.FailOnUnload := True;
      Assert.WillRaise(
        procedure
        begin
          UnRegister_SSLLoaderAction(LProbe.Action);
        end, ELoaderObserverError, 'Immediate cleanup must propagate the original callback exception');
      LProbe.FailOnUnload := False;
      UnRegister_SSLLoaderAction(LProbe.Action);
      Assert.AreEqual(1, LProbe.UnloadCount, 'Cleanup failure must still detach the callback');
    end;
    Assert.IsTrue(Loader.IsLoaded, 'An immediate callback failure must preserve the existing ready runtime');
    Register_SSLLoaderAction(LProbe.Action);
    UnRegister_SSLLoaderAction(LProbe.Action);
    Assert.AreEqual(2, LProbe.LoadCount, 'The mutation guard must reset after either callback exception');
    Loader.Unload;
    Assert.AreEqual(Integer(Ord(AUnload <> 0)) + 1, LProbe.UnloadCount,
      'Normal unload must not repeat cleanup of detached callbacks');
  finally
    LProbe.FailOnLoad := False;
    LProbe.FailOnUnload := False;
    UnRegister_SSLLoaderAction(LProbe.Action);
    LProbe.Free;
  end;
end;

procedure TLoaderCallbacksFixture.CB_ImmediateReentry(const AUnload, AOperation: Integer);
var
  LProbe: TActionRegistrationProbe;
begin
  LProbe := TActionRegistrationProbe.Create;
  try
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Immediate reentry tests require ready native APIs');
    LProbe.Reenter := True;
    LProbe.ReenterOnUnload := AUnload <> 0;
    LProbe.Operation := AOperation;
    Register_SSLLoaderAction(LProbe.Action);
    UnRegister_SSLLoaderAction(LProbe.Action);
    Assert.IsTrue(LProbe.ReentryRejected,
      'Immediate callbacks must reject recursive Load, Unload, registration and removal');
    Assert.IsTrue(Loader.IsLoaded, 'Rejected reentry must preserve the surrounding ready runtime');
    Assert.AreEqual(1, LProbe.LoadCount, 'Rejected reentry must not duplicate initialization');
    Assert.AreEqual(1, LProbe.UnloadCount, 'Rejected reentry must not duplicate cleanup');
  finally
    LProbe.Reenter := False;
    UnRegister_SSLLoaderAction(LProbe.Action);
    LProbe.Free;
  end;
end;

procedure TLoaderCallbacksFixture.CB_ConcurrentActions(const AWorkerCount, AReady: Integer);
const
  CWaitMilliseconds = 10000;
var
  LStart, LDone: TEvent;
  LWorkers: TArray<TThread>;
  LProbes: TArray<TActionRegistrationProbe>;
  LErrors: TArray<string>;
  LRemaining: Integer;
  I: Integer;

  function CreateWorker(const AIndex: Integer): TThread;
  begin
    Result := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          try
            if LStart.WaitFor(CWaitMilliseconds) <> wrSignaled then
              raise ELoaderWorkerError.Create('Action worker start timed out');
            Register_SSLLoaderAction(LProbes[AIndex].Action);
            UnRegister_SSLLoaderAction(LProbes[AIndex].Action);
          except
            on E: Exception do
              LErrors[AIndex] := E.ClassName + ': ' + E.Message;
          end;
        finally
          if TInterlocked.Decrement(LRemaining) = 0 then
            LDone.SetEvent;
        end;
      end);
    Result.FreeOnTerminate := False;
  end;

  procedure CheckCounts;
  var
    J: Integer;
  begin
    for J := 0 to AWorkerCount - 1 do
    begin
      Assert.AreEqual(AReady, LProbes[J].LoadCount,
        Format('Worker %d must initialize its action exactly once while ready, never while inactive', [J]));
      Assert.AreEqual(AReady, LProbes[J].UnloadCount,
        Format('Worker %d must clean up its action exactly once while ready, never while inactive', [J]));
    end;
  end;

begin
  Assert.IsTrue(AWorkerCount >= 2, 'At least two workers are needed for contention');
  Assert.IsTrue(AReady in [0, 1], 'Initial readiness must be zero or one');
  SetLength(LWorkers, AWorkerCount);
  SetLength(LProbes, AWorkerCount);
  SetLength(LErrors, AWorkerCount);
  LRemaining := AWorkerCount;
  LStart := nil;
  LDone := nil;
  try
    LStart := TEvent.Create(nil, True, False, '');
    LDone := TEvent.Create(nil, True, False, '');
    for I := 0 to AWorkerCount - 1 do
      LProbes[I] := TActionRegistrationProbe.Create;
    Loader.ConfigFile := FValidConfigFile;
    if AReady <> 0 then
      Assert.IsTrue(Loader.Load, 'Ready action workers require a loaded runtime');

    for I := 0 to AWorkerCount - 1 do
    begin
      LWorkers[I] := CreateWorker(I);
      LWorkers[I].Start;
    end;
    LStart.SetEvent;
    Assert.IsTrue(LDone.WaitFor(CWaitMilliseconds) = wrSignaled,
      'Concurrent action registration/removal timed out');
    for I := 0 to AWorkerCount - 1 do
    begin
      Assert.AreEqual('', LErrors[I], Format('Action worker %d failed', [I]));
      if AReady <> 0 then
      begin
        Assert.IsTrue(LProbes[I].ReadyOnLoad and LProbes[I].ReadyOnUnload,
          'Immediate callbacks must observe ready state');
        Assert.IsTrue(LProbes[I].NativeOnLoad and LProbes[I].NativeOnUnload,
          'Native APIs must remain callable during immediate callbacks');
      end;
    end;
    CheckCounts;
    if AReady <> 0 then
      Assert.IsTrue(Loader.State = lsLoadedReady, 'Action mutations must preserve ready state')
    else
      Assert.IsTrue(Loader.State = lsNotLoaded, 'Action mutations must not load OpenSSL');

    // A later lifecycle cycle must not invoke any removed action.
    Loader.Unload;
    Assert.IsTrue(Loader.Load, 'Removed actions must not prevent the next load');
    Loader.Unload;
    CheckCounts;
  finally
    if Assigned(LStart) then
      LStart.SetEvent;
    // Owners and synchronization objects outlive every worker, even on assertion failure.
    for I := 0 to High(LWorkers) do
      if Assigned(LWorkers[I]) then
      begin
        LWorkers[I].WaitFor;
        LWorkers[I].Free;
      end;
    for I := 0 to High(LProbes) do
      if Assigned(LProbes[I]) then
      begin
        UnRegister_SSLLoaderAction(LProbes[I].Action);
        LProbes[I].Free;
      end;
    LDone.Free;
    LStart.Free;
  end;
end;

procedure TLoaderCallbacksFixture.CB_ConcurrentMutation(const ARemove: Integer);
var
  LProbe: TActionRegistrationProbe;
  LMutation, LUnload: TThread;
  LMutationDone, LUnloadStarted, LUnloadDone: TEvent;
  LMutationError, LUnloadError: string;
begin
  LProbe := TActionRegistrationProbe.Create;
  LMutation := nil;
  LUnload := nil;
  LMutationDone := TEvent.Create(nil, True, False, '');
  LUnloadStarted := TEvent.Create(nil, True, False, '');
  LUnloadDone := TEvent.Create(nil, True, False, '');
  LProbe.Entered := TEvent.Create(nil, True, False, '');
  LProbe.ReleaseGate := TEvent.Create(nil, True, False, '');
  try
    Loader.ConfigFile := FValidConfigFile;
    Assert.IsTrue(Loader.Load, 'Concurrent mutation tests require a ready runtime');
    if ARemove <> 0 then
    begin
      // Set up the registered action without blocking the test thread.
      LProbe.ReleaseGate.SetEvent;
      Register_SSLLoaderAction(LProbe.Action);
      LProbe.ReleaseGate.ResetEvent;
      LProbe.Entered.ResetEvent;
    end;
    LMutation := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          try
            if ARemove <> 0 then
              UnRegister_SSLLoaderAction(LProbe.Action)
            else
              Register_SSLLoaderAction(LProbe.Action);
          except
            on E: Exception do
              LMutationError := E.ClassName + ': ' + E.Message;
          end;
        finally
          LMutationDone.SetEvent;
        end;
      end);
    LMutation.FreeOnTerminate := False;
    LMutation.Start;
    Assert.IsTrue(LProbe.Entered.WaitFor(10000) = wrSignaled,
      'The immediate action must start before the competing unload');
    LUnload := TThread.CreateAnonymousThread(
      procedure
      begin
        LUnloadStarted.SetEvent;
        try
          try
            Loader.Unload;
          except
            on E: Exception do
              LUnloadError := E.ClassName + ': ' + E.Message;
          end;
        finally
          LUnloadDone.SetEvent;
        end;
      end);
    LUnload.FreeOnTerminate := False;
    LUnload.Start;
    Assert.IsTrue(LUnloadStarted.WaitFor(10000) = wrSignaled, 'The competing unload thread must start');
    Assert.IsTrue(LUnloadDone.WaitFor(100) = wrTimeout,
      'Concurrent unload must wait until the immediate callback returns');
    Assert.IsTrue(Loader.IsLoaded, 'Native readiness must remain visible during the immediate action');
    LProbe.ReleaseGate.SetEvent;
    Assert.IsTrue(LMutationDone.WaitFor(10000) = wrSignaled, 'The immediate action must finish after gate release');
    Assert.IsTrue(LUnloadDone.WaitFor(10000) = wrSignaled, 'Concurrent unload must finish after action completion');
    Assert.AreEqual('', LMutationError, 'Immediate mutation must not race native library release');
    Assert.AreEqual('', LUnloadError, 'The competing unload must complete successfully');
    Assert.AreEqual(1, LProbe.LoadCount, 'Concurrent unload must not duplicate initialization');
    Assert.AreEqual(1, LProbe.UnloadCount, 'Removal and unload must clean up the action exactly once');
    Assert.IsTrue(Loader.State = lsNotLoaded, 'The competing unload must leave the loader inactive');
  finally
    LProbe.ReleaseGate.SetEvent;
    if Assigned(LMutation) then
    begin
      LMutation.WaitFor;
      LMutation.Free;
    end;
    if Assigned(LUnload) then
    begin
      LUnload.WaitFor;
      LUnload.Free;
    end;
    UnRegister_SSLLoaderAction(LProbe.Action);
    LProbe.ReleaseGate.Free;
    LProbe.Entered.Free;
    LUnloadDone.Free;
    LUnloadStarted.Free;
    LMutationDone.Free;
    LProbe.Free;
  end;
end;

procedure TLoaderCallbacksFixture.State_RecursiveFailure;
begin
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverA.RecursivePhase := 1;
  TTestCallbackObserverA.RecursiveOperation := 0;
  TTestCallbackObserverA.PropagateRecursive := True;
  Loader.ConfigFile := FValidConfigFile;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, ETaurusTLSLoaderError);
  Assert.IsTrue(TTestCallbackObserverA.RecursiveRejected);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.Load);
  Assert.AreEqual(0, TTestCallbackLog.Count, 'Failed action did not complete');
  Loader.Unload;
  TTestCallbackObserverA.RecursivePhase := 0;
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(Loader.State = lsLoadedReady);
  Loader.Unload;
end;

procedure TLoaderCallbacksFixture.State_ReadDuringLoad;
begin
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverA.QueryAction := osaLoad;
  TTestCallbackObserverA.QueryDone := TEvent.Create(nil, True, False, '');
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(TTestCallbackObserverA.QueryCompleted,
    'Readiness queries must finish while the load callback is paused');
  TTestCallbackObserverA.QueryThread.WaitFor;
  Assert.AreEqual('', TTestCallbackObserverA.QueryError, 'Readiness query worker failed');
  Assert.IsTrue(TTestCallbackObserverA.QueryState = lsNotLoaded);
  Assert.IsFalse(TTestCallbackObserverA.QueryLoaded);
  Assert.IsTrue(Loader.State = lsLoadedReady);
end;

procedure TLoaderCallbacksFixture.State_ReadDuringUnload;
begin
  TTestCallbackObserverA.Active := True;
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  TTestCallbackObserverA.QueryAction := osaUnload;
  TTestCallbackObserverA.QueryDone := TEvent.Create(nil, True, False, '');
  Loader.Unload;
  Assert.IsTrue(TTestCallbackObserverA.QueryCompleted,
    'Readiness queries must finish while the unload callback is paused');
  TTestCallbackObserverA.QueryThread.WaitFor;
  Assert.AreEqual('', TTestCallbackObserverA.QueryError, 'Readiness query worker failed');
  Assert.IsTrue(TTestCallbackObserverA.QueryState = lsNotLoaded);
  Assert.IsFalse(TTestCallbackObserverA.QueryLoaded);
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsFalse(Loader.IsLoaded);
end;

procedure TLoaderCallbacksFixture.Life_UnloadActionFailure;
begin
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverA.VerifyHandlesLive := True;
  TTestCallbackObserverB.Active := True;
  TTestCallbackObserverB.ThrowOnUnload := True;
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  Loader.Unload;
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsFalse(Loader.IsLoaded);
  Assert.AreEqual(4, TTestCallbackLog.Count);
  Assert.AreEqual('B:Unload', TTestCallbackLog[2]);
  Assert.AreEqual('A:Unload:Live', TTestCallbackLog[3],
    'Earlier actions still clean up with routines callable');
  {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound);
  {$ENDIF}
  TTestCallbackObserverB.ThrowOnUnload := False;
  Assert.IsTrue(Loader.Load);
  Loader.Unload;
end;

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
procedure TLoaderCallbacksFixture.Life_UnloaderFailure(const ASecondFailure: Integer);
begin
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  GTestCleanupFaultActive := True;
  GTestSecondCleanupFaultActive := ASecondFailure <> 0;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Unload;
    end, ELoaderHeaderCleanupError, 'Primary header cleanup failure');
  Assert.AreEqual(1, GTestCleanupTailCount, 'Remaining resetters must still execute');
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound, 'Header reset must finish despite errors');
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsFalse(Loader.Load, 'Cleanup failure must not leave the loader ready');
  GTestCleanupFaultActive := False;
  GTestSecondCleanupFaultActive := False;
  Loader.Unload;
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.IsTrue(Loader.Load, 'Cleanup exceptions must not retain the lifecycle lock');
end;

procedure TLoaderCallbacksFixture.Life_PreserveLoadError;
begin
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  TTestCallbackObserverB.ThrowOnLoad := True;
  GTestSymbolInjectorActive := True;
  GTestCleanupFaultActive := True;
  Loader.ConfigFile := FValidConfigFile;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Load;
    end, ELoaderObserverError, 'Simulated action failure in Observer B');
  Assert.AreEqual(1, GTestCleanupTailCount);
  Assert.IsTrue(@OpenSSL_version_num = @ErrUnBound);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsTrue(Loader.FailedToLoad.IndexOf('Fake_Diagnostic_Symbol') >= 0,
    'Failure cleanup must preserve binding diagnostics');
  Assert.AreEqual(2, TTestCallbackLog.Count);
  Assert.AreEqual('A:Unload', TTestCallbackLog[1]);
  Assert.IsFalse(Loader.Load);
  GTestCleanupFaultActive := False;
  GTestSymbolInjectorActive := False;
  TTestCallbackObserverB.ThrowOnLoad := False;
  Loader.Unload;
  Assert.AreEqual(0, Loader.FailedToLoad.Count);
  Assert.IsTrue(Loader.Load);
end;
{$ENDIF}

procedure TLoaderCallbacksFixture.Info_Passive;
begin
  Loader.ConfigFile := FValidConfigFile;
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  TTestRuntimeObserver.Active := True;
  Assert.IsTrue(LoaderMetadataIsEmpty);
  Assert.IsTrue(LoaderMetadataIsEmpty);
  Assert.IsTrue(Loader.State = lsNotLoaded);
  Assert.AreEqual(FValidConfigFile, Loader.ConfigFile);
  Assert.AreEqual(0, TTestCallbackLog.Count);
  Assert.AreEqual(0, TTestRuntimeObserver.LoadCount,
    'Passive queries and failed native initialization must not invoke runtime actions');
end;

// Keep compatibility-wrapper coverage while callers migrate to the loader.
{$I TaurusTLSSymbolDeprecatedOff.inc}
{$IFDEF FPC}{$WARN 5044 OFF}{$ENDIF}
procedure TLoaderCallbacksFixture.Info_NativeValues;
begin
  Loader.ConfigFile := FValidConfigFile;
  TTestCallbackObserverA.Active := True;
  TTestCallbackObserverB.Active := True;
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(TTestCallbackObserverA.MetadataEmptyOnLoad);
  Assert.AreEqual(UTF8ToString(OpenSSL_version(OPENSSL_VERSION_CONST)), Loader.Version);
  Assert.AreEqual(ExtractFileDir(Loader.ConfigFile), Loader.ConfigDirectory);
  Assert.AreEqual(UTF8ToString(OPENSSL_info(OPENSSL_INFO_MODULES_DIR)), Loader.ModulesDirectory);
  if OpenSSL_version_num() >= $40000000 then
    Assert.AreEqual('', Loader.EnginesDirectory)
  else
    Assert.AreEqual(UTF8ToString(OPENSSL_info(OPENSSL_INFO_ENGINES_DIR)), Loader.EnginesDirectory);
  Assert.AreEqual(Loader.Version, OpenSSLVersion);
  Assert.AreEqual(Loader.ConfigDirectory, OpenSSLDir);
  Assert.AreEqual(Loader.ModulesDirectory, OpenSSLModulesDir);
  Assert.AreEqual(Loader.EnginesDirectory, OpenSSLEnginesDir);
  Assert.IsTrue(Loader.Load);
  Assert.AreEqual(2, TTestCallbackLog.Count);
  Loader.Unload;
  Assert.IsTrue(TTestCallbackObserverA.MetadataEmptyOnUnload);
  Assert.IsTrue(LoaderMetadataIsEmpty);

  // A later callback failure must not expose metadata from the previous load.
  TTestCallbackObserverB.ThrowOnLoad := True;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, ELoaderObserverError);
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsTrue(LoaderMetadataIsEmpty);
  Assert.IsTrue(TTestCallbackObserverA.MetadataEmptyOnLoad);
  Assert.IsTrue(TTestCallbackObserverA.MetadataEmptyOnUnload);
end;

procedure TLoaderCallbacksFixture.Info_ConfigDirectory(const AKind: Integer);
var
  LExpectedDirectory: string;
  LUnicodeDirectory: string;
  LConfig: string;
begin
  Assert.IsTrue(SetCurrentDir(FTempDir));
  case AKind of
    0: LConfig := FValidConfigFile;
    1: LConfig := '.' + PathDelim + ExtractFileName(FValidConfigFile);
  else
    LUnicodeDirectory := TPath.Combine(FTempDir, 'Конфигурация_é');
    TDirectory.CreateDirectory(LUnicodeDirectory);
    LConfig := TPath.Combine(LUnicodeDirectory, 'test.cnf');
    TFile.WriteAllText(LConfig, cMinimalValidOpenSSLConfig);
  end;
  Loader.ConfigFile := LConfig;
  Assert.IsTrue(Loader.Load);
  LExpectedDirectory := ExtractFileDir(Loader.ConfigFile);
  Assert.AreEqual(LExpectedDirectory, Loader.ConfigDirectory);
  Assert.IsTrue(SetCurrentDir(FOrigCurrentDir));
  Assert.AreEqual(LExpectedDirectory, Loader.ConfigDirectory);
  Assert.AreEqual(LExpectedDirectory, OpenSSLDir);
end;

procedure TLoaderCallbacksFixture.Runtime_SharedLifecycle;
var
  LContext: TTaurusTLSContext;
  I: Integer;
begin
  Loader.ConfigFile := FValidConfigFile;
  TTestRuntimeObserver.Active := True;
  for I := 1 to 2 do
  begin
    Assert.IsTrue(Loader.Load);
    Assert.AreEqual(I, TTestRuntimeObserver.LoadCount,
      'Each successful loader cycle must invoke the runtime observer once');
    Assert.IsTrue(LoadOpenSSLLibrary);
    LContext := TTaurusTLSContext.Create;
    try
      LContext.UseSystemRootCACertificateStore := False;
      LContext.InitContext(sslCtxClient);
      Assert.IsNotNull(LContext.Context);
      Assert.AreEqual(I, TTestRuntimeObserver.LoadCount,
        'Creating a TLS context must reuse the initialized runtime');
    finally
      LContext.Free;
    end;
    UnLoadOpenSSLLibrary;
    Assert.IsTrue(Loader.State = lsNotLoaded);
    Assert.IsTrue(LoaderMetadataIsEmpty);
    UnLoadOpenSSLLibrary;
  end;
end;

procedure TLoaderCallbacksFixture.Runtime_ActionFailure;
var
  LContext: TTaurusTLSContext;
begin
  Loader.ConfigFile := FValidConfigFile;
  TTestCallbackObserverA.Active := True;
  TTestRuntimeObserver.Active := True;
  TTestRuntimeObserver.ThrowOnLoad := True;
  Assert.WillRaiseWithMessage(
    procedure
    begin
      Loader.Load;
    end, ELoaderObserverError, 'Simulated TLS runtime action failure');
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsTrue(LoaderMetadataIsEmpty);
  Assert.AreEqual(0, TTestCallbackLog.Count, 'Later load actions must not run');
  Assert.AreEqual(1, TTestRuntimeObserver.LoadCount,
    'Failed-state retries must not rerun the action; reset permits one successful load');
  Assert.IsFalse(LoadOpenSSLLibrary);
  Assert.AreEqual(1, TTestRuntimeObserver.LoadCount,
    'Failed-state retries must not rerun the action; reset permits one successful load');
  TTestRuntimeObserver.ThrowOnLoad := False;
  UnLoadOpenSSLLibrary;
  Assert.IsTrue(LoadOpenSSLLibrary);
  Assert.AreEqual(2, TTestRuntimeObserver.LoadCount,
    'Explicit reset must permit a second runtime initialization attempt');
  LContext := TTaurusTLSContext.Create;
  try
    LContext.UseSystemRootCACertificateStore := False;
    LContext.InitContext(sslCtxClient);
    Assert.IsNotNull(LContext.Context);
  finally
    LContext.Free;
  end;
end;

{$I TaurusTLSSymbolDeprecatedOn.inc}

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
procedure TLoaderCallbacksFixture.Info_Unavailable(const AKind: Integer);
begin
  GTestInfoUnavailable := AKind + 1;
  Loader.ConfigFile := FValidConfigFile;
  Assert.IsTrue(Loader.Load);
  Assert.IsNotEmpty(Loader.Version);
  Assert.AreEqual(ExtractFileDir(Loader.ConfigFile), Loader.ConfigDirectory);
  Assert.AreEqual('', Loader.ModulesDirectory);
  Assert.AreEqual('', Loader.EnginesDirectory);
end;

procedure TLoaderCallbacksFixture.Info_Discovery(const AKind: Integer);
var
  LExpectedDirectory, LExpectedFile: string;
begin
  GTestDiscoveryOverride := True;
  Assert.IsTrue(SetCurrentDir(FTempDir));
  LExpectedFile := '';
  LExpectedDirectory := '';
  if AKind <> 0 then
  begin
    TDirectory.CreateDirectory('sub');
    GTestDiscoveryFile := 'sub' + PathDelim + 'test.cnf';
    if AKind = 1 then
      TFile.WriteAllText(GTestDiscoveryFile, cMinimalValidOpenSSLConfig)
    else if AKind = 3 then
      TFile.WriteAllText(GTestDiscoveryFile, cMinimalInvalidOpenSSLConfig)
    else if AKind = 4 then
      GTestDiscoveryFile := 'sub';
  end;
  Loader.ConfigFile := '';
  if AKind in [3, 4] then
  begin
    if AKind = 3 then
      Assert.WillRaise(procedure begin Loader.Load; end, ETaurusTLSConfigFileLoadError)
    else
      Assert.WillRaise(procedure begin Loader.Load; end, ETaurusTLSConfigFilePathError);
    Assert.IsTrue(Loader.State = lsLoadedFailed);
    Assert.AreEqual('', Loader.ConfigFile);
    Assert.AreEqual('', Loader.ConfigDirectory);
    Exit;
  end;
  if AKind = 1 then
  begin
    LExpectedFile := TPath.GetFullPath(GTestDiscoveryFile);
    LExpectedDirectory := ExtractFileDir(LExpectedFile);
  end;
  Assert.IsTrue(Loader.Load);
  Assert.AreEqual(LExpectedFile, Loader.ConfigFile);
  Assert.AreEqual(LExpectedDirectory, Loader.ConfigDirectory);
  Assert.IsTrue(SetCurrentDir(FOrigCurrentDir));
  Assert.AreEqual(LExpectedFile, Loader.ConfigFile, 'Applied config metadata must remain stable');
  Assert.AreEqual(LExpectedDirectory, Loader.ConfigDirectory);
  Loader.Unload;
  Assert.AreEqual('', Loader.ConfigFile, 'Discovery must not replace the configured empty input');
end;

procedure TLoaderCallbacksFixture.Config_NoFallback(const AInvalidDefault: Boolean);
var
  LSelected: string;
begin
  GTestDiscoveryOverride := True;
  GTestDiscoveryCalls := 0;
  if AInvalidDefault then
    GTestDiscoveryFile := FInvalidSyntaxConfigFile
  else
    GTestDiscoveryFile := FValidConfigFile;
  // Point discovery at a real file: neither it nor its contents may influence
  // loading when the application selected a different optional filename.
  LSelected := TPath.Combine(FTempDir, 'optional-missing.cnf');
  Loader.ConfigFile := LSelected;
  GTestTrackInitOptions := True;
  GTestInitOptions := 0;
  try
    Assert.IsTrue(Loader.Load);
    Assert.IsTrue((GTestInitOptions and OPENSSL_INIT_NO_LOAD_CONFIG) <> 0,
      'Native initialization must disable automatic configuration loading');
    Assert.IsTrue((GTestInitOptions and OPENSSL_INIT_LOAD_CONFIG) = 0);
  finally
    GTestTrackInitOptions := False;
  end;
  Assert.AreEqual(0, GTestDiscoveryCalls, 'Explicit input must not query default discovery');
  Assert.AreEqual('', Loader.ConfigFile, 'No file was applied');
  Assert.AreEqual('', Loader.ConfigDirectory);
  Loader.Unload;
  Assert.AreEqual(LSelected, Loader.ConfigFile, 'The configured selection must be retained');
end;

procedure TLoaderCallbacksFixture.Runtime_InitFailure(const AKind: Integer);
var
  LExceptionClass: ExceptClass;
begin
  if AKind = 0 then
  begin
    GTestCryptoInitFailure := True;
    LExceptionClass := ETaurusTLSLoaderError;
  end
  else
  begin
    GTestSSLInitFailure := True;
    LExceptionClass := ETaurusTLSOpenSSLInitFailed;
  end;
  Loader.ConfigFile := FValidConfigFile;
  TTestCallbackObserverA.Active := True;
  TTestRuntimeObserver.Active := True;
  Assert.WillRaise(
    procedure
    begin
      Loader.Load;
    end, LExceptionClass);
  // Failed initialization must remove injected routines through header rollback.
  Assert.IsTrue(@OPENSSL_init_crypto = @ErrUnBound,
    'Rollback must clear the injected crypto initializer');
  Assert.IsTrue(@OPENSSL_init_ssl = @ErrUnBound,
    'Rollback must clear the injected SSL initializer');
  Assert.IsTrue(Loader.State = lsLoadedFailed);
  Assert.IsTrue(LoaderMetadataIsEmpty);
  Assert.AreEqual(0, TTestCallbackLog.Count);
  Assert.AreEqual(0, TTestRuntimeObserver.LoadCount,
    'Passive queries and failed native initialization must not invoke runtime actions');
  GTestSSLInitFailure := False;
  GTestCryptoInitFailure := False;
  Loader.Unload;
  Assert.IsTrue(Loader.Load);
  Assert.IsTrue(@OPENSSL_init_crypto = LoadLibFunction(GTestCryptoLibrary, 'OPENSSL_init_crypto'),
    'Retry must bind the crypto initializer exported by the loaded library');
  Assert.IsFalse(@OPENSSL_init_ssl = @TestSSLInit,
    'Retry must not retain the injected SSL initializer');
  Assert.AreEqual(1, TTestRuntimeObserver.LoadCount,
    'Failed-state retries must not rerun the action; reset permits one successful load');
end;
{$ENDIF}

procedure TLoaderLifecycleFixture.Life_ConcurrentLoad(const AWorkerCount: Integer);
const
  CWaitMilliseconds = 10000;
  CBlockedCheckMilliseconds = 100;
var
  LLoader: IOpenSSLLoader;
  LProbe: TActionRegistrationProbe;
  LAllStarted, LAnyDone, LDone: TEvent;
  LWorkers: TArray<TThread>;
  LResults: TArray<Boolean>;
  LErrors: TArray<string>;
  LStarting, LRemaining: Integer;
  I: Integer;

  function CreateWorker(const AIndex: Integer): TThread;
  begin
    Result := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          try
            if TInterlocked.Decrement(LStarting) = 0 then
              LAllStarted.SetEvent;
            LResults[AIndex] := LLoader.Load;
          except
            on E: Exception do
              LErrors[AIndex] := E.ClassName + ': ' + E.Message;
          end;
        finally
          LAnyDone.SetEvent;
          if TInterlocked.Decrement(LRemaining) = 0 then
            LDone.SetEvent;
        end;
      end);
    Result.FreeOnTerminate := False;
  end;

begin
  Assert.IsTrue(AWorkerCount >= 2, 'At least two Load callers are required');
  LLoader := Loader;
  LLoader.ConfigFile := FValidConfigFile;
  SetLength(LWorkers, AWorkerCount);
  SetLength(LResults, AWorkerCount);
  SetLength(LErrors, AWorkerCount);
  LStarting := AWorkerCount;
  LRemaining := AWorkerCount;
  LAllStarted := nil;
  LAnyDone := nil;
  LDone := nil;
  LProbe := TActionRegistrationProbe.Create;
  try
    LProbe.Entered := TEvent.Create(nil, True, False, '');
    LProbe.ReleaseGate := TEvent.Create(nil, True, False, '');
    LAllStarted := TEvent.Create(nil, True, False, '');
    LAnyDone := TEvent.Create(nil, True, False, '');
    LDone := TEvent.Create(nil, True, False, '');
    Register_SSLLoaderAction(LProbe.Action);

    // Hold the first Load inside initialization before starting its competitors.
    LWorkers[0] := CreateWorker(0);
    LWorkers[0].Start;
    Assert.IsTrue(LProbe.Entered.WaitFor(CWaitMilliseconds) = wrSignaled,
      'The first Load caller must enter its initialization callback');
    for I := 1 to AWorkerCount - 1 do
    begin
      LWorkers[I] := CreateWorker(I);
      LWorkers[I].Start;
    end;
    Assert.IsTrue(LAllStarted.WaitFor(CWaitMilliseconds) = wrSignaled,
      'All competing Load workers must start');
    Assert.IsTrue(LAnyDone.WaitFor(CBlockedCheckMilliseconds) = wrTimeout,
      'No Load caller may return before initialization finishes');

    LProbe.ReleaseGate.SetEvent;
    Assert.IsTrue(LDone.WaitFor(CWaitMilliseconds) = wrSignaled,
      'Load callers must finish after initialization is released');
    for I := 0 to AWorkerCount - 1 do
    begin
      Assert.AreEqual('', LErrors[I], Format('Load worker %d failed', [I]));
      Assert.IsTrue(LResults[I], Format('Load worker %d must succeed', [I]));
    end;
    Assert.IsTrue(LLoader.State = lsLoadedReady);
    Assert.IsTrue(LLoader.IsLoaded);
    Assert.AreEqual(1, LProbe.LoadCount, 'Competing callers must initialize actions once');
    Assert.AreEqual(0, LProbe.UnloadCount, 'Successful Load callers must not trigger cleanup');

    LLoader.Unload;
    Assert.AreEqual(1, LProbe.UnloadCount, 'One global Unload must clean up once');
    Assert.IsTrue(LLoader.State = lsNotLoaded);
    Assert.IsFalse(LLoader.IsLoaded);
  finally
    // Release initialization even if a readiness, timeout or result assertion failed.
    if Assigned(LProbe.ReleaseGate) then
      LProbe.ReleaseGate.SetEvent;
    for I := 0 to High(LWorkers) do
      if Assigned(LWorkers[I]) then
      begin
        LWorkers[I].WaitFor;
        LWorkers[I].Free;
      end;
    UnRegister_SSLLoaderAction(LProbe.Action);
    LDone.Free;
    LAnyDone.Free;
    LAllStarted.Free;
    LProbe.ReleaseGate.Free;
    LProbe.Entered.Free;
    LProbe.Free;
  end;
end;

procedure TLoaderLifecycleFixture.Life_ConcurrentSingleton(const ARegister: Integer);
const
  CWorkerCount = 16;
  CQueryCount = 100;
var
  LStart: TEvent;
  LDone: TEvent;
  LWorkers: TArray<TThread>;
  LResults: TArray<IOpenSSLLoader>;
  LErrors: TArray<string>;
  LRemaining: Integer;
  I: Integer;

  function CreateWorker(const AIndex: Integer): TThread;
  begin
    Result := TThread.CreateAnonymousThread(
      procedure
      var
        LLoader: IOpenSSLLoader;
        J: Integer;
      begin
        try
          try
            if LStart.WaitFor(10000) <> wrSignaled then
              raise ELoaderWorkerError.Create('Singleton worker start timed out');
            for J := 1 to CQueryCount do
            begin
              LLoader := GetOpenSSLLoader;
              if LLoader <> Loader then
                raise ELoaderWorkerError.Create('Concurrent query returned a different loader');
            end;
            LResults[AIndex] := LLoader;
            if ARegister <> 0 then
              Register_SSLLoaderAction(TConcurrentRegistrationObserver.ActionProc);
          except
            on E: Exception do
              LErrors[AIndex] := E.ClassName + ': ' + E.Message;
          end;
        finally
          if TInterlocked.Decrement(LRemaining) = 0 then
            LDone.SetEvent;
        end;
      end);
    Result.FreeOnTerminate := False;
  end;

begin
  SetLength(LWorkers, CWorkerCount);
  SetLength(LResults, CWorkerCount);
  SetLength(LErrors, CWorkerCount);
  LRemaining := CWorkerCount;
  TConcurrentRegistrationObserver.ActionLoadCount := 0;
  TConcurrentRegistrationObserver.ActionUnloadCount := 0;
  TConcurrentRegistrationObserver.Active := ARegister <> 0;
  LStart := TEvent.Create(nil, True, False, '');
  try
    LDone := TEvent.Create(nil, True, False, '');
    try
      for I := 0 to CWorkerCount - 1 do
      begin
        LWorkers[I] := CreateWorker(I);
        LWorkers[I].Start;
      end;
      LStart.SetEvent;
      Assert.IsTrue(LDone.WaitFor(10000) = wrSignaled, 'Concurrent singleton access timed out');
      for I := 0 to CWorkerCount - 1 do
      begin
        Assert.AreEqual('', LErrors[I], 'Singleton worker failed');
        Assert.IsTrue(LResults[I] = Loader);
      end;
      Assert.IsTrue(Loader.State = lsNotLoaded, 'Queries and registration must not load OpenSSL');
      Assert.AreEqual(0, TConcurrentRegistrationObserver.ActionLoadCount);

      if ARegister <> 0 then
      begin
        Loader.ConfigFile := FValidConfigFile;
        Assert.IsTrue(Loader.Load);
        Assert.AreEqual(CWorkerCount, TConcurrentRegistrationObserver.ActionLoadCount);
        Assert.IsTrue(Loader.Load);
        Assert.AreEqual(CWorkerCount, TConcurrentRegistrationObserver.ActionLoadCount);
        Loader.Unload;
        Assert.AreEqual(CWorkerCount, TConcurrentRegistrationObserver.ActionUnloadCount);
      end;
    finally
      LStart.SetEvent;
      for I := 0 to High(LWorkers) do
        if Assigned(LWorkers[I]) then
        begin
          LWorkers[I].WaitFor;
          LWorkers[I].Free;
        end;
      LDone.Free;
    end;
  finally
    LStart.Free;
    // Each worker owns one registration. Remove them after all workers finish.
    // A worker that failed before registering leaves nothing to remove.
    TConcurrentRegistrationObserver.Active := False;
    if ARegister <> 0 then
      for I := 1 to CWorkerCount do
        UnRegister_SSLLoaderAction(TConcurrentRegistrationObserver.ActionProc);
  end;
end;


initialization
  GLoaderTestLock := TObject.Create;
  TDUnitX.RegisterTestFixture(TLoaderComponentFixture);
  TDUnitX.RegisterTestFixture(TLoaderConfigFixture);
  TDUnitX.RegisterTestFixture(TLoaderLifecycleFixture);
  TDUnitX.RegisterTestFixture(TLoaderCallbacksFixture);
  TTestCallbackLog := TStringList.Create;
  // Observe the runtime load phase before the later test action callbacks.
  Register_SSLLoaderAction(TTestRuntimeObserver.ActionProc);
  Register_SSLLoaderAction(TTestCallbackObserverA.ActionProc);
  Register_SSLLoaderAction(TTestCallbackObserverB.ActionProc);
{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  Register_SSLLoader(TestSymbolInjectorLoadProc, 'LibCrypto');
  Register_SSLLoader(TestRuntimeBindings, 'LibCrypto');
  Register_SSLLoader(TestSSLBindings, 'LibSSL');
  Register_SSLUnloader(TestCleanupTail);
  Register_SSLUnloader(TestSecondCleanupFault);
  Register_SSLUnloader(TestCleanupFault);
{$ENDIF}

finalization
  FreeAndNil(TTestCallbackLog);
  FreeAndNil(GLoaderTestLock);

end.
