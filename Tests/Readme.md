# TaurusTLS tests

The Delphi DUnitX projects cover loader lifecycle, cryptographic helpers,
IOHandler initialization and real loopback TLS transfers. Test runs have been
performed on Windows32, Windows64, Linux64 and macOS64. This does not imply
that every target, compiler version or OpenSSL distribution has been validated.

## Build prerequisites

- Delphi with the SDK/toolchain for the selected target. The sources use Delphi
  namespaces and System.IOUtils; project files contain target-specific settings.
- A source version of [DUnitX](https://github.com/VSoftTechnologies/DUnitX)
  2.0 or later (the tests use NamedTestCase, which older versions lack).
  DUnitX is an external dependency, not a TaurusTLS submodule. Obtain a separate
  source checkout and configure its Source directory through the DUNITX path
  macro used by the test project (or the compiler search path).
- [Indy](https://github.com/IndySockets/Indy) and the matching TaurusTLS sources.
- OpenSSL 3.x or 4.x matching the executable architecture and linking model.
  Dynamic builds need matching libcrypto/libssl installations; linked targets
  need compatible archives and linker search paths.
- Optional Windows [FastMM5](https://github.com/pleriche/FastMM5) sources and,
  for detailed diagnostics, the matching debug-support DLL.

See the [migration guide](../Migration_to_1_1.md) for initialization,
configuration, providers and deployment. These Delphi tests are distinct from
[the Lazarus menu regression program](Lazarus/README.md).

## Projects and build settings

Open `TaurusTLS.UT.dproj` in RAD Studio and select the platform and configuration.
Configure the RAD Studio environment variables used by the unit search path.
The examples assume a dependency directory at `C:\deps`.

| Project macro | Example value |
| --- | --- |
| `$(INDY)` | `C:\deps\Indy\Lib\Core;C:\deps\Indy\Lib\Protocols;C:\deps\Indy\Lib\System` |
| `$(DUNITX)` | `C:\deps\DUnitX\v2.0.1\Source` |
| `$(FASTMM5)` | `C:\deps\FastMM5` |

If the IDE already provides compatible Indy units, a separate Indy checkout
is optional. Point `$(DUNITX)` at the intended source version and check that
older units do not take precedence. Set `$(FASTMM5)` for Windows configurations
that enable FastMM5.

Rebuild after changes to compiler defines or linking mode so the tests and
library units use the same configuration. The project uses UNITTEST for test-only
loader reset/hooks; do not enable this define in production builds.

`TaurusTLS.UT.dpr` contains the ordinary suite, including the IOHandler loopback
integration fixtures. Those fixtures need IPv4 loopback sockets and a writable
temporary directory. Their certificate assets are embedded in the test sources.

Provider activation tests run separately, one scenario per process, using
`TaurusTLS.UT.Providers`. Follow its [runner instructions](TaurusTLS.UT.Providers.md)
for supported scenarios, configuration, modules and FIPS prerequisites. The
ordinary suite passing does not establish provider installation or FIPS approval.

The repository also contains focused lifecycle/isolation programs such as
`TaurusTLS.Loader.Shutdown.dpr` and `TaurusTLS.FIPS.Isolation.dpr`. They are not
additional fixtures automatically run by the ordinary executable.

### Migration validation

On 2026-12-15 the ordinary suite passed with DUnitX 2.0.1 and Delphi 37.0.
These counts record the migration baseline and will change as coverage evolves.

| Debug target | Passed / executed |
| --- | ---: |
| Win32 | 738 / 738 |
| Win64 | 738 / 738 |
| Linux64 | 723 / 723 |
| macOS64 | 671 / 671 |

## Running the ordinary suite

The ordinary, provider and framework test console runners set
`TDUnitX.Options.MaxDegreeOfParallelism := 1` after parsing the command line,
overriding `--mdop`. Windows and Linux fixtures load and unload the shared
OpenSSL libraries in dynamic builds. Tests can also change process-wide
loader state in statically linked builds.

Run from the IDE or invoke the newly built executable. For example, from `Tests`:

```powershell
.\Win64\Debug\TaurusTLS.UT.exe -osp:".\test-assets\openssl-x64" --exitbehavior:Continue
.\Win64\Debug\TaurusTLS.UT.exe -osp:".\test-assets\openssl-x64" -oscp:".\test-assets\openssl.cnf" -i:Loader --exitbehavior:Continue
```

Replace example paths with a real installation. A directory name ending in
`.zip` in a local setup must still name an accessible directory, not an archive
that the loader extracts. Match the executable architecture. On Linux run the
compiled executable with the same loader options; on macOS deploy the linked
application and required runtime configuration/trust assets.

DUnitX options control filtering, console output, XML output and exit behavior.
The ordinary runner installs an NUnit XML logger. Inspect the reported failures,
errors and leak results; do not use process exit status as the only diagnostic,
since its outer exception handler prints unexpected exceptions without assigning
an explicit failure exit code. TestInsight builds use a separate runner path.

### Filtering and XML reports

In DUnitX 2.x, use complete dot-separated name segments with `--run`.
Method categories supplement fixture categories. For example,
`--include:Integration.Rejection` also selects mixed-version negotiation cases.
Use a distinct `--xmlfile` for each invocation in scripts and check the selected
case names and counts in the XML. These filters apply to the ordinary runner.
The provider runner uses `-scenario` instead.

```powershell
.\Win64\Debug\TaurusTLS.UT.exe -osp:".\test-assets\openssl-x64" --run:TaurusTLS.IT.IOHandlers.TIOVerifyError --xmlfile:verify.xml --exitbehavior:Continue
.\Win64\Debug\TaurusTLS.UT.exe -osp:".\test-assets\openssl-x64" --include:Integration.Rejection --xmlfile:rejection.xml --exitbehavior:Continue
```

### Ordinary-suite configuration options

| Option | Meaning |
| --- | --- |
| `--opensslpath:value` / `-osp:value` | Dynamic library search directory; startup default comes from OPENSSL_PATH |
| `--openssl-config-path:value` / `-oscp:value` | Configuration filename; startup default comes from OPENSSL_CONF |

The `TOsslBaseFixture` class constructor reads the environment defaults and
registers both options before command-line parsing. Command-line values override
the defaults. `SetupFromCmd` applies the resulting settings to the unloaded
loader. The fixture calls `Load` separately.

Provider scenario and module-path switches belong to the separate provider
runner. Dynamic suffix selection follows the loader defaults unless a fixture
sets it explicitly. Static and startup-linked builds ignore the runtime library
directory.

Missing optional explicit configuration files are skipped without falling back
to another file. Existing invalid files fail. Use the provider runner for scenarios
that require a specifically validated provider configuration.

## Fixture development and ownership

`TOsslBaseFixture` supplies Loader, SetupFromCmd, Load, Unload, CheckLoaded and
ResetRuntime. It does **not** automatically load OpenSSL for each fixture. Use it
for tests that control loading, failure/reset or configuration themselves.

`TOsslAutoloadFixture` loads once in SetupFixture and resets/unloads in
TearDownFixture. Most tests needing a ready runtime should derive from this class.
Override its virtual fixture methods with the corresponding DUnitX attributes,
call inherited SetupFixture first, and inherited TearDownFixture last. Release
all native consumers and stop worker threads before inherited teardown. Tests
share one process-wide loader and must execute serially.

A False automatic Load result becomes EOsslBaseFixture; exceptions raised by
Load propagate with their original types. Setup failure attempts cleanup, and the
autoload fixture destructor provides fallback cleanup if fixture teardown was
skipped. Individual tests still own and release their own native resources.

Include new units in the test project and register fixtures explicitly:

```pascal
initialization
  TDUnitX.RegisterTestFixture(TMyFixture);
end.
```

Use existing readable helpers and meaningful failure/ownership assertions.
Tests that mutate global loader state must restore it at their owning boundary;
registration callbacks must be removed before their owners are destroyed.

### Parameterized tests in DUnitX 2.x

Use `NamedTestCase` for an explicit case name and `TestCase` for a name
generated from the input values.

```pascal
[NamedTestCase('VerifiedControl', '0')]
[TestCase('1')]
procedure CloneSessionPolicy(ACertificate: Integer);
```

In the two-string form of `TestCase`, the second argument is the separator.
The legacy spelling `[TestCase('VerifiedControl', '0')]` can cause a runtime
error. Other legacy inputs can silently supply incorrect test data.
Replace legacy `AutoNameTestCase` attributes with `TestCase` and check the
generated names in filtered runs and XML reports.

## Windows memory diagnostics

`TaurusTLSUTCompilerDefines.inc` controls optional FastMM5 integration:

- USE_FASTMM5 selects FastMM5 on Windows.
- MEMLEAK_CHECK enables the DUnitX per-test FastMM5 monitor and implies USE_FASTMM5.
- MEMLEAK_DETAILS enables detailed diagnostic support and implies USE_FASTMM5.
- Non-Windows builds disable USE_FASTMM5 in this include.

Define the required symbols in the project compiler settings and supply matching
sources/DLLs. Keep FastMM5 first in the program uses list, as the entry point does.
The fixture class constructor warms process-wide resource caches before test
snapshots. Retained caches and asynchronous teardown still require ownership
analysis; a functional pass does not prove the absence of invalid memory access.

### Per-test checks and IOHandler suppressions

DUnitX 2.0.1 measures net heap growth across setup, test execution and
teardown, adjusting for allocations measured during runner and logger activity.
FastMM measures the process-wide heap, so worker activity can overlap these
measurements even when fixtures run serially.

The loopback fixtures `TIOHandshake`, `TIOTransfer`, `TIORejection`,
`TIOStartTLS` and `TIOVerifyError` use `[IgnoreMemoryLeaks]` pending investigation
of intermittent DUnitX reports. The tests and assertions still run. The
attribute suppresses DUnitX per-test leak checks for these fixtures only.
FastMM shutdown reporting remains independent. A clean shutdown does not
establish when individual allocations were released.

### FastMM options and snapshots

When the FastMM helper is active, its registered options include:

| Option | Meaning |
| --- | --- |
| `--fastmmdebugdll:value` / `-fmd:value` | Full Debug Mode support DLL. Use `FastMM_FullDebugMode.dll` for Win32 and `FastMM_FullDebugMode64.dll` for Win64. |
| `--fme:value` / `-fastmmlogenable:value` | Enable or disable FastMM debug mode. Defaults to on in `MEMLEAK_DETAILS` builds. Override with this option or `FASTMM_LOG_ENABLE`. |
| `--fastmmlogname:value` / `-fml:value` | FastMM event log filename, including shutdown leak reports. |
| `--fastmm-snapshots:value` / `-fms:value` | Write allocation snapshots to a separate file. Requires `MEMLEAK_CHECK` and enables FastMM debug mode. |

The console runner applies FastMM settings after parsing the command line.
`FASTMM_DEBUG_DLL` and `FASTMM_LOG_NAME` supply defaults for the DLL and shutdown
log paths. Set `FASTMM_LOG_ENABLE` to `true` or `1` to enable debug mode, or
`false` to disable it. The runner also accepts the former `FASTMM_LOG_ENABLEL`
spelling when the corrected variable is unset. Command-line options override
the environment defaults. Shutdown event logging is independent of debug mode
and of DUnitX's per-test check.

For a focused Win64 run, substitute paths for your OpenSSL installation and
FastMM debug DLL:

```powershell
.\Win64\Debug\TaurusTLS.UT.exe -osp:".\test-assets\openssl-x64" --run:TaurusTLS.IT.IOHandlers.TIOStartTLS.UnreadPlaintext -fmd:".\test-assets\FastMM_FullDebugMode64.dll" -fms:".\fastmm-snapshots.csv" -fml:".\fastmm-shutdown.log" --exitbehavior:Continue
```

Snapshot mode records live allocation numbers, requested sizes, allocating
thread IDs and available raw stack addresses after setup, test and teardown,
plus a follow-up after the run. Test numbers follow execution order. Compare
allocation numbers within one process. A snapshot marked `complete=FALSE` may
omit blocks. FastMM can count pending frees as live until it processes them.

Snapshot mode keeps independent allocation counters for each monitor instance.
Only the phase monitor writes per-test snapshots. Repeated samples from the
whole-test monitor produce no extra snapshot records.

The post-teardown section compares the raw whole-test heap delta with the
sum of the setup, test and teardown deltas. Allocations and frees between
phases can make these numbers differ. Neither number is the final DUnitX
leak calculation, which also accounts for runner activity. An allocation
still live at teardown may be freed before shutdown.

## Design references

- [Documentation index](../Doc/README.md)
- [IOHandler initialization](../Doc/Design/IOHandlers/IOHandler_init_HLD.md)
- [Loader design](../Doc/Design/Loader/Loader_paths_HLD.md)
- [Provider design](../Doc/Design/Providers/openssl_providers_HLD.md)
