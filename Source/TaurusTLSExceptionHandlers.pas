{******************************************************************************}
{*  TaurusTLS                                                                 *}
{*           https://github.com/JPeterMugaas/TaurusTLS                        *}
{*                                                                            *}
{*  Copyright (c) 2024 TaurusTLS Developers, All Rights Reserved              *}
{*                                                                            *}
{* Portions of this software are Copyright (c) 1993 – 2018,                   *}
{* Chad Z. Hower (Kudzu) and the Indy Pit Crew – http://www.IndyProject.org/  *}
{******************************************************************************}
{$I TaurusTLSCompilerDefines.inc}

/// <summary>
///   Exception classes for TaurusTLS.
/// </summary>
unit TaurusTLSExceptionHandlers;

interface

uses
  Classes, SysUtils, IdException, IdCTypes, TaurusTLSHeaders_types,
  TaurusTLS_Utils;

type
//moved from IdSSLTaurusTLS so we can use these classes in other places

  /// <summary>
  ///   Anscestor for all exceptions that are raised in TaurusTLS.
  /// </summary>
  ETaurusTLSError               = class(EIdException)
  public
    /// <summary>
    ///   Raises the exception class.
    /// </summary>
    /// <param name="AMsg">
    ///   The error message to display.
    /// </param>
    class procedure RaiseWithMessage(const AMsg : String);
  end;


  /// <summary>
  ///   Raised on OpenSSL Libray loading errors.
  /// </summary>
  ETaurusTLSLoaderError = class(ETaurusTLSError);

  /// <summary>
  /// Raised if the OpenSSL library failed to load.
  /// </summary>
  ETaurusTLSCouldNotLoadSSLLibrary = class(ETaurusTLSLoaderError);

  /// <summary>
  ///   Raised when an operation requires OpenSSL but the shared loader is not ready.
  /// </summary>
  /// <remarks>
  ///   In dynamic builds, this includes calls to unbound OpenSSL routines before
  ///   loading or after unloading the shared libraries. In static builds, the
  ///   exception indicates that the loader lifecycle has not been initialized.
  /// </remarks>
  ETaurusTLSLibraryNotLoaded = class(ETaurusTLSLoaderError)
    /// <summary>
    ///   Creates the exception with the readiness message for the linking model.
    /// </summary>
    constructor Create; reintroduce;
  end;

  /// <summary>
  ///   Raised when a function failed to load and an attempt to call the
  ///   function is made.
  /// </summary>
  ETaurusTLSAPIFunctionNotPresent = class(ETaurusTLSError)
  public
    /// <summary>
    ///   Raises the ETaurusTLSAPIFunctionNotPresent exception.
    /// </summary>
    /// <param name="functionName">
    ///   The name of the function that was called.
    /// </param>
    class procedure RaiseException(const functionName: string);
  end;
  /// <summary>
  ///   raised if the OPENSSL_init_ssl libSSL API call failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/master/man3/OPENSSL_init_ssl/">
  ///   OPENSSL_init_ssl
  /// </seealso>
  ETaurusTLSOpenSSLInitFailed = class(ETaurusTLSError);

implementation

uses IdGlobal, IdStack, IdResourceStringsProtocols,
//   , TaurusTLSHeaders_ssl,
   TaurusTLS_ResourceStrings;



{ ETaurusTLSAPIFunctionNotPresent }

class procedure ETaurusTLSAPIFunctionNotPresent.RaiseException(const functionName: string);
begin
  raise ETaurusTLSAPIFunctionNotPresent.CreateFmt(ROSSLAPIFunctionNotPresent,[functionName]);
end;

{ ETaurusTLSError }

class procedure ETaurusTLSError.RaiseWithMessage(const AMsg: String);
{$IFDEF USE_NORETURN}noreturn;{$ENDIF}
begin
  raise Create(AMsg);
end;

{ ETaurusTLSLibraryNotLoaded }

constructor ETaurusTLSLibraryNotLoaded.Create;
begin
  inherited Create(RSOSSLLibNotLoaded);
end;

end.

