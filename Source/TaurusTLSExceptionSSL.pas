unit TaurusTLSExceptionSSL;

interface
uses
  IdCTypes,
  TaurusTLSExceptionHandlers,
  TaurusTLSHeaders_types;

type
  /// <summary>
  ///   Anscestor of exceptions that are raised when a LibSSL function fails.
  /// </summary>
  ETaurusTLSAPISSLError = class(ETaurusTLSError)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    FErrorCode : TIdC_INT;
    FRetCode : TIdC_INT;
  public
    /// <summary>
    ///   Raises an instance of the class.
    /// </summary>
    /// <param name="ASSL">
    ///   The OpenSSL SSL Object where the failure occurred.
    /// </param>
    /// <param name="ARetCode">
    ///   The return code for the failure.
    /// </param>
    /// <param name="AMsg">
    ///   The error message to display.
    /// </param>
    class procedure RaiseException(ASSL: PSSL; const ARetCode : TIdC_INT; const AMsg : String = '');
    /// <summary>
    ///   Raises the exception class.
    /// </summary>
    /// <param name="AErrCode">
    ///   The error code for the failure.
    /// </param>
    /// <param name="ARetCode">
    ///   The return code for the failure.
    /// </param>
    /// <param name="AMsg">
    ///   The message to display.
    /// </param>
    class procedure RaiseExceptionCode(const AErrCode : TIdC_ULONG; ARetCode : TIdC_INT; const AMsg : String = '');
    /// <summary>
    ///   Error Code returned by the failure.
    /// </summary>
    property ErrorCode : TIdC_INT read FErrorCode;
    /// <summary>
    ///   The return code returned by the failure.
    /// </summary>
    property RetCode : TIdC_INT read FRetCode;
  end;


implementation
uses
  IdResourceStringsProtocols,
  IdStack,
    TaurusTLSExceptionCrypto, TaurusTLSHeaders_err, TaurusTLSHeaders_ssl,
     TaurusTLS_ResourceStrings;

{ ETaurusTLSAPISSLError }

class procedure ETaurusTLSAPISSLError.RaiseException(ASSL: PSSL; const ARetCode: TIdC_INT;
  const AMsg: String);
    {$IFDEF USE_NORETURN}noreturn;{$ENDIF}
begin
  RaiseExceptionCode(SSL_get_error(ASSL, ARetCode), ARetCode, AMsg);
end;

class procedure ETaurusTLSAPISSLError.RaiseExceptionCode(const AErrCode : TIdC_ULONG; ARetCode: TIdC_INT;
  const AMsg: String);
    {$IFDEF USE_NORETURN}noreturn;{$ENDIF}
var
  LErrQueue : TIdC_ULONG;
  LException : ETaurusTLSAPISSLError;  //PALOFF - Created and freed objects
  {$IFNDEF USE_INLINE_VAR}
  LErrStr : String;
  {$ENDIF}
begin
  {$IFDEF USE_INLINE_VAR}
  var LErrStr : String;
  {$ENDIF}
  if AMsg <> '' then begin
    LErrStr := AMsg + sLineBreak;
  end else begin
    LErrStr := '';
  end;
  case AErrCode of
    SSL_ERROR_SYSCALL :
    begin
      LErrQueue := ERR_get_error;
      if LErrQueue <> 0 then begin
        ETaurusTLSUnderlyingCryptoError.RaiseExceptionCode(LErrQueue, AMsg);
      end;
      if ARetCode = 0 then begin
        LException := Create(LErrStr + RSSSLEOFViolation);
        LException.FErrorCode := AErrCode;
        LException.FRetCode := ARetCode;
        raise LException;
      end;
      {Note that if LErrQueue returns 0 and ARetCode = -1, there probably
      is an error in the underlying socket so you should raise a socket error}
      if ARetCode = -1 then begin
        // TODO: catch the socket exception and re-raise it as the InnerException
        // for an ETaurusTLSAPISSLError exception...
        GStack.RaiseLastSocketError;
      end;
    end;
    SSL_ERROR_SSL : begin
      ETaurusTLSUnderlyingCryptoError.RaiseException(AMsg);
    end
  end;
  // everything else...
  LException := Create(LErrStr + GetErrorMessage(AErrCode));
  LException.FErrorCode := AErrCode;
  LException.FRetCode := ARetCode;
  raise LException;
end;


end.
