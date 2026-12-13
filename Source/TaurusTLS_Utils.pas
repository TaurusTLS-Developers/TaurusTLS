{ ****************************************************************************** }
{ *  TaurusTLS                                                                 * }
{ *           https://github.com/JPeterMugaas/TaurusTLS                        * }
{ *                                                                            * }
{ *  Copyright (c) 2024 TaurusTLS Developers, All Rights Reserved              * }
{ *                                                                            * }
{ * Portions of this software are Copyright (c) 1993 – 2018,                   * }
{ * Chad Z. Hower (Kudzu) and the Indy Pit Crew – http://www.IndyProject.org/  * }
{ ****************************************************************************** }
{$I TaurusTLSCompilerDefines.inc}

/// <summary>
/// Various utility functions used in the TaurusTLS library.
/// </summary>
unit TaurusTLS_Utils;


interface

{$I TaurusTLSLinkDefines.inc}

uses
  IdCTypes,
  IdGlobal,
  IdGlobalProtocols,
  TaurusTLSHeaders_asn1,
  TaurusTLSHeaders_evp,
  TaurusTLSHeaders_types,
  TaurusTLSHeaders_x509v3,
  Classes;

{$IFDEF FPC}
/// <summary>Uppercases Unicode text using FPC's Unicode tables, independent of locale.</summary>
/// <remarks>Pass decoded Unicode text. Invalid UTF-16 raises EArgumentException.</remarks>
function UnicodeToUpperInvariant(const AValue: UnicodeString): UnicodeString;
{$ENDIF}

type
  /// <summary>
  /// Message Digest.
  /// </summary>
  TTaurusTLSLEVP_MD = record
    _Length: TIdC_UINT;
    MD: Array [0 .. EVP_MAX_MD_SIZE - 1] of TIdAnsiChar;
  end;

  /// <summary>
  /// Converts an OpenSSL ASN1 String to a hexidecimal representation.
  /// </summary>
  /// <param name="a">
  /// Pointer to the OpenSSL PASN1_STRING to convert.
  /// </param>
  /// <returns>
  /// Hexidecimal representation of the value of the string.
  /// </returns>
  /// <remarks>
  /// The function returns an empty string if the a parameter is nil.
  /// </remarks>
function ASN1_STRING_ToHexStr(a: PASN1_STRING): String; overload; {$IFDEF USE_INLINE} inline; {$ENDIF}
/// <summary>
/// Converts an OpenSSL ASN1 Octet String to a hexidecimal representation.
/// </summary>
/// <param name="a">
/// Pointer to the OpenSSL PASN1_OCTET_STRING to convert.
/// </param>
/// <returns>
/// Hexidecimal representation of the value of the string.
/// </returns>
/// <remarks>
/// The function returns an empty string if the a parameter is nil.
/// </remarks>
function ASN1_STRING_ToHexStr(a: PASN1_OCTET_STRING): String; overload; {$IFDEF USE_INLINE} inline; {$ENDIF}

/// <summary>
/// Converts an OpenSSL ASN1_OBJECT value to a string.
/// </summary>
/// <param name="a">
/// Pointer to the ASN1_OBJECT.
/// </param>
/// <returns>
/// The textual representation of the ASN1_OBJECT's value.
/// </returns>
/// <remarks>
/// May return an empty string if the a parameter is nil.
/// </remarks>
function ASN1_OBJECT_ToStr(a: PASN1_OBJECT): String;
/// <summary>
/// Converts a series of bytes to their hexidecimal representation.
/// </summary>
/// <param name="APtr">
/// Pointer to the bytes to convert.
/// </param>
/// <param name="ALen">
/// number of bytes to convert.
/// </param>
/// <returns>
/// Hexidecimal representation of the bytes.
/// </returns>
/// <remarks>
/// An empty string may be returned if APtr is nil or the ALen parameter is 0.
/// </remarks>
function BytesToHexString(APtr: Pointer; ALen: TIdC_SIZET): String;  overload;  {$IFDEF USE_INLINE} inline; {$ENDIF}
/// <summary>
/// Converts a series of bytes to their hexidecimal representation.
/// </summary>
/// <param name="APtr">
/// Pointer to the bytes to convert.
/// </param>
/// <param name="ALen">
/// number of bytes to convert.
/// </param>
/// <returns>
/// Hexidecimal representation of the bytes.
/// </returns>
/// <remarks>
/// An empty string may be returned if APtr is nil or the ALen parameter is 0.
/// </remarks>
function BytesToHexString(APtr: Pointer; ALen: TIdC_INT): String; overload;  {$IFDEF USE_INLINE} inline; {$ENDIF}
/// <summary>
/// Converts a TTaurusTLSLEVP_MD record to a hexidecimal representation.
/// </summary>
/// <param name="AMD">
/// The TTaurusTLSLEVP_MD to convert.
/// </param>
/// <returns>
/// The hexidecimal representation.
/// </returns>
function MDAsString(const AMD: TTaurusTLSLEVP_MD): String;  {$IFDEF USE_INLINE} inline; {$ENDIF}
/// <summary>
/// Parses an ASN1_TIME into a time stamp.
/// </summary>
/// <param name="a">
/// Pointer to the OpenSSL ASN1_TIME object to parse.
/// </param>
/// <param name="year">
/// Returns the year
/// </param>
/// <param name="month">
/// Returns the month
/// </param>
/// <param name="day">
/// Returns the day of the month.
/// </param>
/// <param name="hour">
/// Returns the Hour of the day.
/// </param>
/// <param name="min">
/// Returns the minute of the hour.
/// </param>
/// <param name="sec">
/// Returns the second of the minute.
/// </param>
/// <param name="tz_hour">
/// Returns the Time Zone offset hour
/// </param>
/// <param name="tz_min">
/// Returns the Time Zone offset minute.
/// </param>
/// <returns>
/// True if parsing was successful or False if failed.
/// </returns>
function ASN1_Time_Decode(const a: PASN1_TIME; out year, month, day, hour, min,
  sec: Word; out tz_hour, tz_min: Integer): Boolean;

/// <summary>
/// Converts a ASN1_TIME to a TDateTime time stamp.
/// </summary>
/// <param name="a">
/// The Pointer to the OpenSSL ASN1_TIME to convert.
/// </param>
/// <returns>
/// The value as a TDateTime.
/// </returns>
/// <remarks>
/// The return value may be 0 if the conversion failed.
/// </remarks>
function ASN1TimeToDateTime(a: PASN1_TIME): TDateTime;

/// <summary>
/// Convert an OpenSSL ASN1_OCTET_STRING to an IP address.
/// </summary>
/// <param name="a">
/// Pointer to the ASN1_OCTET_STRING to convert.
/// </param>
/// <returns>
/// The IP address or an empty string if the a parameter is nil or the value
/// is not a valid IP address.
/// </returns>
function ASN1_ToIPAddress(const a: PASN1_OCTET_STRING): String; {$IFDEF USE_INLINE}inline; {$ENDIF}
/// <summary>
/// Converts an OpenSSL X509_NAME object to a string representation.
/// </summary>
/// <param name="ADirName">
/// Pointer to an OpenSSL X509_NAME object.
/// </param>
/// <returns>
/// The value as a textual representation or an empty string if the ADirName
/// parameter is nil.
/// </returns>
function DirName(const ADirName: PX509_NAME): String;
/// <summary>
/// Converts an OpenSSL GENERAL_NAME object to a string representation.
/// </summary>
/// <param name="AGN">
/// Pointer to an OpenSSL GENERAL_NAME object.
/// </param>
/// <returns>
/// The value as a textual representation or an empty string if the AGN
/// parameter is nil.
/// </returns>
function GeneralNameToStr(const AGN: PGENERAL_NAME): String;

/// <summary>
/// Converts to series ot bytes to a TIdBytes.
/// </summary>
/// <param name="AValue">
/// Pointer to the bytes to convert.
/// </param>
/// <param name="ASize">
/// The number of bytes to convert.
/// </param>
/// <returns>
/// The TIdBytes.
/// </returns>
/// <remarks>
/// The function may not be present if the Indy version is greater than 10.6.
/// </remarks>
function TaurusTLSRawToBytes(const AValue; const ASize: TIdC_SIZET): TIdBytes;
/// <summary>
/// Converts a PIdAnsiChar to a standard Unicode string.
/// </summary>
/// <param name="AStr">
/// Pointer to the string to convert.
/// </param>
function AnsiStringToString(const AStr: PIdAnsiChar): String; {$IFDEF USE_INLINE}inline; {$ENDIF}

/// <summary>
///   Returns a descriptive mssage for a certificate validation error.
/// </summary>
/// <param name="ACertError">
///   The certificae validation error code.
/// </param>
function CertErrorToLongDescr(ACertError: TIdC_LONG): String;

/// <summary>
///   Converts an IDN string into its Unicode representation if Unicode is
///   support.
/// </summary>
/// <param name="AIDNStr">
///   IDN String to convert
/// </param>
/// <returns>
///   The Unicode representation or original string if conversion unavailable or
///   fails.
/// </returns>
/// <remarks>
///   IDN support is only available on Windows. On other platforms, the original
///   string is returned.
/// </remarks>
function IDNStrToUnicode(const AIDNStr : String) : String;

implementation

uses
  {$IFDEF WINDOWS}
  IdIDN,
  {$ENDIF}
  DateUtils,
  TaurusTLS_ResourceStrings, TaurusTLSHeaders_objects,
  TaurusTLSHeaders_x509, TaurusTLSHeaders_x509_vfy,
{$IFDEF FPC}
  Character,
{$ENDIF}
  SysUtils;

{$IFDEF FPC}
function UnicodeToUpperInvariant(const AValue: UnicodeString): UnicodeString;
begin
  Result := TCharacter.ToUpper(AValue);
end;
{$ENDIF}

function IDNStrToUnicode(const AIDNStr : String) : String;
{$IFDEF WINDOWS}
var
  I: Integer;
  LResult: string;
{$ENDIF}
begin
  {$IFDEF WINDOWS}
  LResult := AIDNStr;
  { PunnyCodeToIDN wraps the Windows IdnToUnicode API and raises when it fails,
    and it fails for anything that is not an ASCII hostname: an empty name, a
    person's name ( what a client certificate typically carries ), any non-ASCII
    name. So only a name that IS Punycode - all ASCII, with an 'xn--' label - is
    converted; every other name is returned as the certificate states it. }
  if (LResult = '') or not Assigned(IdnToUnicode) or
    (Pos('xn--', LowerCase(LResult)) = 0) then
  begin
    Exit(LResult);
  end;
  for I := 1 to Length(LResult) do
  begin
    if Ord(LResult[I]) > $7F then
    begin
      Exit(LResult);
    end;
  end;
  try
  {$IFDEF FPC}{$PUSH}{$WARN 4105 off}{$ENDIF}
    LResult := PunnyCodeToIDN(LResult);
  {$IFDEF FPC}{$POP}{$ENDIF}
  except
    { Malformed Punycode, from a certificate the peer sent: the name stays as
      stated rather than the property raising on input nobody here controls. }
    // To stop raising the exception up.
    on EOSError do ; // PALOFF WARN31-Short-circuited on-statements
  end;
  Result := LResult;
  {$ELSE}
  Result:=AIDNStr;
  {$ENDIF}
end;  // PALOFF  Empty begin/end block

function AnsiStringToString(const AStr: PIdAnsiChar): String;
{$IFDEF USE_INLINE}inline; {$ENDIF}
begin
  {$ifdef fpc}
  Result := AStr;
  {$else}
  Result := UTF8ToString(UTF8Encode(AStr));
  {$endif}
end;

type
  TErrMsgRec = record
    ErrCode : TIdC_LONG;
    Msg : String;
  end;

  { Thuis is stuff from: https://linux.die.net/man/3/x509_store_ctx_get_error
    and https://docs.openssl.org/3.3/man3/X509_STORE_CTX_get_error/#error-codes .
    I found that the error message from  X509_verify_cert_error_string does not
    always accurately describe the issue involved. }

const
   MSG_MAX = 72;
   ErrorRecords : array [0..MSG_MAX] of TErrMsgRec = (
     (ErrCode: X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT; Msg:  RSMSG_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT),
     (ErrCode: X509_V_ERR_UNABLE_TO_GET_CRL; Msg: RSMSG_X509_V_ERR_UNABLE_TO_GET_CRL),
     (ErrCode: X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE; Msg:  RSMSG_X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE),
     (ErrCode: X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE; Msg: RSMSG_X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE),
     (ErrCode: X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY; Msg : RSMSG_X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY),
     (ErrCode: X509_V_ERR_CERT_SIGNATURE_FAILURE; Msg: RSMSG_X509_V_ERR_CERT_SIGNATURE_FAILURE),
     (ErrCode: X509_V_ERR_CRL_SIGNATURE_FAILURE; Msg: RSMSG_X509_V_ERR_CRL_SIGNATURE_FAILURE),
     (ErrCode: X509_V_ERR_CERT_NOT_YET_VALID; Msg: RSMSG_X509_V_ERR_CERT_NOT_YET_VALID),
     (ErrCode: X509_V_ERR_CERT_HAS_EXPIRED; Msg:  RSMSG_X509_V_ERR_CERT_HAS_EXPIRED),
     (ErrCode: X509_V_ERR_CRL_NOT_YET_VALID; Msg: RSMSG_X509_V_ERR_CRL_NOT_YET_VALID),
     (ErrCode: X509_V_ERR_CRL_HAS_EXPIRED; Msg: RSMSG_X509_V_ERR_CRL_HAS_EXPIRED),
     (ErrCode: X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD; Msg: RSMSG_X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD),
     (ErrCode: X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD; Msg: RSMSG_X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD),
     (ErrCode: X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD; Msg: RSMSG_X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD),
     (ErrCode: X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD; Msg: RSMSG_X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD),
     (ErrCode: X509_V_ERR_OUT_OF_MEM; Msg: RSMSG_X509_V_ERR_OUT_OF_MEM),
     (ErrCode: X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT; Msg: RSMSG_X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT),
     (ErrCode: X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN; Msg: RSMSG_X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN),
     (ErrCode: X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY; Msg: RSNSG_X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY),
     (ErrCode: X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE; Msg: RSMSG_X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE),
     (ErrCode: X509_V_ERR_CERT_CHAIN_TOO_LONG; Msg: RSMSG_X509_V_ERR_CERT_CHAIN_TOO_LONG),
     (ErrCode: X509_V_ERR_CERT_REVOKED; Msg: RSMSG_X509_V_ERR_CERT_REVOKED),
     (ErrCode: X509_V_ERR_NO_ISSUER_PUBLIC_KEY; Msg: RSMSG_X509_V_ERR_NO_ISSUER_PUBLIC_KEY),
     (ErrCode: X509_V_ERR_PATH_LENGTH_EXCEEDED; Msg: RSMSG_X509_V_ERR_PATH_LENGTH_EXCEEDED),
     (ErrCode: X509_V_ERR_INVALID_PURPOSE; Msg: RSMSG_X509_V_ERR_INVALID_PURPOSE),
     (ErrCode: X509_V_ERR_CERT_UNTRUSTED; Msg:  RSMSG_X509_V_ERR_CERT_UNTRUSTED),
     (ErrCode: X509_V_ERR_CERT_REJECTED; Msg: RSMSG_X509_V_ERR_CERT_REJECTED),
     (ErrCode: X509_V_ERR_SUBJECT_ISSUER_MISMATCH; Msg: RSMSG_X509_V_ERR_SUBJECT_ISSUER_MISMATCH),
     (ErrCode: X509_V_ERR_AKID_SKID_MISMATCH; Msg: RSMSG_X509_V_ERR_AKID_SKID_MISMATCH),
     (ErrCode: X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH; Msg: RSMSG_X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH),
     (ErrCode: X509_V_ERR_KEYUSAGE_NO_CERTSIGN; Msg: RSMSG_X509_V_ERR_KEYUSAGE_NO_CERTSIGN),
     (ErrCode: X509_V_ERR_INVALID_EXTENSION; Msg: RSMSG_X509_V_ERR_INVALID_EXTENSION),
     (ErrCode: X509_V_ERR_INVALID_POLICY_EXTENSION; Msg: RSMSG_X509_V_ERR_INVALID_POLICY_EXTENSION),
     (ErrCode: X509_V_ERR_NO_EXPLICIT_POLICY; Msg: RSMSG_X509_V_ERR_NO_EXPLICIT_POLICY),
     (ErrCode: X509_V_ERR_DIFFERENT_CRL_SCOPE; Msg: RSMSG_X509_V_ERR_DIFFERENT_CRL_SCOPE),
     (ErrCode: X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE; Msg: RSMSG_X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE),
     (ErrCode: X509_V_ERR_PERMITTED_VIOLATION; Msg: RSMSG_X509_V_ERR_PERMITTED_VIOLATION),
     (ErrCode: X509_V_ERR_EXCLUDED_VIOLATION; Msg: RSMSG_X509_V_ERR_EXCLUDED_VIOLATION),
     (ErrCode: X509_V_ERR_SUBTREE_MINMAX; Msg: RSMSG_X509_V_ERR_SUBTREE_MINMAX),
     (ErrCode: X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE; Msg: RSMSG_X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE),
     (ErrCode: X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX; Msg: RSMSG_X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX),
     (ErrCode: X509_V_ERR_CRL_PATH_VALIDATION_error; Msg: RSMSG_X509_V_ERR_CRL_PATH_VALIDATION_error),
     (ErrCode: X509_V_ERR_APPLICATION_VERIFICATION; Msg: RSMSG_X509_V_ERR_APPLICATION_VERIFICATION),
     (ErrCode: X509_V_ERR_UNSUPPORTED_NAME_SYNTAX; Msg: RSMSG_X509_V_ERR_UNSUPPORTED_NAME_SYNTAX),
     (ErrCode: X509_V_ERR_PATH_LOOP; Msg: RSMSG_X509_V_ERR_PATH_LOOP),
     (ErrCode: X509_V_ERR_HOSTNAME_MISMATCH; Msg: RSMSG_X509_V_ERR_HOSTNAME_MISMATCH),
     (ErrCode: X509_V_ERR_EMAIL_MISMATCH; Msg: RSMSG_X509_V_ERR_EMAIL_MISMATCH),
     (ErrCode: X509_V_ERR_IP_ADDRESS_MISMATCH; Msg: RSMSG_X509_V_ERR_IP_ADDRESS_MISMATCH),
     (ErrCode: X509_V_ERR_DANE_NO_MATCH; Msg: RSMSG_X509_V_ERR_DANE_NO_MATCH),
     (ErrCode: X509_V_ERR_EE_KEY_TOO_SMALL; Msg: RSMSG_X509_V_ERR_EE_KEY_TOO_SMALL),
     (ErrCode: X509_V_ERR_CA_KEY_TOO_SMALL; Msg: RSMSG_X509_V_ERR_CA_KEY_TOO_SMALL),
     (ErrCode: X509_V_ERR_CA_MD_TOO_WEAK; Msg: RSMSG_X509_V_ERR_CA_MD_TOO_WEAK),
     (ErrCode: X509_V_ERR_INVALID_CALL; Msg: RSMSG_X509_V_ERR_INVALID_CALL),
     (ErrCode: X509_V_ERR_STORE_LOOKUP; Msg: RSMSG_X509_V_ERR_STORE_LOOKUP),
     (ErrCode: X509_V_ERR_NO_VALID_SCTS; Msg: RSMSG_X509_V_ERR_NO_VALID_SCTS),
     (ErrCode: X509_V_ERR_PROXY_SUBJECT_NAME_VIOLATION; Msg: RSMSG_X509_V_ERR_PROXY_SUBJECT_NAME_VIOLATION),
     (ErrCode: X509_V_ERR_OCSP_VERIFY_NEEDED; Msg: RSMSG_X509_V_ERR_OCSP_VERIFY_NEEDED),
     (ErrCode: X509_V_ERR_OCSP_VERIFY_FAILED; Msg: RSMSG_X509_V_ERR_OCSP_VERIFY_FAILED),
     (ErrCode: X509_V_ERR_OCSP_CERT_UNKNOWN; Msg: RSMSG_X509_V_ERR_OCSP_CERT_UNKNOWN),
     (ErrCode: X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM; Msg: RSMSG_X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM),
     (ErrCode: X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH; Msg: RSMSG_X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH),
     (ErrCode: X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY; Msg: RSMSG_X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY),
     (ErrCode: X509_V_ERR_INVALID_CA; Msg: RSMSG_X509_V_ERR_INVALID_CA),
     (ErrCode: X509_V_ERR_RPK_UNTRUSTED; Msg: RSMSG_X509_V_ERR_RPK_UNTRUSTED),
     (ErrCode: X509_V_ERR_OCSP_RESP_INVALID; Msg: RSMSG_X509_V_ERR_OCSP_RESP_INVALID),
     (ErrCode: X509_V_ERR_OCSP_SIGNATURE_FAILURE; Msg: RSMSG_X509_V_ERR_OCSP_SIGNATURE_FAILURE),
     (ErrCode: X509_V_ERR_OCSP_NOT_YET_VALID; Msg: RSMSG_X509_V_ERR_OCSP_NOT_YET_VALID),
     (ErrCode: X509_V_ERR_OCSP_HAS_EXPIRED; Msg: RSMSG_X509_V_ERR_OCSP_HAS_EXPIRED),
     (ErrCode: X509_V_ERR_OCSP_NO_RESPONSE; Msg: RSMSG_X509_V_ERR_OCSP_NO_RESPONSE),
     (ErrCode: X509_V_ERR_CRL_VERIFY_FAILED; Msg: RSMSG_X509_V_ERR_CRL_VERIFY_FAILED),
     (ErrCode: X509_V_ERR_EMPTY_AUTHORITY_KEY_IDENTIFIER; Msg: RSMSG_X509_V_ERR_EMPTY_AUTHORITY_KEY_IDENTIFIER),
     (ErrCode: X509_V_ERR_AKID_ISSUER_SERIAL_NOT_PAIRED; Msg: RSMSG_X509_V_ERR_AKID_ISSUER_SERIAL_NOT_PAIRED),
     (ErrCode: X509_V_ERR_DUPLICATE_EXTENSION; Msg: RSMSG_X509_V_ERR_DUPLICATE_EXTENSION ));

function CertErrorToLongDescr(ACertError: TIdC_LONG): String;
var i : Integer;
begin
  for i := 0 to MSG_MAX do
  begin
    if ACertError = ErrorRecords[i].ErrCode then
    begin
      Result := ErrorRecords[i].Msg;
      exit;
    end;
  end;
  Result := AnsiStringToString(X509_verify_cert_error_string(ACertError));
end;

function BytesToHexString(APtr: Pointer; ALen: TIdC_SIZET): String;
{$IFDEF USE_INLINE} inline; {$ENDIF}
var
  i: TIdC_SIZET;
  LPtr: PByte;
begin
  Result := '';
  if Assigned(APtr) then
  begin
    LPtr := PByte(APtr);
    for i := 0 to ALen - 1 do
    begin
      if i <> 0 then
      begin
        Result := Result + ':'; { Do not Localize }
      end;
      {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
      Result := Result + IndyFormat('%.2x', [LPtr^]);
      {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
      Inc(LPtr);
    end;
  end;
end;

function BytesToHexString(APtr: Pointer; ALen: TIdC_INT): String;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := BytesToHexString(APtr,TIdC_SIZET(ALen));  //PALOFF - Mismatch parameter value (32/64-bits
end;

{$IFNDEF HAS_RAW_TO_BYTES_64_BIT}

function TaurusTLSRawToBytes(const AValue; const ASize: TIdC_SIZET): TIdBytes;
{$ifndef fpc}
//required to fix:
//"Hint: "formal parameter" not yet supported inside inline procedure/function"
{$IFDEF USE_INLINE}inline; {$ENDIF}
{$endif}
begin
  {$ifdef fpc}
  Result := nil;
  {$endif}
  SetLength(Result, ASize);
  if ASize > 0 then
  begin
    Move(AValue, Result[0], ASize);
  end;
end;
{$ENDIF}

function ASN1_STRING_ToHexStr(a: PASN1_STRING): String;
{$IFDEF USE_INLINE} inline; {$ENDIF}
var
  LPtr: PByte;
  LLen: TIdC_INT;
begin
  Result := '';
  if Assigned(a) then
  begin
    LPtr := ASN1_STRING_get0_data(a);
    LLen := ASN1_STRING_length(a);
    Result := BytesToHexString(LPtr, LLen);
  end;
end;

function ASN1_STRING_ToHexStr(a: PASN1_OCTET_STRING): String;
{$IFDEF USE_INLINE} inline; {$ENDIF}
var
  LPtr: PByte;
  LLen: TIdC_INT;
begin
  Result := '';
  if Assigned(a) then
  begin
    LPtr := ASN1_STRING_get0_data(PASN1_STRING(a)); //PALOFF - Possible bad typecast
    //ASN1_STRING_get0_data(PASN1_STRING(a));
    LLen := ASN1_STRING_length(PASN1_STRING(a)); //PALOFF - Possible bad typecast
    //ASN1_STRING_length(PASN1_STRING(a));
    Result := BytesToHexString(LPtr, LLen);
  end;
end;

{$IF NOT DECLARED(UTCTimeToLocalTime)}
function UTCTimeToLocalTime(const Value: TDateTime): TDateTime;
begin
{$IFDEF HAS_UniversalTimeToLocal}
  Result := UniversalTimeToLocal(Value);
{$ELSE}
{$IFDEF HAS_DateUtils_TTimeZone}
  Result := TTimeZone.Local.ToLocalTime(Value);
{$ELSE}
  Result := Value + OffsetFromUTC;
{$ENDIF}
{$ENDIF}
end;
{$IFEND}

function MDAsString(const AMD: TTaurusTLSLEVP_MD): String;
{$IFDEF USE_INLINE} inline; {$ENDIF}
var
  i: TIdC_UINT;
begin
  Result := '';
  for i := 0 to AMD._Length - 1 do
  begin
    if i <> 0 then
    begin
      Result := Result + ':'; { Do not Localize }
    end;
    Result := Result + IndyFormat('%.2x', [Byte(AMD.MD[i])]);
    { do not localize }
  end;
end;

function ASN1_OBJECT_ToStr(a: PASN1_OBJECT): String;
type
  TBa = array [0 .. 1024] of TIdAnsiChar;
{$IFNDEF USE_INLINE_VAR}
var
  LBuf: TBa;
{$ENDIF}
begin
  Result := '';
  if Assigned(a) then
  begin
{$IFDEF USE_INLINE_VAR}
    var
      LBuf: TBa;
{$ENDIF}
    {$ifdef fpc}
    Initialize(LBuf);
    {$else}
    FillChar(LBuf, 1024, 0);
    {$endif}
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    if OBJ_obj2txt(@LBuf[0], 1024, a, 0) > 0 then
    begin
      Result := AnsiStringToString(PIdAnsiChar(@LBuf));   //PALOFF - bad pointer usage - [LBuf : TBa cast to PAnsiChar]
    end;
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
  end;
end;

// Inline helper function for `ASN1_Time_Decode`
function CharArrayToWord(AChars: PIdAnsiChar; AStart, AEnd: TIdC_INT;
  out AResult: Word): Boolean; {$IFDEF USE_INLINE}inline; {$ENDIF}
var
  i: TIdC_INT;
  lChar: AnsiChar;
  lResult: Word;
begin
  Result := Assigned(AChars) and (AStart >= 0) and (AEnd >= AStart);
  if Result then
  begin
    lResult := 0;
    for i := AStart to AEnd do
    begin
      lChar := AChars[i];
      if lChar in ['0'..'9'] then
        lResult := (lResult * 10) + (Byte(lChar) - Byte('0'))
      else
        Exit(False);
    end;
    AResult := lResult;
  end;
end;

// Note: ASN1TimeToDateTime was previously the sole consumer of this function.
// While ASN1TimeToDateTime has been refactored to use native OpenSSL routines
// and ASN1_Time_Decode is no longer used internally within TaurusTLS, this function
// remains part of the public API contract and must be preserved for compatibility.
//
// The legacy implementation relied on multiple temporary string allocations and
// lacked adequate input validation for malformed time strings, making it inefficient
// and prone to unexpected failures.
//
// The refactored version below provides a highly optimized, low-footprint parser
// that extracts raw ASN.1 time components into local time values safely.
function ASN1_Time_Decode(const a: PASN1_TIME; out year, month, day, hour, min,
  sec: Word; out tz_hour, tz_min: Integer): Boolean;
var
  lStr: PASN1_STRING;
  lTime: PIdAnsiChar;
  lLen: TIdC_INT;
  lIdx: TIdC_INT;
  lIsGeneralized: Boolean; // PALOFF REDU4-Local identifiers that are set and referenced once
  lRawYear: Word;
  lSignIdx: TIdC_INT;
  lPositiveTZ: Boolean; // PALOFF REDU4-Local identifiers that are set and referenced once
  lTZH, lTZM: Word;

begin
  year := 0; month := 0; day := 0;
  hour := 0; min := 0; sec := 0;
  tz_hour := 0; tz_min := 0;

  lStr := PASN1_STRING(a);
  if not Assigned(lStr) then
    Exit(False);

  lLen := ASN1_STRING_length(lStr);
  lTime := PIdAnsiChar(ASN1_STRING_get0_data(lStr));

  if not Assigned(lTime) or (lLen < 11) then
    Exit(False);

  // Determine if UTCTime (2-digit year) or GeneralizedTime (4-digit year)
  // ASN1_STRING_type(lStr) can be checked, or infer from string length/format.
  lIsGeneralized := (ASN1_STRING_type(lStr) = V_ASN1_GENERALIZEDTIME) or
                    ((lLen >= 15) and (lTime[14] in ['Z', 'z', '+', '-', '.', ',']));

  lIdx := 0;

  // 1. Parse Year
  if lIsGeneralized then
  begin
    if not CharArrayToWord(lTime, lIdx, lIdx + 3, year) then Exit(False);
    Inc(lIdx, 4);
  end
  else
  begin
    if not CharArrayToWord(lTime, lIdx, lIdx + 1, lRawYear) then Exit(False);
    // UTCTime sliding window rule (RFC 5280): YY >= 50 -> 19YY, YY < 50 -> 20YY
    if lRawYear >= 50 then
      year := 1900 + lRawYear
    else
      year := 2000 + lRawYear;
    Inc(lIdx, 2);
  end;

  // 2. Parse Month, Day, Hour, Minute
  if not CharArrayToWord(lTime, lIdx,     lIdx + 1, month) then Exit(False);
  if not CharArrayToWord(lTime, lIdx + 2, lIdx + 3, day)   then Exit(False);
  if not CharArrayToWord(lTime, lIdx + 4, lIdx + 5, hour)  then Exit(False);
  if not CharArrayToWord(lTime, lIdx + 6, lIdx + 7, min)   then Exit(False);
  Inc(lIdx, 8);

  // 3. Parse Seconds (optional in some BER structures, standard in DER)
  if (lIdx + 1 < lLen) and (lTime[lIdx] in ['0'..'9']) then
  begin
    if not CharArrayToWord(lTime, lIdx, lIdx + 1, sec) then Exit(False);
    Inc(lIdx, 2);
  end
  else
    sec := 0;

  // 4. Skip Fractional Seconds (.sss or ,sss if present in GeneralizedTime)
  if (lIdx < lLen) and (lTime[lIdx] in ['.', ',']) then
  begin
    Inc(lIdx);
    while (lIdx < lLen) and (lTime[lIdx] in ['0'..'9']) do
      Inc(lIdx);
  end;

  // 5. Parse Timezone Portion
  if (lIdx >= lLen) or (lTime[lIdx] in ['Z', 'z']) then
  begin
    // UTC / Zulu time
    tz_hour := 0;
    tz_min := 0;
    Exit(True);
  end;

  // Scan for offset sign '+' or '-'
  lSignIdx := lIdx;
  while (lSignIdx < lLen) and (not (lTime[lSignIdx] in ['+', '-'])) do
    Inc(lSignIdx);

  if lSignIdx >= lLen then
    Exit(True); // Implicit local time or no explicit offset provided

  lPositiveTZ := (lTime[lSignIdx] = '+');

  // Parse TZ Hours (2 digits)
  if not CharArrayToWord(lTime, lSignIdx + 1, lSignIdx + 2, lTZH) then
    Exit(False);

  // Parse TZ Minutes (2 digits, if available)
  if (lSignIdx + 4 < lLen) and (lTime[lSignIdx + 3] in ['0'..'9']) then
  begin
    if not CharArrayToWord(lTime, lSignIdx + 3, lSignIdx + 4, lTZM) then
      Exit(False);
  end
  else
    lTZM := 0;

  if lPositiveTZ then
  begin
    tz_hour := lTZH;
    tz_min  := lTZM;
  end
  else
  begin
    tz_hour := -Integer(lTZH);
    tz_min  := -Integer(lTZM);
  end;

  Result := True;
end;

function ASN1TimeToDateTime(a: PASN1_TIME): TDateTime;
var
  lTm: TIdC_TM;
  lUtcDT: TDateTime;
  lSec: Word;

begin
  Result := 0;
  if not Assigned(a) then
    Exit;

  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  if ASN1_TIME_to_tm(a, @lTm) = 1 then
  begin
    // Handle leap seconds safely (clamp sec = 60 to 59)
    lSec := lTm.tm_sec;
    if lSec > 59 then
      lSec := 59;

    lUtcDT:=0; // Initialize to remove PAL warning
    // Safely encode UTC DateTime without throwing exceptions on edge cases
    if TryEncodeDateTime(lTm.tm_year + 1900, lTm.tm_mon + 1, lTm.tm_mday,
                         lTm.tm_hour, lTm.tm_min, lSec, 0, lUtcDT) then
    begin
      Result := UTCTimeToLocalTime(lUtcDT);
    end;
  end;
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
end;

function DirName(const ADirName: PX509_NAME): String;
var
  i, Le_count: TIdC_INT;
  LE: PX509_NAME_ENTRY;
  LASN1: PASN1_STRING;
  LOBJ: PASN1_OBJECT;
  LPtr: PIdAnsiChar;
begin
  Result := '';
  Le_count := X509_NAME_entry_count(ADirName);

  for i := 0 to Le_count - 1 do
  begin
    LE := X509_NAME_get_entry(ADirName, i);
    LOBJ := X509_NAME_ENTRY_get_object(LE);
    LASN1 := X509_NAME_ENTRY_get_data(LE);
    LPtr := PIdAnsiChar(ASN1_STRING_get0_data(LASN1));
    Result := Result + ' ' + ASN1_OBJECT_ToStr(LOBJ) + ' = ' +
      String(LPtr) + ';';
  end;
  Result := Trim(Result);
end;

function ASN1_ToIPAddress(const a: PASN1_OCTET_STRING): String;
{$IFDEF USE_INLINE}inline; {$ENDIF}
type
  TBa = array of Byte;
  PTBa = ^TBa;
var
  LIPv6: TIdIPv6Address;
  i: Integer;
  LData : PTBa;
begin
  Result := '';

  if Assigned(a) then
  begin
    LData := PTBa(ASN1_STRING_get0_data(PASN1_STRING(a))); //PALOFF - Possible bad typecast
    if ASN1_STRING_length(PASN1_STRING(a)) = 4 then   //PALOFF - Possible bad typecast
    begin
      {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
      Result := IntToStr(LData^[0]) + '.' + IntToStr(LData^[1]) + '.'
        + IntToStr(LData^[2]) + '.' + IntToStr(LData^[3]);
      {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    end
    else
    begin
      if ASN1_STRING_length(PASN1_STRING(a)) = 16 then   //PALOFF - Possible bad typecast
      begin
        for i := 0 to 7 do
        begin
          {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
          LIPv6[i] := (LData^[i * 2] shl 8) + (LData^[(i * 2) + 1]);
          {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        end;
        Result := IdGlobal.IPv6AddressToStr(LIPv6);
      end;
    end;
  end;
end;

function GeneralNameToStr(const AGN: PGENERAL_NAME): String;
begin
  Result := '';
  case AGN.type_ of
    GEN_OTHERNAME:
      Result := 'Other Name';
    GEN_EMAIL:
      begin
        Result := 'E-Mail: ' + String(PIdAnsiChar(ASN1_STRING_get0_data(PASN1_STRING(AGN.d.rfc822Name))));
      end;
    GEN_DNS:
      begin
        Result := 'DNS: ' + String(PIdAnsiChar(ASN1_STRING_get0_data(PASN1_STRING(AGN.d.dNSName))));
      end;
    GEN_X400:
      begin
        Result := 'X400';
      end;
    GEN_DIRNAME:
      begin
        Result := 'Dir Name: ' + DirName(AGN.d.directoryName);
      end;
    GEN_EDIPARTY:
      begin
        Result := 'EDI Party';
      end;
    GEN_URI:
      begin
        Result := 'URI: ' +
          String(PIdAnsiChar(ASN1_STRING_get0_data(PASN1_STRING(AGN.d.uniformResourceIdentifier))));
      end;
    GEN_IPADD:
      begin
        Result := 'IP Address: ' + ASN1_ToIPAddress(AGN.d.iPAddress);
      end;
    GEN_RID:
      Result := 'Registered ID: ' + ASN1_OBJECT_ToStr(AGN.d.rid);
  end;
end;

end.
