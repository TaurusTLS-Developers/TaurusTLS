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
/// File routines for the TaurusTLS library.
/// </summary>
unit TaurusTLS_Files;

interface

{$I TaurusTLSLinkDefines.inc}

uses
  IdCTypes,
  TaurusTLSHeaders_bio,
  TaurusTLSHeaders_types,
  TaurusTLSHeaders_x509;

const
  /// <summary>
  /// Maximum password length.
  /// </summary>
  MAX_SSL_PASSWORD_LENGTH = 128;

/// <summary>
/// Wraps a buffer in a read-only OpenSSL memory BIO, or returns nil when the
/// buffer is too large for one.
/// </summary>
/// <param name="ABuffer">
/// The bytes to wrap. The BIO reads them in place, so they must outlive it.
/// </param>
/// <param name="ASize">
/// Their length.
/// </param>
/// <returns>
/// The BIO, or nil when <c>ASize</c> is negative or above <c>MaxInt</c>.
/// </returns>
/// <remarks>
/// <c>BIO_new_mem_buf</c> takes an <c>int</c> length, and the file loaders
/// pass it a <c>TMemoryStream.Size</c>, which is an Int64. Narrowed unchecked,
/// a file of 2 GiB up to 4 GiB becomes a negative length, which OpenSSL reads
/// as "NUL-terminated", so it runs <c>strlen</c> off the end of the buffer. A
/// file of 4 GiB or more wraps round, and only a prefix of it is parsed.
/// Returning nil sends each caller down the path it already has for a BIO that
/// could not be created.
/// </remarks>
function TaurusTLS_BIO_new_mem_buf(const ABuffer; const ASize: Int64): PBIO;

  /// <summary>
  /// Load a certificate in PEM format into an OpenSSL X509 Certificate Object.
  /// </summary>
  /// <param name="AFileName">
  /// The file to load the certificate from.
  /// </param>
  /// <returns>
  /// The OpenSSL X509 Certificate object.
  /// </returns>
function LoadCertificate(const AFileName: String): PX509;
/// <summary>
/// Load a pfx or .p12 certificate file into an OpenSSL SSL Context Object.
/// </summary>
/// <param name="ctx">
/// Context to load file into.
/// </param>
/// <param name="AFileName">
/// The certificate file to load.
/// </param>
/// <returns>
/// 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_SSL_CTX_use_certificate_file_PKCS12(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
/// <summary>
/// Load a .pfx or .p12 private key file into an OpenSSL SSL Context Object.
/// </summary>
/// <param name="ctx">
/// Context to load file into.
/// </param>
/// <param name="AFileName">
/// The private key file to load.
/// </param>
/// <returns>
/// 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_SSL_CTX_use_PrivateKey_file_PKCS12(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
/// <summary>
/// Load a private key into an OpenSSL Context Object.
/// </summary>
/// <param name="ctx">
/// Context to load file into.
/// </param>
/// <param name="AFileName">
/// Private Key file.
/// </param>
/// <param name="AType">
/// The format of the file. Usually one of the SSL_FILETYPE_ constants from
/// the TaurusTLSHeaders_ssl unit.
/// </param>
/// <returns>
/// Returns 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_SSL_CTX_use_PrivateKey_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
/// <summary>
/// Load Root certificates into an OpenSSL SSL Context Object.
/// </summary>
/// <param name="ctx">
/// The Context where the root certificates should be loaded.
/// </param>
/// <param name="ACAFile">
/// Root certificate file.
/// </param>
/// <param name="ACAPath">
/// Directories where to load root certificates from separated by colons.
/// </param>
/// <returns>
/// 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_SSL_CTX_load_verify_locations(ctx: PSSL_CTX;
  const ACAFile, ACAPath: String): TIdC_INT;
/// <summary>
/// Loads a certificate chain from a PEM file into an OpenSSL SSL Context
/// Object.
/// </summary>
/// <param name="ctx">
/// The context where the certificate chain should be loaded.
/// </param>
/// <param name="AFileName">
/// The .PEM file containing the certificate chain.
/// </param>
/// <returns>
/// 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_SSL_CTX_use_certificate_chain_file(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
// const AFileName: String; AType: Integer): TIdC_INT;
/// <summary>
/// Load a list of client Certificate Authority names.
/// </summary>
/// <param name="AFileName">
/// The file to load the list from.
/// </param>
/// <returns>
/// The list of Certificate Authorities.
/// </returns>
function TaurusTLS_SSL_load_client_CA_file(const AFileName: String)
  : PSTACK_OF_X509_NAME;
/// <summary>
/// Loads a DH parameters file into an OpenSSL Context Object.
/// </summary>
/// <param name="ctx">
/// The context where the DH parameters should be loaded.
/// </param>
/// <param name="AFileName">
/// The file to load the DH parameters from.
/// </param>
/// <param name="AType">
/// The format of the file. Usually one of the SSL_FILETYPE_ constants from
/// the TaurusTLSHeaders_ssl unit.
/// </param>
/// <returns>
/// 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_SSL_CTX_use_DHparams_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
/// <summary>
/// Load Root certificates into an OpenSSL SSL Context Object.
/// </summary>
/// <param name="ctx">
/// The Context where the root certificates should be loaded.
/// </param>
/// <param name="AFileName">
/// Root certificate file.
/// </param>
/// <param name="APathName">
/// Directories where to load root certificates from separated by colons.
/// </param>
/// <returns>
/// 1 if successful or 0 if failed.
/// </returns>
function TaurusTLS_X509_STORE_load_locations(ctx: PX509_STORE;
  const AFileName, APathName: String): TIdC_INT;

implementation

uses
  Classes,
  IdGlobal,
  SysUtils,
  {$IFDEF STRING_IS_UNICODE}
  TaurusTLS_Utils,
  {$IFDEF WINDOWS}
  SyncObjs,
  TaurusTLSLoader,
  {$ENDIF}
  {$ENDIF}
  TaurusTLSHeaders_asn1,
  TaurusTLSHeaders_dh,
  TaurusTLSHeaders_err,
  TaurusTLSHeaders_evp,
  TaurusTLSHeaders_pem,
  TaurusTLSHeaders_pkcs12,
  TaurusTLSHeaders_ssl,
  TaurusTLSHeaders_sslerr,
  TaurusTLSHeaders_stack,
  TaurusTLSHeaders_x509_vfy;

function TaurusTLS_BIO_new_mem_buf(const ABuffer; const ASize: Int64): PBIO;
begin
  if (ASize < 0) or (ASize > MaxInt) then
  begin
    Result := nil;
    Exit;
  end;
  { In range, so the narrowing cannot lose anything. }
  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  Result := BIO_new_mem_buf(@ABuffer, TIdC_INT(ASize)); // PALOFF STWA6-Possible bad typecast
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
end;

// ** General certificate loading **//
function LoadCertificate(const AFileName: String): PX509;
var
  LM: TMemoryStream;   //PALOFF - Created and freed objects,  Local identifiers that possibly are set more than once without referencing in-between
  LB: PBIO; // PALOFF REDU6-Local identifiers that are set more than once without referencing in-between
begin
  LB:=nil;
  Result := nil;
  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    LB := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if Assigned(LB) then
    begin
      Result := PEM_read_bio_X509(LB, nil, nil, nil);
    end;
  finally
    BIO_free(LB); //PALOFF - Functions called as procedures
    FreeAndNil(LM);
  end;
end;
// *********************************//

function xname_cmp(const a, b: PPX509_NAME): TIdC_INT; cdecl;
begin
  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  Result := X509_NAME_cmp(a^, b^);
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
end;


// SSL_CTX_use_PrivateKey_file() and SSL_CTX_use_certificate_file() do not
// natively support PKCS12 certificates/keys, only PEM/ASN1, so load them
// manually...

function TaurusTLS_SSL_CTX_use_PrivateKey_file_PKCS12(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
var
  LM: TMemoryStream;   //PALOFF - Created and freed objects
  b: PBIO;
  LKey: PEVP_PKEY;
  LCert: PX509;
  LP12: PPKCS12;
  LCertChain: PSTACK_OF_X509; // PALOFF REDU6-Local identifiers that are set more than once without referencing in-between
  LPassword: array of TIdAnsiChar;
  Ldefault_passwd_cb: pem_password_cb;
begin
  Result := 0;
  LPassword := nil;
  LKey := nil;
  LCert := nil;
  LM := TMemoryStream.Create;    //PALOFF - Created and freed objects
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;

  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    b := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(b) then
    begin
      SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, ERR_R_BUF_LIB);
      Exit;
    end;
    try
      SetLength(LPassword, MAX_SSL_PASSWORD_LENGTH + 1);
      LPassword[MAX_SSL_PASSWORD_LENGTH] := TIdAnsiChar(0);
      Ldefault_passwd_cb := SSL_CTX_get_default_passwd_cb(ctx);
      if Assigned(Ldefault_passwd_cb) then
      begin
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        if Ldefault_passwd_cb(@LPassword[0], MAX_SSL_PASSWORD_LENGTH, 0,
          SSL_CTX_get_default_passwd_cb_userdata(ctx)) < 0 then
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        begin
          ERR_set_error(ERR_LIB_PEM, PEM_R_BAD_PASSWORD_READ, nil);
          Exit;
        end;
      end
      else
      begin
        // We could call  PEM_def_callback(), but I'm not sure how well
        // that works with console apps or some GUI's.  Fail the call.
        ERR_set_error(ERR_LIB_PEM, PEM_R_BAD_PASSWORD_READ, nil);
        Exit;
      end;
      LP12 := d2i_PKCS12_bio(b, nil);
      if not Assigned(LP12) then
      begin
        SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, ERR_R_PKCS12_LIB);
        Exit;
      end;
      try
        LCertChain := nil;
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        if PKCS12_parse(LP12, @LPassword[0], LKey, LCert, @LCertChain) <> 1 then
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        begin
          SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_FILE, ERR_R_PKCS12_LIB);
          Exit;
        end;
        try
          Result := SSL_CTX_use_PrivateKey(ctx, LKey);
        finally
          if Assigned(LCertChain) then
          begin
            sk_pop_free(LCertChain, @X509_free);
          end;
          X509_free(LCert);
          EVP_PKEY_free(LKey);
        end;
      finally
        PKCS12_free(LP12);
      end;
    finally
      BIO_free(b);   //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
end;

function TaurusTLS_SSL_CTX_use_certificate_file_PKCS12(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
var
  LM: TMemoryStream;   //PALOFF - Created and freed objects
  Lb: PBIO;
  LCert: PX509;
  LP12: PPKCS12;
  LKey: PEVP_PKEY;
  LCertChain: PSTACK_OF_X509; // PALOFF REDU6-Local identifiers that are set more than once without referencing in-between
  LPassword: array of TIdAnsiChar;
  Ldefault_passwd_callback: pem_password_cb;
begin
  LPassword := nil;
  Result := 0;
  LKey := nil;
  LCert := nil;
  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_FILE, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;

  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    Lb := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(Lb) then
    begin
      SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_FILE, ERR_R_BUF_LIB);
      Exit;
    end;
    try
      SetLength(LPassword, MAX_SSL_PASSWORD_LENGTH + 1);
      LPassword[MAX_SSL_PASSWORD_LENGTH] := TIdAnsiChar(0);
      Ldefault_passwd_callback := SSL_CTX_get_default_passwd_cb(ctx);
      if Assigned(Ldefault_passwd_callback) then
      begin
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        if Ldefault_passwd_callback(@LPassword[0], MAX_SSL_PASSWORD_LENGTH, 0,
          SSL_CTX_get_default_passwd_cb_userdata(ctx)) < 0 then
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        begin
          ERR_set_error(ERR_LIB_PEM, PEM_R_BAD_PASSWORD_READ, nil);
          Exit;
        end;
      end
      else
      begin
        ERR_set_error(ERR_LIB_PEM, PEM_R_BAD_PASSWORD_READ, nil);
        Exit;
      end;
      LP12 := d2i_PKCS12_bio(Lb, nil);
      if not Assigned(LP12) then
      begin
        SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_FILE, ERR_R_PKCS12_LIB);
        Exit;
      end;
      try
        LCertChain := nil;
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        if PKCS12_parse(LP12, @LPassword[0], LKey, LCert, @LCertChain) <> 1 then
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        begin
          SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_FILE, ERR_R_PKCS12_LIB);
          Exit;
        end;
        try
          Result := SSL_CTX_use_certificate(ctx, LCert);
        finally
          if Assigned(LCertChain) then
          begin
            {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
            sk_pop_free(LCertChain, @X509_free);
            {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
          end;
          X509_free(LCert);
          EVP_PKEY_free(LKey);
        end;
      finally
        PKCS12_free(LP12);
      end;
    finally
      BIO_free(Lb);  //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
end;

{
  IMPORTANT!!!

  OpenSSL can not handle Unicode file names at all.  On Posix systems, UTF8 File
  names can be used with OpenSSL.  The Windows operating system does not accept
  UTF8 file names at all so we have our own routines that will handle Unicode
  filenames.   Most of this section of code is based on code in the OpenSSL .DLL
  which is copyrighted by the OpenSSL developers.  Some of it is translated into
  Pascal and made some modifications so that it will handle Unicode filenames.
}

{$IFDEF STRING_IS_UNICODE} { UCS-2 implied }
{$IFDEF WINDOWS}
function TaurusTLS_unicode_X509_load_cert_crl_file(ctx: PX509_LOOKUP;
  const AFileName: String; const _type: TIdC_INT): TIdC_INT; forward;
function TaurusTLS_unicode_X509_load_cert_file(ctx: PX509_LOOKUP;
  const AFileName: String; _type: TIdC_INT): TIdC_INT; forward;

{
  This is for some file lookup definitions for a LOOKUP method that
  uses Unicode filenames instead of ASCII or UTF8.  It is not meant
  to be portable at all.
}

function by_TaurusTLS_unicode_file_ctrl(ctx: PX509_LOOKUP; cmd: TIdC_INT;
  const argc: PAnsiChar; argl: TIdC_LONG; var ret: PIdAnsiChar): TIdC_INT; cdecl; //FI:O804 - method parameter is declared but never used.
{$IFNDEF USE_INLINE_VAR}
var
  LFileName: String;
{$ENDIF}
begin
  case cmd of
    X509_L_FILE_LOAD:
      begin
{$IFDEF USE_INLINE_VAR}
        var
          LFileName: String;
{$ENDIF}
          // Note that typecasting an AnsiChar as a WideChar below is normally a crazy
          // thing to do.  The thing is that the TaurusTLS API is based on PAnsiChar, and
          // we are writing this function just for Unicode filenames.  argc is actually
          // a PWideChar that has been coerced into a PAnsiChar so it can pass through
          // OpenSSL APIs...
        case argl of
          X509_FILETYPE_DEFAULT:
            begin
              LFileName := GetEnvironmentVariable
                (AnsiStringToString(X509_get_default_cert_file_env));
              if LFileName = '' then
              begin
                LFileName := AnsiStringToString(X509_get_default_cert_file);
              end;
              Result := Ord(TaurusTLS_unicode_X509_load_cert_crl_file(ctx, LFileName,
                X509_FILETYPE_PEM) <> 0);
              if Result = 0 then
              begin
                X509err(X509_F_BY_FILE_CTRL, X509_R_LOADING_DEFAULTS);
              end;
            end;
          X509_FILETYPE_PEM:
            begin
              LFileName := PWideChar(Pointer(argc));
              Result := Ord(TaurusTLS_unicode_X509_load_cert_crl_file(ctx, LFileName,
                X509_FILETYPE_PEM) <> 0);
            end;
        else
          LFileName := PWideChar(Pointer(argc));
          Result := Ord(TaurusTLS_unicode_X509_load_cert_file(ctx, LFileName,
            TIdC_INT(argl)) <> 0); // PALOFF STWA6-Possible bad typecast
        end;
      end;
  else
    Result := 0;
  end;
end;

function TaurusTLS_unicode_X509_load_cert_file(ctx: PX509_LOOKUP;
  const AFileName: String; _type: TIdC_INT): TIdC_INT;
var
  LM: TMemoryStream;  //PALOFF - Created and freed objects
  Lin: PBIO;
  LX: PX509;
  i, count: Integer;
begin
  Result := 0;
  count := 0;

  if AFileName = '' then
  begin
    Result := 1;
    Exit;
  end;

  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    X509err(X509_F_X509_LOAD_CERT_FILE, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;

  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    Lin := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(Lin) then
    begin
      X509err(X509_F_X509_LOAD_CERT_FILE, ERR_R_SYS_LIB);
      Exit;
    end;
    try
      case _type of
        X509_FILETYPE_PEM:
          begin
            repeat
              LX := PEM_read_bio_X509_AUX(Lin, nil, nil, nil);
              if not Assigned(LX) then
              begin
                if (ERR_GET_REASON(ERR_peek_last_error()) = PEM_R_NO_START_LINE)
                  and (count > 0) then
                begin
                  ERR_clear_error();
                  Break;
                end
                else
                begin
                  X509err(X509_F_X509_LOAD_CERT_FILE, ERR_R_PEM_LIB);
                  Exit;
                end;
              end;
              i := X509_STORE_add_cert(X509_LOOKUP_get_store(ctx), LX);
              if i = 0 then
              begin
                Exit;
              end;
              Inc(count);
              X509_free(LX);
            until False; //PALOFF - Condition evaluates to constant value
            Result := count;
          end;
        X509_FILETYPE_ASN1:
          begin
            LX := d2i_X509_bio(Lin, nil);
            if not Assigned(LX) then
            begin
              X509err(X509_F_X509_LOAD_CERT_FILE, ERR_R_ASN1_LIB);
              Exit;
            end;
            i := X509_STORE_add_cert(X509_LOOKUP_get_store(ctx), LX);
            if i = 0 then
            begin
              Exit;
            end;
            Result := i;
          end;
      else
        X509err(X509_F_X509_LOAD_CERT_FILE, X509_R_BAD_X509_FILETYPE);
        Exit;
      end;
    finally
      BIO_free(Lin); //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
end;

function TaurusTLS_unicode_X509_load_cert_crl_file(ctx: PX509_LOOKUP;
  const AFileName: String; const _type: TIdC_INT): TIdC_INT;
var
  LM: TMemoryStream;          //PALOFF - Created and freed objects
  Linf: PSTACK_OF_X509_INFO;  //PALOFF - Local identifiers that possibly are set more than once without referencing in-between

  Litmp: PX509_INFO;
  Lin: PBIO;
  i, count: Integer;
begin
  Result := 0;
  count := 0;
  if _type <> X509_FILETYPE_PEM then
  begin
    Result := TaurusTLS_unicode_X509_load_cert_file(ctx, AFileName, _type);
    Exit;
  end;

  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    X509err(X509_F_X509_LOAD_CERT_CRL_FILE, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;

  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    Lin := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(Lin) then
    begin
      X509err(X509_F_X509_LOAD_CERT_CRL_FILE, ERR_R_SYS_LIB);
      Exit;
    end;
    try
      Linf := PEM_X509_INFO_read_bio(Lin, nil, nil, nil);
    finally
      BIO_free(Lin); //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
  if not Assigned(Linf) then
  begin
    X509err(X509_F_X509_LOAD_CERT_CRL_FILE, ERR_R_PEM_LIB);
    Exit;
  end;

  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  try
    for i := 0 to sk_X509_INFO_num(Linf) - 1 do
    begin
      Litmp := sk_X509_INFO_value(Linf, i);
      if Assigned(Litmp^.x509) then
      begin
        X509_STORE_add_cert(X509_LOOKUP_get_store(ctx), Litmp^.x509);
        Inc(count);
      end;
      if Assigned(Litmp^.crl) then
      begin
        X509_STORE_add_crl(X509_LOOKUP_get_store(ctx), Litmp^.crl);
        Inc(count);
      end;
    end;
  finally
    sk_X509_INFO_pop_free(Linf, @X509_INFO_free);
  end;
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
  Result := count;
end;

procedure TaurusTLS_SSL_load_client_CA_file_err(var VRes: PSTACK_OF_X509_NAME);
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  if Assigned(VRes) then
  begin
    sk_X509_NAME_pop_free(VRes, @X509_NAME_free);
    VRes := nil;
  end;
end;

function TaurusTLS_SSL_load_client_CA_file(const AFileName: String)
  : PSTACK_OF_X509_NAME;
var
  LM: TMemoryStream;    //PALOFF - Created and freed objects
  LB: PBIO;
  Lsk: PSTACK_OF_X509_NAME;
  LX: PX509;
  LXN, LXNDup: PX509_NAME;
  Failed: Boolean;
begin
  Result := nil;
  Failed := False;
  LX := nil;
  Lsk := sk_X509_NAME_new(@xname_cmp);
  if Assigned(Lsk) then
  begin
    try
      LM := TMemoryStream.Create;
      try
        LM.LoadFromFile(AFileName);
      except
        // Surpress exception here since it's going to be called by the OpenSSL .DLL
        // Follow the OpenSSL .DLL Error conventions.
        SSLerr(SSL_F_SSL_LOAD_CLIENT_CA_FILE, ERR_R_SYS_LIB);
        LM.Free;
        Exit;
      end;
      try
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        LB := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        if Assigned(LB) then
        begin
          try
            try
              repeat
                LX := PEM_read_bio_X509(LB, nil, nil, nil);
                if LX = nil then
                begin
                  Break;
                end;
                if not Assigned(Result) then
                begin
                  Result := sk_X509_NAME_new_null;
                  if not Assigned(Result) then
                  begin
                    SSLerr(SSL_F_SSL_LOAD_CLIENT_CA_FILE, ERR_R_MALLOC_FAILURE);
                    Failed := True;
                    Exit;
                  end;
                end;
                LXN := X509_get_subject_name(LX);
                if not Assigned(LXN) then
                begin
                  // error
                  TaurusTLS_SSL_load_client_CA_file_err(Result);
                  Failed := True;
                  Exit;
                end;
                // * check for duplicates */
                LXNDup := X509_NAME_dup(LXN);
                if not Assigned(LXNDup) then
                begin
                  // error
                  TaurusTLS_SSL_load_client_CA_file_err(Result);
                  Failed := True;
                  Exit;
                end;
                if sk_X509_NAME_find(Lsk, LXNDup) >= 0 then
                begin
                  X509_NAME_free(LXNDup);
                end
                else
                begin
                  sk_X509_NAME_push(Lsk, LXNDup);
                  sk_X509_NAME_push(Result, LXNDup);
                end;
                X509_free(LX);
                LX := nil;
              until False;  //PALOFF - Condition evaluates to constant value
            finally
              if Assigned(LX) then
              begin
                X509_free(LX);
              end;
              if Failed and Assigned(Result) then
              begin
                sk_X509_NAME_pop_free(Result, @X509_NAME_free);
                Result := nil;
              end;
            end;
          finally
            BIO_free(LB); //PALOFF - Functions called as procedures
          end;
        end
        else
        begin
          SSLerr(SSL_F_SSL_LOAD_CLIENT_CA_FILE, ERR_R_MALLOC_FAILURE);
        end;
      finally
        FreeAndNil(LM);
      end;
    finally
      sk_X509_NAME_free(Lsk);
    end;
  end
  else
  begin
    SSLerr(SSL_F_SSL_LOAD_CLIENT_CA_FILE, ERR_R_MALLOC_FAILURE);
  end;
  if Assigned(Result) then
  begin
    ERR_clear_error;
  end;
end;

function TaurusTLS_SSL_CTX_use_PrivateKey_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
var
  LM: TMemoryStream;     //PALOFF - Created and freed objects
  b: PBIO;
  LKey: PEVP_PKEY;
  j: TIdC_INT;
begin
  Result := 0;

  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;

  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    b := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(b) then
    begin
      SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, ERR_R_BUF_LIB);
      Exit;
    end;
    try
      case AType of
        SSL_FILETYPE_PEM:
          begin
            j := ERR_R_PEM_LIB;
            LKey := PEM_read_bio_PrivateKey(b, nil,
              SSL_CTX_get_default_passwd_cb(ctx),
              SSL_CTX_get_default_passwd_cb_userdata(ctx));
          end;
        SSL_FILETYPE_ASN1:
          begin
            j := ERR_R_ASN1_LIB;
            LKey := d2i_PrivateKey_bio(b, nil);
          end;
      else
        SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, SSL_R_BAD_SSL_FILETYPE);
        Exit;
      end;
      if not Assigned(LKey) then
      begin
        SSLerr(SSL_F_SSL_CTX_USE_PRIVATEKEY_FILE, j);
        Exit;
      end;
      Result := SSL_CTX_use_PrivateKey(ctx, LKey);
      EVP_PKEY_free(LKey);
    finally
      BIO_free(b); //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
end;

function TaurusTLS_SSL_CTX_use_certificate_chain_file(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
var
  LM: TMemoryStream;  //PALOFF - Created and freed objects
  b: PBIO;
  LX: PX509;
  ca: PX509;
  r: TIdC_INT;
  LErr: TIdC_ULONG;
  LPasswordCallback: pem_password_cb;
  LUserData: Pointer;
begin
  Result := 0;

  ERR_clear_error(); // * clear error stack for
  // * SSL_CTX_use_certificate() */

  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_CHAIN_FILE, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;
  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    b := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(b) then
    begin
      SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_FILE, ERR_R_BUF_LIB);
      Exit;
    end;
    try
      LPasswordCallback := SSL_CTX_get_default_passwd_cb(ctx);
      LUserData := SSL_CTX_get_default_passwd_cb_userdata(ctx);
      LX := PEM_read_bio_X509_AUX(b, nil, LPasswordCallback, LUserData);
      if LX = nil then
      begin
        SSLerr(SSL_F_SSL_CTX_USE_CERTIFICATE_CHAIN_FILE, ERR_R_PEM_LIB);
      end
      else
      begin
        Result := SSL_CTX_use_certificate(ctx, LX);
        if ERR_peek_error() <> 0 then
        begin
          Result := 0; // * Key/certificate mismatch doesn't imply
          // * ret==0 ... */
        end;
        if Result <> 0 then
        begin
          SSL_CTX_clear_chain_certs(ctx);
          repeat
            ca := PEM_read_bio_X509(b, nil, LPasswordCallback, LUserData); //PALOFF - Common subexpression, consider elimination
            if ca = nil then
            begin
              Break;
            end;
            r := SSL_CTX_add0_chain_cert(ctx, ca);
            if r = 0 then
            begin
              X509_free(ca);
              Result := 0;
              Break;
              // goto end;
            end;
            // *
            // * Note that we must not free r if it was successfully added to
            // * the chain (while we must free the main certificate, since its
            // * reference count is increased by SSL_CTX_use_certificate).
            // */
          until False;  //PALOFF - Condition evaluates to constant value
          if ca <> nil then
          begin
            // * When the while loop ends, it's usually just EOF. */
            LErr := ERR_peek_last_error();
            if (ERR_GET_LIB(LErr) = ERR_LIB_PEM) and
              (ERR_GET_REASON(LErr) = PEM_R_NO_START_LINE) then
            begin
              ERR_clear_error();
            end
            else
            begin
              Result := 0; // * some real error */
            end;
          end;
        end;
        // err:
        if LX <> nil then
        begin
          X509_free(LX);
        end;
      end;
    finally
      BIO_free(b); //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
end;

/// <summary>
/// Whether a file name has the shape of an OpenSSL hashed store entry.
/// </summary>
/// <param name="AName">The file name, without its directory.</param>
/// <returns>True for names such as <c>5ad8a5d6.0</c> or <c>5ad8a5d6.r1</c>.</returns>
function IsHashedStoreFileName(const AName: String): Boolean;
var
  I: Integer;
  LStart: Integer;
begin
  Result := False;
  if (Length(AName) < 10) or (AName[9] <> '.') then
  begin
    Exit;
  end;
  for I := 1 to 8 do
  begin
    if not CharInSet(AName[I], ['0'..'9', 'a'..'f', 'A'..'F']) then
    begin
      Exit;
    end;
  end;
  LStart := 10;
  if CharInSet(AName[LStart], ['r', 'R']) then
  begin
    Inc(LStart);
  end;
  if LStart > Length(AName) then
  begin
    Exit;
  end;
  for I := LStart to Length(AName) do
  begin
    if not CharInSet(AName[I], ['0'..'9']) then
    begin
      Exit;
    end;
  end;
  Result := True;
end;

var
  { An X509_LOOKUP_METHOD is NOT reference counted. The X509_LOOKUP that
    X509_STORE_add_lookup builds from it keeps using it for as long as the
    X509_STORE lives, so the method cannot be freed after a load either. One
    instance is therefore shared, and freed when OpenSSL is unloaded or this unit
    is finalized, instead of a new one being created - and leaked - on every
    call. Sharing it also lets X509_STORE_add_lookup find the lookup it already
    added to a store, rather than adding another one on each call. }
  GFileLookupMethod: PX509_LOOKUP_METHOD = nil;
  GFileLookupMethodLock: TCriticalSection = nil;

/// <summary>
/// Returns the shared lookup method for Unicode file names, creating it on
/// first use.
/// </summary>
/// <returns>The shared method, or nil if OpenSSL could not create one.</returns>
function TaurusTLSFileLookupMethod: PX509_LOOKUP_METHOD;
begin
  GFileLookupMethodLock.Acquire;
  try
    if not Assigned(GFileLookupMethod) then
    begin
      GFileLookupMethod := X509_LOOKUP_meth_new('Load file into cache');
      if Assigned(GFileLookupMethod) then
      begin
        X509_LOOKUP_meth_set_ctrl(GFileLookupMethod,
          @by_TaurusTLS_unicode_file_ctrl);
      end;
    end;
    Result := GFileLookupMethod;
  finally
    GFileLookupMethodLock.Release;
  end;
end;

/// <summary>
/// Frees the shared lookup method. Registered as an OpenSSL unloader, so it
/// runs before the library is freed, while the OpenSSL functions are still
/// assigned; a later load then creates a new method rather than using one
/// that lived in the freed library.
/// </summary>
procedure TaurusTLSFreeFileLookupMethod;
begin
  { Unload can be called after this unit is finalized, by a unit finalized
    later; finalization has dealt with the method by then. }
  if not Assigned(GFileLookupMethodLock) then
  begin
    Exit;
  end;
  GFileLookupMethodLock.Acquire;
  try
    if Assigned(GFileLookupMethod) then
    begin
      X509_LOOKUP_meth_free(GFileLookupMethod);
      GFileLookupMethod := nil;
    end;
  finally
    GFileLookupMethodLock.Release;
  end;
end;

/// <summary>
/// Adds a hashed CA directory to a store: through OpenSSL's own lookup when the
/// path can be given to it, otherwise by loading its hashed files through the
/// Unicode file lookup.
/// </summary>
/// <param name="ctx">The store to load into.</param>
/// <param name="APathName">The directory.</param>
/// <returns>1 on success, otherwise 0.</returns>
function TaurusTLS_load_hashed_dir(ctx: PX509_STORE;
  const APathName: String): TIdC_INT;
var
  lookup: PX509_LOOKUP;
  method: PX509_LOOKUP_METHOD;
  LDir: String;
  LFile: String;
  LSearch: TSearchRec;
  LLoaded: Integer;
  LBytes: TBytes;
  LAnsiPath: AnsiString; // PALOFF OPTI10-Managed local variable can be declared inline
begin
  Result := 0;
  { OpenSSL's by_dir lookup takes a narrow path, so it can have the path only
    when the ANSI code page holds every character of it. The round trip catches
    best-fit substitutions ( an accented letter mapped to its base letter ) as
    well as outright '?' replacement. }
  LBytes := TEncoding.ANSI.GetBytes(APathName);
  if TEncoding.ANSI.GetString(LBytes) = APathName then
  begin
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    SetString(LAnsiPath, PIdAnsiChar(PByte(LBytes)), Length(LBytes));
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    Result := X509_STORE_load_locations(ctx, nil, PIdAnsiChar(LAnsiPath));
    Exit;
  end;
  if not DirectoryExists(APathName) then
  begin
    Exit;
  end;
  method := TaurusTLSFileLookupMethod;
  if not Assigned(method) then
  begin
    Exit;
  end;
  lookup := X509_STORE_add_lookup(ctx, method);
  if not Assigned(lookup) then
  begin
    Exit;
  end;
  LDir := IncludeTrailingPathDelimiter(APathName);
  LLoaded := 0;
  if FindFirst(LDir + '*', faAnyFile, LSearch) = 0 then
  begin
    try
      repeat
        { The names OpenSSL's by_dir lookup reads: 8 hex digits, '.', an
          optional 'r' for a CRL, and a sequence number. Anything else in the
          directory is not part of the store. }
        if ((LSearch.Attr and faDirectory) = 0) and
          IsHashedStoreFileName(LSearch.Name) then
        begin
          LFile := LDir + LSearch.Name;
          // The same Unicode hand-off as in TaurusTLS_X509_STORE_load_locations:
          // see the note there.
          if X509_LOOKUP_load_file(lookup, PIdAnsiChar(Pointer(LFile)),
            X509_FILETYPE_PEM) = 1 then
          begin
            Inc(LLoaded);
          end;
        end;
      until FindNext(LSearch) <> 0;
    finally
      FindClose(LSearch);
    end;
  end;
  { A file that failed to load leaves an entry on the error queue that is not
    this call's to report once another file has loaded. }
  if LLoaded > 0 then
  begin
    ERR_clear_error;
    Result := 1;
  end;
end;

function TaurusTLS_X509_STORE_load_locations(ctx: PX509_STORE;
  const AFileName, APathName: String): TIdC_INT;
var
  lookup: PX509_LOOKUP;
  method: PX509_LOOKUP_METHOD; { shared; see GFileLookupMethod }
begin
  Result := 0;
  if AFileName <> '' then
  begin
    method := TaurusTLSFileLookupMethod;
    if not Assigned(method) then
    begin
      Exit;
    end;
    lookup := X509_STORE_add_lookup(ctx, method);
    if not Assigned(lookup) then
    begin
      Exit;
    end;
    // RLebeau: the PAnsiChar(Pointer(...)) cast below looks weird, but it is
    // intentional. X509_LOOKUP_load_file() takes a PAnsiChar as input, but
    // we are using Unicode strings here.  So casting the UnicodeString to a
    // raw Pointer and then passing that to X509_LOOKUP_load_file() as PAnsiChar.
    // TaurusTLS_unicode_X509_LOOKUP_file will cast it back to PWideChar for processing...
    if X509_LOOKUP_load_file(lookup, PIdAnsiChar(Pointer(AFileName)), // PALOFF STWA6-Possible bad typecast
      X509_FILETYPE_PEM) <> 1 then
    begin
      Exit;
    end;
  end;
  if APathName <> '' then
  begin
    { OpenSSL's hashed-directory lookup takes a narrow path. Converted with
      AnsiString(APathName), every character outside the ANSI code page became
      '?', so OpenSSL looked in a directory that does not exist, found no CA
      certificates, and still reported success, because the lookup is lazy.
      TaurusTLS_load_hashed_dir keeps OpenSSL's lookup for a path that survives
      the ANSI round trip, and loads the directory's hashed files through the
      Unicode file lookup otherwise. }
    if TaurusTLS_load_hashed_dir(ctx, APathName) <> 1 then
    begin
      Exit;
    end;
  end;
  if (AFileName = '') and (APathName = '') then
  begin
    Exit;
  end;
  Result := 1;
end;

function TaurusTLS_SSL_CTX_load_verify_locations(ctx: PSSL_CTX;
  const ACAFile, ACAPath: String): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := TaurusTLS_X509_STORE_load_locations(SSL_CTX_get_cert_store(ctx),
    ACAFile, ACAPath);
end;

function TaurusTLS_SSL_CTX_use_DHparams_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
var
  LM: TMemoryStream;   //PALOFF - Created and freed objects
  b: PBIO;
  LDH: PDH;
  j: Integer;
begin
  Result := 0;

  LM := TMemoryStream.Create;
  try
    LM.LoadFromFile(AFileName);
  except
    // Surpress exception here since it's going to be called by the OpenSSL .DLL
    // Follow the OpenSSL .DLL Error conventions.
    SSLerr(SSL_F_SSL3_CTRL, ERR_R_SYS_LIB);
    LM.Free;
    Exit;
  end;

  try
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    b := TaurusTLS_BIO_new_mem_buf(LM.Memory^, LM.Size);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if not Assigned(b) then
    begin
      SSLerr(SSL_F_SSL3_CTRL, ERR_R_BUF_LIB);
      Exit;
    end;
    try
      case AType of
        SSL_FILETYPE_ASN1:
          begin
            j := ERR_R_ASN1_LIB;
            LDH := d2i_DHparams_bio(b, nil);
          end;
        SSL_FILETYPE_PEM:
          begin
            j := ERR_R_DH_LIB;
            LDH := PEM_read_bio_DHparams(b, nil,
              SSL_CTX_get_default_passwd_cb(ctx),
              SSL_CTX_get_default_passwd_cb_userdata(ctx));
          end
      else
        begin
          SSLerr(SSL_F_SSL3_CTRL, SSL_R_BAD_SSL_FILETYPE);
          Exit;
        end;
      end;
      if not Assigned(LDH) then
      begin
        SSLerr(SSL_F_SSL3_CTRL, j);
        Exit;
      end;
      Result := SSL_CTX_set_tmp_dh(ctx, LDH);
      DH_free(LDH);
    finally
      BIO_free(b); //PALOFF - Functions called as procedures
    end;
  finally
    FreeAndNil(LM);
  end;
end;

{$ENDIF} // WINDOWS

{$IFDEF UNIX}

function TaurusTLS_SSL_load_client_CA_file(const AFileName: String)
  : PSTACK_OF_X509_NAME;
{$IFDEF USE_MARSHALLED_PTRS}
var
  M: TMarshaller;
{$ENDIF}
begin
  Result := SSL_load_client_CA_file(
{$IFDEF USE_MARSHALLED_PTRS}
    M.AsUtf8(AFileName).ToPointer
{$ELSE}
    PAnsiChar(UTF8String(AFileName))  //PALOFF - Possible bad typecast -  [AFileName : UnicodeString cast to PAnsiChar]
{$ENDIF}
    );
end;

function TaurusTLS_SSL_CTX_use_PrivateKey_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
{$IFDEF USE_MARSHALLED_PTRS}
var
  M: TMarshaller;
{$ENDIF}
begin
  Result := SSL_CTX_use_PrivateKey_file(ctx,
{$IFDEF USE_MARSHALLED_PTRS}
    M.AsUtf8(AFileName).ToPointer
{$ELSE}
    PAnsiChar(UTF8String(AFileName))  //PALOFF - Possible bad typecast -  [AFileName : UnicodeString cast to PAnsiChar]
{$ENDIF}
    , AType);
end;

function TaurusTLS_SSL_CTX_use_certificate_chain_file(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
{$IFDEF USE_MARSHALLED_PTRS}
var
  M: TMarshaller;
{$ENDIF}
begin
  Result := SSL_CTX_use_certificate_chain_file(ctx,
{$IFDEF USE_MARSHALLED_PTRS}
    M.AsUtf8(AFileName).ToPointer
{$ELSE}
    PAnsiChar(UTF8String(AFileName))  //PALOFF - Possible bad typecast -  [AFileName : UnicodeString cast to PAnsiChar]
{$ENDIF});
end;

{$IFDEF USE_MARSHALLED_PTRS}

function AsUtf8OrNil(var M: TMarshaller; const S: String): Pointer;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  if S <> '' then
  begin
    Result := M.AsUtf8(S).ToPointer;
  end
  else
  begin
    Result := nil;
  end;
end;
{$ENDIF}

function TaurusTLS_X509_STORE_load_locations(ctx: PX509_STORE;
  const AFileName, APathName: String): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
{$IFDEF USE_MARSHALLED_PTRS}
var
  M: TMarshaller;
{$ENDIF}
begin
  // RLebeau 4/18/2010: X509_STORE_load_locations() expects nil pointers
  // for unused values, but casting a string directly to a PAnsiChar
  // always produces a non-nil pointer, which causes X509_STORE_load_locations()
  // to fail. Need to cast the string to an intermediate Pointer so the
  // PAnsiChar cast is applied to the raw data and thus can be nil...
  //
  // RLebeau 8/18/2017: TMarshaller also produces a non-nil TPtrWrapper for
  // an empty string, so need to handle nil specially with marshalled
  // strings as well...
  //
  Result := X509_STORE_load_locations(ctx,
{$IFDEF USE_MARSHALLED_PTRS}
    AsUtf8OrNil(M, AFileName), AsUtf8OrNil(M, APathName)
{$ELSE}
    PIdAnsiChar(Pointer(UTF8String(AFileName))), //PALOFF - Possible bad typecast - [AFileName : UnicodeString cast to PAnsiChar]
    PIdAnsiChar(Pointer(UTF8String(APathName)))  //PALOFF - Possible bad typecast - [APathName : UnicodeString cast to PAnsiChar]
{$ENDIF}
    );
end;

function TaurusTLS_SSL_CTX_load_verify_locations(ctx: PSSL_CTX;
  const ACAFile, ACAPath: String): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  // RLebeau: why are we calling X509_STORE_load_locations() directly
  // instead of just calling SSL_CTX_load_verify_locations() with
  // UTF-8 input?

  // Result := SSL_CTX_load_verify_locations(ctx,
  // {$IFDEF USE_MARSHALLED_PTRS}
  // AsUtf8OrNl(ACAFile),
  // AsUtf8OrNil(ACAPath)
  // {$ELSE}
  // PAnsiChar(Pointer(UTF8String(ACAFile))),
  // PAnsiChar(Pointer(UTF8String(ACAPath)))
  // {$ENDIF}
  // );

  Result := TaurusTLS_X509_STORE_load_locations(SSL_CTX_get_cert_store(ctx),
    ACAFile, ACAPath);
end;

function TaurusTLS_SSL_CTX_use_DHparams_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
var
  b: PBIO;
  LDH: PDH;
  j: Integer;
{$IFDEF USE_MARSHALLED_PTRS}
  M: TMarshaller;
{$ENDIF}
begin
  Result := 0;
  b := BIO_new_file(
{$IFDEF USE_MARSHALLED_PTRS}
    M.AsUtf8(AFileName).ToPointer
{$ELSE}
    PIdAnsiChar(UTF8String(AFileName))  //PALOFF - Possible bad typecast -  [AFileName : UnicodeString cast to PAnsiChar]
{$ENDIF}
    , 'r');
  if Assigned(b) then
  begin
    try
      case AType of
        SSL_FILETYPE_ASN1:
          begin
            j := ERR_R_ASN1_LIB;
            LDH := d2i_DHparams_bio(b, nil);
          end;
        SSL_FILETYPE_PEM:
          begin
            j := ERR_R_DH_LIB;
            LDH := PEM_read_bio_DHparams(b, nil,
              SSL_CTX_get_default_passwd_cb(ctx),
              SSL_CTX_get_default_passwd_cb_userdata(ctx));
          end
      else
        begin
          SSLerr(SSL_F_SSL3_CTRL, SSL_R_BAD_SSL_FILETYPE);
          Exit;
        end;
      end;
      if not Assigned(LDH) then
      begin
        SSLerr(SSL_F_SSL3_CTRL, j);
        Exit;
      end;
      Result := SSL_CTX_set_tmp_dh(ctx, LDH);
      DH_free(LDH);
    finally
      BIO_free(b);  //PALOFF - Functions called as procedures
    end;
  end;
end;

{$ENDIF} // UNIX

{$ELSE} // STRING_IS_UNICODE
{ this conditional section assumes that strings are UTF8 or perhaps use a codepage
  and the calls typically resolve to direct calls to TaurusTLS }

function TaurusTLS_SSL_load_client_CA_file(const AFileName: String)
  : PSTACK_OF_X509_NAME;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := SSL_load_client_CA_file(PIdAnsiChar(AFileName));
end;

function TaurusTLS_SSL_CTX_use_PrivateKey_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := SSL_CTX_use_PrivateKey_file(ctx, PIdAnsiChar(AFileName), AType);
end;

function TaurusTLS_SSL_CTX_use_certificate_chain_file(ctx: PSSL_CTX;
  const AFileName: String): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := SSL_CTX_use_certificate_chain_file(ctx, PIdAnsiChar(AFileName));
end;

function TaurusTLS_X509_STORE_load_locations(ctx: PX509_STORE;
  const AFileName, APathName: String): TIdC_INT;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  // RLebeau 4/18/2010: X509_STORE_load_locations() expects nil pointers
  // for unused values, but casting a string directly to a PAnsiChar
  // always produces a non-nil pointer, which causes X509_STORE_load_locations()
  // to fail. Need to cast the string to an intermediate Pointer so the
  // PAnsiChar cast is applied to the raw data and thus can be nil...
  //
  Result := X509_STORE_load_locations(ctx, PIdAnsiChar(Pointer(AFileName)),
    PIdAnsiChar(Pointer(APathName)));
end;

function TaurusTLS_SSL_CTX_load_verify_locations(ctx: PSSL_CTX;
  const ACAFile, ACAPath: String): TIdC_INT;
begin
  // RLebeau 4/18/2010: X509_STORE_load_locations() expects nil pointers
  // for unused values, but casting a string directly to a PAnsiChar
  // always produces a non-nil pointer, which causes X509_STORE_load_locations()
  // to fail. Need to cast the string to an intermediate Pointer so the
  // PAnsiChar cast is applied to the raw data and thus can be nil...
  //
  Result := SSL_CTX_load_verify_locations(ctx, PIdAnsiChar(Pointer(ACAFile)),
    PIdAnsiChar(Pointer(ACAPath)));
end;

function TaurusTLS_SSL_CTX_use_DHparams_file(ctx: PSSL_CTX; const AFileName: String;
  AType: Integer): TIdC_INT;
var
  b: PBIO;
  LDH: PDH;
  j: Integer;
begin
  Result := 0;
  b := BIO_new_file(PIdAnsiChar(AFileName), 'r');
  if Assigned(b) then
  begin
    try
      case AType of
        SSL_FILETYPE_ASN1:
          begin
            j := ERR_R_ASN1_LIB;
            LDH := d2i_DHparams_bio(b, nil);
          end;
        SSL_FILETYPE_PEM:
          begin
            j := ERR_R_DH_LIB;
            LDH := PEM_read_bio_DHparams(b, nil,
              SSL_CTX_get_default_passwd_cb(ctx),
              SSL_CTX_get_default_passwd_cb_userdata(ctx));
          end
      else
        begin
          SSLerr(SSL_F_SSL3_CTRL, SSL_R_BAD_SSL_FILETYPE);
          Exit;
        end;
      end;
      if not Assigned(LDH) then
      begin
        SSLerr(SSL_F_SSL3_CTRL, j);
        Exit;
      end;
      Result := SSL_CTX_set_tmp_dh(ctx, LDH);
      DH_free(LDH);
    finally
      BIO_free(b); //PALOFF - Functions called as procedures
    end;
  end;
end;

{$ENDIF}

{$IFDEF STRING_IS_UNICODE}
{$IFDEF WINDOWS}

initialization
  GFileLookupMethodLock := TCriticalSection.Create;
  { Registered after the header units, so the loader runs it before theirs, while
    X509_LOOKUP_meth_free is still assigned. }
  Register_SSLUnloader(TaurusTLSFreeFileLookupMethod);

finalization
  { Normally the unloader has already freed the method. If OpenSSL is still
    loaded, free it here. If the library has already gone without the unloader
    running, the method went with it, and calling into the library would fault. }
  if Assigned(GFileLookupMethod) then
  begin
    {$IFNDEF OPENSSL_STATIC_LINK_MODEL}
    if (GetOpenSSLLoader <> nil) and GetOpenSSLLoader.IsLoaded then
    {$ENDIF}
    begin
      X509_LOOKUP_meth_free(GFileLookupMethod);
    end;
    GFileLookupMethod := nil;
  end;
  FreeAndNil(GFileLookupMethodLock);

{$ENDIF}
{$ENDIF}

end.
