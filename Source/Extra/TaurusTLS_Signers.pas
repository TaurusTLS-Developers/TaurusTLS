{******************************************************************************}
{*  TaurusTLS                                                                 *}
{*           https://github.com/JPeterMugaas/TaurusTLS                        *}
{*                                                                            *}
{*  Copyright (c) 2024 - 2025 TaurusTLS Developers, All Rights Reserved       *}
{*                                                                            *}
{* Portions of this software are Copyright (c) 1993 – 2018,                   *}
{* Chad Z. Hower (Kudzu) and the Indy Pit Crew – http://www.IndyProject.org/  *}
{******************************************************************************}
{$I TaurusTLSCompilerDefines.inc}
///  <summary>
///  Declares classes to sign data and to verify signatures with asymmetric
///  keys loaded from PEM, for example <c>RS256</c> (RSASSA-PKCS1-v1_5 with
///  SHA-256) used in JSON Web Tokens.
///  </summary>

unit TaurusTLS_Signers;
{$I TaurusTLSLinkDefines.inc}

interface

uses
  SysUtils,
  TaurusTLSHeaders_types, TaurusTLSExceptionHandlers, TaurusTLS_SSLContainers,
  IdGlobal, IdCTypes;

type
  ///  <summary>
  ///  Exception class indicates error(s) in loading a key from PEM data
  ///  </summary>
  ///  <seealso cref="TTaurusTLS_PKey" />
  ETaurusTLSKeyError = class(ETaurusTLSAPICryptoError);
  ///  <summary>
  ///  Exception class indicates error(s) in signing data
  ///  or in preparing a signature verification
  ///  </summary>
  ///  <seealso cref="TTaurusTLS_Signer" />
  ETaurusTLSSignerError = class(ETaurusTLSAPICryptoError);

  ///  <summary>
  ///  Enum type defines the <c>message digest</c> used to sign data
  ///  and to verify signatures.
  ///  </summary>
  TTaurusTLS_SignDigest = (
    ///  <summary>
    ///  SHA-256, as in <c>RS256</c>, <c>PS256</c> and <c>ES256</c>
    ///  </summary>
    sdSHA256,
    ///  <summary>
    ///  SHA-384, as in <c>RS384</c>, <c>PS384</c> and <c>ES384</c>
    ///  </summary>
    sdSHA384,
    ///  <summary>
    ///  SHA-512, as in <c>RS512</c>, <c>PS512</c> and <c>ES512</c>
    ///  </summary>
    sdSHA512);

  ///  <summary>
  ///  Enum type defines the padding used with <c>RSA</c> keys.
  ///  It is ignored for other key types.
  ///  </summary>
  TTaurusTLS_RSAPadding = (
    ///  <summary>
    ///  RSASSA-PKCS1-v1_5, as in <c>RS256</c>, <c>RS384</c> and <c>RS512</c>
    ///  </summary>
    rpPKCS1,
    ///  <summary>
    ///  RSASSA-PSS with a salt as long as the digest,
    ///  as in <c>PS256</c>, <c>PS384</c> and <c>PS512</c>
    ///  </summary>
    rpPSS);

  ///  <summary>
  ///  Interface provides access to an <c>OpenSSL EVP_PKEY</c> structure.
  ///  The structure is released when the last reference to the interface
  ///  is released.
  ///  </summary>
  ITaurusTLS_PKey = interface
  ['{F909655F-9C56-4B05-82A5-9B4BB1AC91BA}']
    ///  <summary>
    ///  Returns pointer to the <c>EVP_PKEY</c> structure
    ///  </summary>
    function GetPKey: PEVP_PKEY;
    ///  <summary>
    ///  Returns <c>True</c> if the key was loaded from a private key
    ///  and can be used to sign data.
    ///  </summary>
    function GetHasPrivateKey: boolean;
    ///  <summary>
    ///  Returns pointer to the <c>EVP_PKEY</c> structure.
    ///  The pointer is valid as long as the interface instance is referenced.
    ///  </summary>
    property PKey: PEVP_PKEY read GetPKey;
    ///  <summary>
    ///  Returns <c>True</c> if the key was loaded from a private key
    ///  and can be used to sign data.
    ///  </summary>
    property HasPrivateKey: boolean read GetHasPrivateKey;
  end;

  ///  <summary>
  ///  Implements <see cref="ITaurusTLS_PKey" /> interface and loads
  ///  private and public keys from PEM data.
  ///  </summary>
  TTaurusTLS_PKey = class(TInterfacedObject, ITaurusTLS_PKey)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private
    FPKey: PEVP_PKEY;
    FHasPrivateKey: boolean;
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} protected
    ///  <summary>
    ///  Implements <see cref="ITaurusTLS_PKey.GetPKey" /> method
    ///  </summary>
    function GetPKey: PEVP_PKEY;
    ///  <summary>
    ///  Implements <see cref="ITaurusTLS_PKey.GetHasPrivateKey" /> method
    ///  </summary>
    function GetHasPrivateKey: boolean;

    ///  <summary>
    ///  Reads a private key from the PEM data.
    ///  </summary>
    ///  <param name="APem">PEM data with the private key</param>
    ///  <param name="APassphrase">Pointer to the null-terminated
    ///  UTF8-encoded passphrase of an encrypted private key.
    ///  </param>
    class function ReadPrivateKey(const APem: ITaurusTLS_Bytes;
      APassphrase: PIdAnsiChar): ITaurusTLS_PKey; static;
    ///  <summary>
    ///  Converts the <c>APassword</c> to the null-terminated UTF8-encoded
    ///  passphrase, reads a private key from the PEM data and wipes
    ///  the converted passphrase.
    ///  </summary>
    class function ReadPrivateKeyWithPassword(const APem: ITaurusTLS_Bytes;
      const APassword: string): ITaurusTLS_PKey; static;
    ///  <summary>
    ///  Reads a public key from the PEM data.
    ///  </summary>
    class function ReadPublicKey(const APem: ITaurusTLS_Bytes): ITaurusTLS_PKey;
      static;
    ///  <summary>
    ///  Creates a memory <c>BIO</c> for the PEM data
    ///  </summary>
    class function NewPemBio(const APem: ITaurusTLS_Bytes): ITaurusTLS_Bio;
      static;
    ///  <summary>
    ///  Converts the <c>AStr</c> to the UTF8-encoded <c>array of bytes</c>
    ///  and wipes intermediate copies of it.
    ///  </summary>
    class function ToUTF8Bytes(const AStr: string;
      AWithTrailingNull: boolean): TBytes; static;
  public
    ///  <summary>
    ///  Creates the instance and takes ownership of the <c>EVP_PKEY</c>
    ///  structure.
    ///  </summary>
    ///  <param name="APKey">Pointer to the <c>EVP_PKEY</c> structure.
    ///  It is released when the instance is destroyed.
    ///  </param>
    ///  <param name="AHasPrivateKey">Indicates whether the <c>APKey</c>
    ///  holds a private key.
    ///  </param>
    constructor Create(APKey: PEVP_PKEY; AHasPrivateKey: boolean);
    ///  <summary>
    ///  Destroys the instance and releases the <c>EVP_PKEY</c> structure.
    ///  </summary>
    destructor Destroy; override;

    ///  <summary>
    ///  Loads a private key from PEM data kept in an instance of
    ///  <see cref="ITaurusTLS_Bytes" />, for example a
    ///  <see cref="TTaurusTLS_BytesVault" /> that keeps the PEM data encrypted
    ///  in memory.
    ///  </summary>
    ///  <param name="APem">PEM data with a private key: <c>PRIVATE KEY</c>,
    ///  <c>ENCRYPTED PRIVATE KEY</c>, <c>RSA PRIVATE KEY</c> or
    ///  <c>EC PRIVATE KEY</c>.
    ///  </param>
    ///  <param name="APassphrase">Passphrase of an encrypted private key,
    ///  or <c>nil</c> if the private key is not encrypted.
    ///  </param>
    ///  <returns>The private key</returns>
    ///  <exception cref="ETaurusTLSKeyError">The PEM data is empty,
    ///  is not a private key, or the passphrase is wrong.
    ///  </exception>
    class function LoadPrivateKey(const APem: ITaurusTLS_Bytes;
      const APassphrase: ITaurusTLS_PassphraseVault = nil): ITaurusTLS_PKey;
      overload; static;
    ///  <summary>
    ///  Loads a private key from PEM data in an <c>array of bytes</c>.
    ///  </summary>
    ///  <param name="APem">PEM data with a private key. The content is not
    ///  copied and not wiped; the caller owns it.
    ///  </param>
    ///  <param name="APassword">Password of an encrypted private key,
    ///  or empty string if the private key is not encrypted.
    ///  </param>
    ///  <returns>The private key</returns>
    ///  <exception cref="ETaurusTLSKeyError">The PEM data is empty,
    ///  is not a private key, or the password is wrong.
    ///  </exception>
    class function LoadPrivateKey(const APem: TBytes;
      const APassword: string = ''): ITaurusTLS_PKey; overload; static;
    ///  <summary>
    ///  Loads a private key from PEM text.
    ///  </summary>
    ///  <param name="APem">PEM text with a private key. The copy made
    ///  for <c>OpenSSL</c> is wiped after the key is loaded.
    ///  </param>
    ///  <param name="APassword">Password of an encrypted private key,
    ///  or empty string if the private key is not encrypted.
    ///  </param>
    ///  <returns>The private key</returns>
    ///  <exception cref="ETaurusTLSKeyError">The PEM text is empty,
    ///  is not a private key, or the password is wrong.
    ///  </exception>
    class function LoadPrivateKey(const APem: string;
      const APassword: string = ''): ITaurusTLS_PKey; overload; static;
    ///  <summary>
    ///  Loads a public key (<c>PUBLIC KEY</c>) from PEM data kept in an
    ///  instance of <see cref="ITaurusTLS_Bytes" />.
    ///  </summary>
    ///  <exception cref="ETaurusTLSKeyError">The PEM data is empty or
    ///  is not a public key.
    ///  </exception>
    class function LoadPublicKey(const APem: ITaurusTLS_Bytes): ITaurusTLS_PKey;
      overload; static;
    ///  <summary>
    ///  Loads a public key (<c>PUBLIC KEY</c>) from PEM data in an
    ///  <c>array of bytes</c>.
    ///  </summary>
    ///  <exception cref="ETaurusTLSKeyError">The PEM data is empty or
    ///  is not a public key.
    ///  </exception>
    class function LoadPublicKey(const APem: TBytes): ITaurusTLS_PKey;
      overload; static;
    ///  <summary>
    ///  Loads a public key (<c>PUBLIC KEY</c>) from PEM text.
    ///  </summary>
    ///  <exception cref="ETaurusTLSKeyError">The PEM text is empty or
    ///  is not a public key.
    ///  </exception>
    class function LoadPublicKey(const APem: string): ITaurusTLS_PKey;
      overload; static;
  end;

  ///  <summary>
  ///  Signs data and verifies signatures with an <see cref="ITaurusTLS_PKey" />
  ///  using <c>EVP_DigestSign</c> and <c>EVP_DigestVerify</c>.
  ///  </summary>
  ///  <remarks>
  ///  <para>
  ///  <c>RS256</c> is an <c>RSA</c> key with <c>sdSHA256</c> and
  ///  <c>rpPKCS1</c>; <c>PS256</c> is an <c>RSA</c> key with <c>sdSHA256</c>
  ///  and <c>rpPSS</c>. With an <c>EC</c> key the signature is
  ///  a DER-encoded <c>ECDSA-Sig-Value</c>, not the raw <c>r||s</c> form
  ///  that JSON Web Signatures use.
  ///  </para>
  ///  <para>
  ///  <see cref="Sign" /> and <see cref="Verify" /> create their own
  ///  <c>OpenSSL</c> context on every call and only read the key.
  ///  </para>
  ///  </remarks>
  TTaurusTLS_Signer = class
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private
    FKey: ITaurusTLS_PKey;
    FDigest: TTaurusTLS_SignDigest;
    FRSAPadding: TTaurusTLS_RSAPadding;
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} protected
    ///  <summary>
    ///  Allocates and returns a pointer to <c>OpenSSL EVP_MD_CTX</c>
    ///  </summary>
    function NewContext: PEVP_MD_CTX;
    ///  <summary>
    ///  Initializes the context for a signing or a verifying operation.
    ///  </summary>
    procedure InitContext(ACtx: PEVP_MD_CTX; ASign: boolean);
    ///  <summary>
    ///  Configures the <c>RSASSA-PSS</c> padding in the key context.
    ///  </summary>
    procedure SetPSSPadding(APKeyCtx: PEVP_PKEY_CTX);
    ///  <summary>
    ///  Fetches the <c>EVP_MD</c> structure of the <see cref="Digest" />.
    ///  The caller releases it with <c>EVP_MD_free</c>.
    ///  </summary>
    function FetchMD: PEVP_MD;
    ///  <summary>
    ///  Signs the data with an initialized context.
    ///  </summary>
    function DigestSign(ACtx: PEVP_MD_CTX; const AData: TBytes): TBytes;
  public
    ///  <summary>
    ///  Creates the instance.
    ///  </summary>
    ///  <param name="AKey">A private key to sign and verify, or a public key
    ///  to verify only.
    ///  </param>
    ///  <param name="ADigest">The <c>message digest</c></param>
    ///  <param name="ARSAPadding">The padding used with an <c>RSA</c> key</param>
    ///  <exception cref="ETaurusTLSSignerError"><c>AKey</c> is <c>nil</c>.
    ///  </exception>
    constructor Create(const AKey: ITaurusTLS_PKey;
      ADigest: TTaurusTLS_SignDigest = sdSHA256;
      ARSAPadding: TTaurusTLS_RSAPadding = rpPKCS1);
    ///  <summary>
    ///  Signs the data.
    ///  </summary>
    ///  <param name="AData">The data to sign</param>
    ///  <returns>The signature</returns>
    ///  <exception cref="ETaurusTLSSignerError">The key is a public key,
    ///  or <c>OpenSSL</c> failed to sign.
    ///  </exception>
    ///  <exception cref="ETaurusTLSAlgorithmNotFound">The digest is not
    ///  available.
    ///  </exception>
    function Sign(const AData: TBytes): TBytes;
    ///  <summary>
    ///  Verifies the signature of the data.
    ///  </summary>
    ///  <param name="AData">The signed data</param>
    ///  <param name="ASignature">The signature to verify</param>
    ///  <returns><c>True</c> if the signature is valid, <c>False</c> if it
    ///  is not or if it could not be checked.
    ///  </returns>
    ///  <exception cref="ETaurusTLSSignerError">The context could not be
    ///  initialized with the key, the digest and the padding.
    ///  </exception>
    ///  <exception cref="ETaurusTLSAlgorithmNotFound">The digest is not
    ///  available.
    ///  </exception>
    function Verify(const AData, ASignature: TBytes): boolean;

    ///  <summary>
    ///  Returns the key used to sign and to verify
    ///  </summary>
    property Key: ITaurusTLS_PKey read FKey;
    ///  <summary>
    ///  Returns the <c>message digest</c> used to sign and to verify
    ///  </summary>
    property Digest: TTaurusTLS_SignDigest read FDigest;
    ///  <summary>
    ///  Returns the padding used with an <c>RSA</c> key
    ///  </summary>
    property RSAPadding: TTaurusTLS_RSAPadding read FRSAPadding;
  end;

implementation

uses
  TaurusTLSHeaders_evp, TaurusTLSHeaders_pem, TaurusTLSHeaders_err,
  TaurusTLS_SSLContainersHelpers, TaurusTLS_Extra_ResourceString;

const
  // DO NOT LOCALIZE
  cNoPassphrase: PIdAnsiChar = '';
  cRSAPaddingMode = 'rsa_padding_mode';
  cRSAPaddingPSS = 'pss';
  cRSAPSSSaltLen = 'rsa_pss_saltlen';
  cRSAPSSSaltLenDigest = 'digest';
  cDigestNames: array[TTaurusTLS_SignDigest] of PIdAnsiChar =
    ('SHA256', 'SHA384', 'SHA512');
  cDigestNotFound: array[TTaurusTLS_SignDigest] of
    ETaurusTLSAlgorithmNotFoundClass = (ETaurusTLSSHA256NotFound,
    ETaurusTLSSHA384NotFound, ETaurusTLSSHA512NotFound);

function OsslFailed(AResult: TIdC_INT): boolean;
{$IFDEF USE_INLINE}inline;{$ENDIF}
begin
  Result:=AResult <> 1;
end;

// Removes the errors added since ERR_set_mark, or all errors if the queue
// was empty when the mark was set, so no stale error is left for the next
// OpenSSL call.
procedure ReleaseErrorMark(AMarked: boolean);
begin
  if AMarked then
    ERR_pop_to_mark // PALOFF - Functions called as procedures
  else
    ERR_clear_error;
end;

function DataPtr(const AData: TBytes): PByte; {$IFDEF USE_INLINE}inline;{$ENDIF}
begin
  if Length(AData) = 0 then
    Result:=nil
  else
    Result:=@AData[0];
end;

{ TTaurusTLS_PKey }

constructor TTaurusTLS_PKey.Create(APKey: PEVP_PKEY; AHasPrivateKey: boolean);
begin
  inherited Create;
  // Assert is added intentionally to avoid this class improper usage.
  Assert(Assigned(APKey),
    ClassName+'.Create: parameter APKey must not be ''nil''.');
  FPKey:=APKey;
  FHasPrivateKey:=AHasPrivateKey;
end;

destructor TTaurusTLS_PKey.Destroy;
begin
  if Assigned(FPKey) then
    EVP_PKEY_free(FPKey);
  inherited;
end;

function TTaurusTLS_PKey.GetPKey: PEVP_PKEY;
begin
  Result:=FPKey;
end;

function TTaurusTLS_PKey.GetHasPrivateKey: boolean;
begin
  Result:=FHasPrivateKey;
end;

class function TTaurusTLS_PKey.LoadPrivateKey(const APem: ITaurusTLS_Bytes;
  const APassphrase: ITaurusTLS_PassphraseVault): ITaurusTLS_PKey;
var
  lPassphrase: ITaurusTLS_Passphrase;

begin
  if not Assigned(APassphrase) then
  begin
    Result:=ReadPrivateKey(APem, cNoPassphrase);
    Exit;
  end;
  // lPassphrase keeps the decrypted passphrase until the key is read,
  // releasing it wipes the decrypted copy.
  lPassphrase:=APassphrase.Passphrase;
  Result:=ReadPrivateKey(APem, lPassphrase.PassphraseStr);
end;

class function TTaurusTLS_PKey.LoadPrivateKey(const APem: TBytes;
  const APassword: string): ITaurusTLS_PKey;
var
  lPem: ITaurusTLS_Bytes;

begin
  lPem:=TTaurusTLS_Bytes.Create(APem);
  Result:=ReadPrivateKeyWithPassword(lPem, APassword);
end;

class function TTaurusTLS_PKey.LoadPrivateKey(const APem: string;
  const APassword: string): ITaurusTLS_PKey;
var
  lPem: ITaurusTLS_Bytes;

begin
  lPem:=TTaurusTLS_WipingBytes.Create(ToUTF8Bytes(APem, False));
  Result:=ReadPrivateKeyWithPassword(lPem, APassword);
end;

class function TTaurusTLS_PKey.LoadPublicKey(
  const APem: ITaurusTLS_Bytes): ITaurusTLS_PKey;
begin
  Result:=ReadPublicKey(APem);
end;

class function TTaurusTLS_PKey.LoadPublicKey(
  const APem: TBytes): ITaurusTLS_PKey;
var
  lPem: ITaurusTLS_Bytes;

begin
  lPem:=TTaurusTLS_Bytes.Create(APem);
  Result:=ReadPublicKey(lPem);
end;

class function TTaurusTLS_PKey.LoadPublicKey(
  const APem: string): ITaurusTLS_PKey;
var
  lPem: ITaurusTLS_Bytes;

begin
  lPem:=TTaurusTLS_Bytes.Create(ToUTF8Bytes(APem, False));
  Result:=ReadPublicKey(lPem);
end;

class function TTaurusTLS_PKey.ReadPrivateKeyWithPassword(
  const APem: ITaurusTLS_Bytes; const APassword: string): ITaurusTLS_PKey;
var
  lPassphrase: TBytes;

begin
  lPassphrase:=ToUTF8Bytes(APassword, True);
  try
    Result:=ReadPrivateKey(APem, @lPassphrase[0]);
  finally
    TWiper.Wipe(lPassphrase);
  end;
end;

class function TTaurusTLS_PKey.ReadPrivateKey(const APem: ITaurusTLS_Bytes;
  APassphrase: PIdAnsiChar): ITaurusTLS_PKey;
var
  lBio: ITaurusTLS_Bio;
  lPKey: PEVP_PKEY;
  lMarked: boolean;

begin
  lMarked:=ERR_set_mark() = 1;
  try
    lBio:=NewPemBio(APem);
    // A passphrase is always passed: with a nil passphrase OpenSSL asks for
    // it on the console when the private key is encrypted.
    lPKey:=PEM_read_bio_PrivateKey(lBio.Bio, nil, nil, APassphrase);
    if not Assigned(lPKey) then
      ETaurusTLSKeyError.RaiseException(REVP_PKey_PrivateKeyLoadError);
  finally
    ReleaseErrorMark(lMarked);
  end;
  Result:=TTaurusTLS_PKey.Create(lPKey, True);
end;

class function TTaurusTLS_PKey.ReadPublicKey(
  const APem: ITaurusTLS_Bytes): ITaurusTLS_PKey;
var
  lBio: ITaurusTLS_Bio;
  lPKey: PEVP_PKEY;
  lMarked: boolean;

begin
  lMarked:=ERR_set_mark() = 1;
  try
    lBio:=NewPemBio(APem);
    lPKey:=PEM_read_bio_PUBKEY(lBio.Bio, nil, nil, cNoPassphrase);
    if not Assigned(lPKey) then
      ETaurusTLSKeyError.RaiseException(REVP_PKey_PublicKeyLoadError);
  finally
    ReleaseErrorMark(lMarked);
  end;
  Result:=TTaurusTLS_PKey.Create(lPKey, False);
end;

class function TTaurusTLS_PKey.NewPemBio(
  const APem: ITaurusTLS_Bytes): ITaurusTLS_Bio;
begin
  if Assigned(APem) then
    Result:=APem.NewBio
  else
    Result:=nil;
  if not Assigned(Result) then
    ETaurusTLSKeyError.RaiseWithMessage(REVP_PKey_EmptyPem);
  if not Assigned(Result.Bio) then
    ETaurusTLSKeyError.RaiseException(REVP_PKey_BioError);
end;

class function TTaurusTLS_PKey.ToUTF8Bytes(const AStr: string;
  AWithTrailingNull: boolean): TBytes;
var
  lUnicode: UnicodeString;
  lUTF8: UTF8String;
  lLen: integer;

begin
{$IFDEF STRING_IS_UNICODE}
  lUnicode:=AStr;
{$ELSE}
  lUnicode:=UnicodeString(AStr);
{$ENDIF}
  lUTF8:=UTF8Encode(lUnicode);
  try
    lLen:=Length(lUTF8);
    Result:=nil;
    SetLength(Result, lLen+Ord(AWithTrailingNull));
    if lLen > 0 then
      Move(lUTF8[1], Result[0], lLen);
  finally
    TWiper.Wipe(lUTF8);
{$IFNDEF STRING_IS_UNICODE}
    // lUnicode is a converted copy here, not a reference to AStr.
    TWiper.Wipe(lUnicode);
{$ENDIF}
  end;
end;

{ TTaurusTLS_Signer }

constructor TTaurusTLS_Signer.Create(const AKey: ITaurusTLS_PKey;
  ADigest: TTaurusTLS_SignDigest; ARSAPadding: TTaurusTLS_RSAPadding);
begin
  inherited Create;
  if not Assigned(AKey) then
    ETaurusTLSSignerError.RaiseWithMessage(REVP_Signer_NoKey);
  FKey:=AKey;
  FDigest:=ADigest;
  FRSAPadding:=ARSAPadding;
end;

function TTaurusTLS_Signer.Sign(const AData: TBytes): TBytes;
var
  lCtx: PEVP_MD_CTX;
  lMarked: boolean;

begin
  if not FKey.HasPrivateKey then
    ETaurusTLSSignerError.RaiseWithMessage(REVP_Signer_NoPrivateKey);
  lMarked:=ERR_set_mark() = 1;
  try
    lCtx:=NewContext;
    try
      InitContext(lCtx, True);
      Result:=DigestSign(lCtx, AData);
    finally
      EVP_MD_CTX_free(lCtx);
    end;
  finally
    ReleaseErrorMark(lMarked);
  end;
end;

function TTaurusTLS_Signer.Verify(const AData, ASignature: TBytes): boolean;
var
  lCtx: PEVP_MD_CTX;
  lMarked: boolean;

begin
  if Length(ASignature) = 0 then
  begin
    Result:=False;
    Exit;
  end;
  lMarked:=ERR_set_mark() = 1;
  try
    lCtx:=NewContext;
    try
      InitContext(lCtx, False);
      // EVP_DigestVerify returns 0 for a signature that does not match and
      // a negative value for a malformed one; both are an invalid signature.
      Result:=EVP_DigestVerify(lCtx, @ASignature[0], Length(ASignature),
        DataPtr(AData), Length(AData)) = 1;
    finally
      EVP_MD_CTX_free(lCtx);
    end;
  finally
    ReleaseErrorMark(lMarked);
  end;
end;

function TTaurusTLS_Signer.NewContext: PEVP_MD_CTX;
begin
  Result:=EVP_MD_CTX_new;
  if not Assigned(Result) then
    ETaurusTLSSignerError.RaiseException(REVP_Signer_CtxInitError);
end;

procedure TTaurusTLS_Signer.InitContext(ACtx: PEVP_MD_CTX; ASign: boolean);
var
  lMD: PEVP_MD;
  lPKeyCtx: PEVP_PKEY_CTX;
  lResult: TIdC_INT;

begin
  lPKeyCtx:=nil;
  lMD:=FetchMD;
  try
    if ASign then
      lResult:=EVP_DigestSignInit(ACtx, @lPKeyCtx, lMD, nil, FKey.PKey) // PALOFF - Redundant parentheses
    else
      lResult:=EVP_DigestVerifyInit(ACtx, @lPKeyCtx, lMD, nil, FKey.PKey); // PALOFF - Common subexpression, Redundant parentheses
    if OsslFailed(lResult) then
      ETaurusTLSSignerError.RaiseException(REVP_Signer_InitError);
  finally
    EVP_MD_free(lMD);
  end;
  if FRSAPadding = rpPSS then
    SetPSSPadding(lPKeyCtx);
end;

procedure TTaurusTLS_Signer.SetPSSPadding(APKeyCtx: PEVP_PKEY_CTX);
begin
  if EVP_PKEY_CTX_ctrl_str(APKeyCtx, cRSAPaddingMode, cRSAPaddingPSS) <= 0 then
    ETaurusTLSSignerError.RaiseException(REVP_Signer_RSAPaddingError);
  if EVP_PKEY_CTX_ctrl_str(APKeyCtx, cRSAPSSSaltLen,
    cRSAPSSSaltLenDigest) <= 0 then
    ETaurusTLSSignerError.RaiseException(REVP_Signer_RSAPaddingError);
end;

function TTaurusTLS_Signer.FetchMD: PEVP_MD;
begin
  Result:=EVP_MD_fetch(nil, cDigestNames[FDigest], nil);
  if not Assigned(Result) then
    raise cDigestNotFound[FDigest].CreateResMsg;
end;

function TTaurusTLS_Signer.DigestSign(ACtx: PEVP_MD_CTX;
  const AData: TBytes): TBytes;
var
  lData: PByte;
  lDataLen: TIdC_SIZET;
  lLen: TIdC_SIZET;

begin
  lData:=DataPtr(AData);
  lDataLen:=Length(AData);
  lLen:=0;
  if OsslFailed(EVP_DigestSign(ACtx, nil, @lLen, lData, lDataLen)) then // PALOFF - Redundant parentheses
    ETaurusTLSSignerError.RaiseException(REVP_Signer_SignError);
  Result:=nil;
  SetLength(Result, lLen);
  if OsslFailed(EVP_DigestSign(ACtx, @Result[0], @lLen, lData, lDataLen)) then // PALOFF - Redundant parentheses
    ETaurusTLSSignerError.RaiseException(REVP_Signer_SignError);
  SetLength(Result, lLen);
end;

end.
