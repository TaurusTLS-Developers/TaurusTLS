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
///  Declares classes to Encrypt/Decrypt sensitive configuration values
///  like private keys in memory.
///  </summary>

unit TaurusTLS_Encryptors;
{$I TaurusTLSLinkDefines.inc}

interface

uses
  SysUtils, TaurusTLSHeaders_types,
  TaurusTLSHeaders_evp, TaurusTLSExceptionHandlers, TaurusTLS_Random,
  IdGlobal, IdCTypes;

type
  ///  <summary>
  ///  Exception class indicates error(s) in Encryption cipher configuration
  ///  </summary>
  ///  <seealso cref="TTaurusTLS_Cipher" />
  ETaurusTLSCipherError = class(ETaurusTLSAPICryptoError);
  ///  <summary>
  ///  Exception class indicates error(s) in data Encryption or Decryption
  ///  </summary>
  ///  <seealso cref="TTaurusTLS_CustomEncryptor" />
  ETaurusTLSEncryptorError = class(ETaurusTLSAPICryptoError);
  ///  <summary>
  ///  Exception class indicates that authenticated Decryption failed:
  ///  the encrypted data, the authentication tag, the additional authenticated
  ///  data or the key do not match. No decrypted data is returned.
  ///  </summary>
  ///  <seealso cref="TTaurusTLS_AESGCMEncryptor" />
  ETaurusTLSAuthenticationError = class(ETaurusTLSEncryptorError);

  ///  <summary>
  ///  Manages OpenSSL the <c>cipher algorithm</c> used in
  ///  symmetric Encryption and Decription operations.
  ///  </summary>
  TTaurusTLS_Cipher = class
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private
    FOwnCipher: boolean;
    FCipher: PEVP_CIPHER;
    FBlockSize: TIdC_UINT;
    FKeyLen: TIdC_UINT;
    FIVLen: TIdC_UINT;
    FBlock2P: TIdC_UINT;
    FFlags: TIdC_ULONG;
    FMode: TIdC_INT;
  public
    ///  <summary>
    ///  Initializes the instance internal fileds based on ACipher value
    ///  </summary>
    ///  <param name="ACipher">
    ///  Pointer to the <c>EVP_CIPHER</c> initialized by one of
    ///  <c>EVP_get_cipherbyname()</c>, <c>EVP_get_cipherbynid()</c> or <c>EVP_get_cipherbyobj()</c>
    ///  OpenSSL functions.
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#description" />
    ///  </param>
    ///  <param name="AOwnCipher">
    ///  Indicates whether the <c>TTaurusTLS_Cipher</c> needs to release
    ///  the pointer to <c>EVP_CIPHER</c> structure on destruction or not.
    ///  </param>
    constructor Create(ACipher: PEVP_CIPHER; AOwnCipher: boolean); overload;
    ///  <summary>
    ///  Initializes the instance using a <c>cipher algorithm</c> name registered in the
    ///  <c>OpenSSL</c> library
    ///  </summary>
    ///  <param name="ACipherName"> a Unicode string with a <c>cipher algorithm</c> name
    ///  </param>
    constructor Create(ACipherName: string); overload;
    ///  <summary>
    ///  Initializes the instance using a <c>cipher algorithm</c> name
    ///   registered in the <c>OpenSSL</c> library
    ///  </summary>
    ///  <param name="ACipherName"> a pointer to the null-terminated Ansi string
    ///  with a <c>cipher algorithm</c> name>
    ///  </param>
    constructor Create(ACipherName: PIdAnsiChar); overload;
    ///  <summary>
    ///  Destroys the instance and releases pointer to the <c>EVP_CIPHER</c>
    ///  structure if configured.
    ///  </summary>
    destructor Destroy; override;

    /// <summary>
    ///   Lookups a <c>cipher algorithm</c> by its name, initialize and returns
    ///   the pointer to <c>EVP_CIPHER</c> structure
    /// </summary>
    /// <param name="ACipherName">
    ///   a Unicode string with a <c>cipher algorithm</c> name
    /// </param>
    /// <returns>
    ///   The pointer to <c>EVP_CIPHER</c> structure
    /// </returns>
    /// <remarks>
    ///   The caller code is responcible to release returning pointer to <c>
    ///   EVP_CIPHER</c> structure using OpenSSL function <see
    ///   href="https://docs.openssl.org/3.0/man3/EVP_EncryptInit/">
    ///   EVP_CIPHER_free</see>.
    /// </remarks>
    class function GetCipherByName(ACipherName: string): PEVP_CIPHER;
      overload; static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    /// <summary>
    ///   Lookups a <c>cipher algorithm</c> by its name, initialize and returns
    ///   pointer to <c>EVP_CIPHER</c> structure
    /// </summary>
    /// <param name="ACipherName">
    ///   a pointer to the null-terminated Ansi string with a <c>cipher
    ///   algorithm</c> name
    /// </param>
    /// <returns>
    ///   The pointer to <c>EVP_CIPHER</c> structure
    /// </returns>
    /// <remarks>
    ///   The caller code is responcible to release returning pointer to <c>
    ///   EVP_CIPHER</c> structure using OpenSSL function <see
    ///   href="https://docs.openssl.org/3.0/man3/EVP_EncryptInit/">
    ///   EVP_CIPHER_free</see>.
    /// </remarks>
    class function GetCipherByName(ACipherName: PIdAnsiChar): PEVP_CIPHER;
      overload; static; {$IFDEF USE_INLINE}inline;{$ENDIF}

    ///  <summary>
    ///  Creates <c>array of bytes</c> with length needed to be a <c>Key</c>
    ///  for symmetric Encryption and Decryption operations
    ///  with this <c>cipher algorithm</c>.
    ///  </summary>
    ///  <returns>
    ///  array of <c>random byte</c> values of length to be a <c>Key</c>
    ///  with the cipher.
    ///  </returns>
    function NewKey: TBytes; {$IFDEF USE_INLINE}inline;{$ENDIF}
    ///  <summary>
    ///  Creates <c>array of bytes</c> with length needed to be
    ///  an <c>Initialization Vector</c> for symmetric Encryption and Decryption
    ///  operations with this <c>cipher algorithm</c>.
    ///  </summary>
    ///  <returns>
    ///  array of <c>random byte</c> values of length to be
    ///  an <c>Initialization Vector</c> for symmetric Encryption and Decryption
    ///  operations with this <c>cipher algorithm</c>.
    ///  </returns>
    function NewIV: TBytes; {$IFDEF USE_INLINE}inline;{$ENDIF}

    ///  <summary>
    ///  Returns pointer to <c>EVP_CIPHER</c> structure
    ///  </summary>
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#description" />
    property Cipher: PEVP_CIPHER read FCipher;
    ///  <summary>
    ///  Returns <c>encryption key</c> length required for the
    ///  symmetric Encryption and Decryption operations.
    ///  </summary>
    property KeyLen: TIdC_UINT read FKeyLen;
    ///  <summary>
    ///  Returns <c>initialization vector</c> length required for the
    ///  symmetric Encryption and Decryption operations
    ///  </summary>
    property IVLen: TIdC_UINT read FIVLen;
    ///  <summary>
    ///  Returns <c>encryption block</c> size used in the symmetric Encryption
    ///  and Decryption operations
    ///  </summary>
    property BlockSize: TIdC_UINT read FBlockSize;
    ///  <summary>
    ///  Returns <c>encryption block</c> size value in power of 2
    ///  </summary>
    property BlockPower2: TIdC_UINT read FBlock2P;
    ///  <summary>
    ///  Returns the <c>flags</c> value configured for the <c>cipher algorithm</c>
    ///  </summary>
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#flags" />
    property Flags: TIdC_ULONG read FFlags;
    ///  <summary>
    ///  Returns the <c>mode</c> associated with the <c>cipher algorithm</c>
    ///  </summary>
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#flags" />
    property Mode: TIdC_INT read FMode;
  end;


  ///  <summary>
  ///  The <c>TTaurusTLS_CustomEncryptor</c> class is the base class
  ///  for classes implementing the symmetric Encryption and Decryption operations
  ///  on array of bytes (TBytes).
  ///  </summary>
  TTaurusTLS_CustomEncryptor = class abstract
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private
    FCipher: TTaurusTLS_Cipher;
    FCtx: PEVP_CIPHER_CTX;
    FKey: TBytes;
    FIV: TBytes;

    function GetBlockPower2: TIdC_UINT;
    function GetBlockSize: TIdC_UINT;
    function GetFlags: TIdC_ULONG;
    function GetIVLen: TIdC_UINT;
    function GetKeyLen: TIdC_UINT;
    function GetMode: TIdC_INT;

{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} protected
    ///  <summary>
    ///  Allocates and returns a pointer to <c>Openssl cipher context</c>
    ///  </summary>
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#description" />
    ///  <returns>pointer to <c>OpenSSL EVP_CIPHER_CTX</c> structure.
    ///  </returns>
    function NewContext: PEVP_CIPHER_CTX;
    ///  <summary>
    ///  Returns minimal output buffer size required for the
    ///  symmetric Encryption or Decryption operation.
    ///  </summary>
    ///  <param name="ASize"> Initial buffer size in bytes
    ///  </param>
    ///  <returns>
    ///  A minimal buffer size value for the symmetric Encryption or Decryption operation.
    ///  </returns>
    function GetAdjustedSize(ASize: TIdC_SIZET): TIdC_SIZET;
      {$IFDEF USE_INLINE}inline;{$ENDIF}

    ///  <summary>
    ///  Implements base Decryption functionality can be used by inherited class(es)
    ///  to Decrypt the <c>array of bytes</c> Encryipted with this instance.
    ///  </summary>
    procedure DefaultDecrypt(const ASecret: TBytes; var APlain: TBytes);
    ///  <summary>
    ///  Implements base Encryption functionality can be used by inherited class(es)
    ///  to Encrypt the <c>array of bytes</c>.
    ///  </summary>
    procedure DefaultEncrypt(const APlain: TBytes; var ASecret: TBytes);
    ///  <summary>
    ///  Replaces the random <c>encryption key</c> generated by the constructor
    ///  with a copy of <c>AKey</c>. The previous key is wiped.
    ///  </summary>
    ///  <param name="AKey"> An <c>array of bytes</c> with the <c>encryption key</c>.
    ///  Its length must be equal to <see cref="KeyLen" />.
    ///  </param>
    procedure SetKey(const AKey: TBytes);

    ///  <summary>
    ///  Returns a pointer to <c>Openssl cipher context</c> used by the instance
    ///  </summary>
    property Ctx: PEVP_CIPHER_CTX read FCtx;
    ///  <summary>
    ///  Returns the <c>cipher algorithm</c> used by the instance
    ///  </summary>
    property Cipher: TTaurusTLS_Cipher read FCipher;
    ///  <summary>
    ///  Returns the <c>encryption key</c> used by the instance
    ///  </summary>
    property Key: TBytes read FKey;

  public
    ///  <summary>
    ///  Create the class instance and initialize internal fields
    ///  </summary>
    ///  <param name="ACipher"> An instance of <c>TTaurusTLS_Cipher</c>
    ///  <seealso cref="TTaurusTLS_Cipher" />
    ///  </param>
    constructor Create(ACipher: TTaurusTLS_Cipher);
    ///  <summary>
    ///  Destroys instance and release a pointer to <c>Openssl cipher context</c>,
    ///  and wipes the <c>encryption key</c>.
    ///  </summary>
    destructor Destroy; override;
    ///  <summary>
    ///  Abstract method must be implemented by inherited class(es).
    ///  Implements an symmetric Encryption operation on <c>array of bytes</c>
    ///  </summary>
    ///  <param name="APlain"> An <c>array of bytes</c> should be encrypted.
    ///  </param>
    ///  <param name="AEncrypted"> An <c>array of bytes</c> where Encrypted data
    ///  will be stored.
    ///  <remarks>The size of array is automatically asjustes based on
    ///  the <c>cipher algorithm</c> used.</remarks>
    ///  </param>
    procedure Encrypt(const APlain: TBytes; out AEncrypted: TBytes); virtual; abstract;
    ///  <summary>
    ///  Abstract method must be implemented by inherited class(es).
    ///  Implements an symmetric Decryption operation on <c>array of bytes</c>
    ///  </summary>
    ///  <param name="AEncrypted"> An <c>array of bytes</c> should be decrypted.
    ///  </param>
    ///  <param name="APlain"> An <c>array of bytes</c> where Decrypted data
    ///  will be stored.
    ///  <remarks>The size of array is automatically asjustes based on
    ///  the <c>cipher algorithm</c> used.</remarks>
    ///  </param>
    procedure Decrypt(const AEncrypted: TBytes; out APlain: TBytes); virtual; abstract;

    ///  <summary>
    ///  Returns <c>encryption key</c> length used for the
    ///  symmetric Encryption and Decryption operations.
    ///  </summary>
    property KeyLen: TIdC_UINT read GetKeyLen;
    ///  <summary>
    ///  Returns <c>initialization vector</c> length used for the
    ///  symmetric Encryption and Decryption operations
    ///  </summary>
    property IVLen: TIdC_UINT read GetIVLen;
    ///  <summary>
    ///  Returns <c>encryption block</c> size used in the symmetric Encryption
    ///  and Decryption operations
    ///  </summary>
    property BlockSize: TIdC_UINT read GetBlockSize;
    ///  <summary>
    ///  Returns <c>encryption block</c> size value in power of 2
    ///  </summary>
    property BlockPower2: TIdC_UINT read GetBlockPower2;
    ///  <summary>
    ///  Returns the <c>flags</c> value configured for the <c>cipher algorithm</c>
    ///  </summary>
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#flags" />
    property Flags: TIdC_ULONG read GetFlags;
    ///  <summary>
    ///  Returns the <c>mode</c> associated with the <c>cipher algorithm</c>
    ///  </summary>
    ///  <seealso href="https://docs.openssl.org/3.3/man3/EVP_EncryptInit/#flags" />
    property Mode: TIdC_INT read GetMode;
  end;

  ///  <summary>
  ///  Enum type defines the <c>Advanced Encryption Standard (AES) cipher algorithm</c> family <c>cipher algorithm</c> sizes
  ///  </summary>
  TTaurusTLS_AESKeySize = (
    ///  <summary>
    ///  Advanced Encryption Standard (AES) 128 bits
    ///  </summary>
    aks128,
    ///  <summary>
    ///  Advanced Encryption Standard (AES) 192 bits
    ///  </summary>
    aks192,
    ///  <summary>
    ///  Advanced Encryption Standard (AES) 256 bits
    ///  </summary>
    aks256);
  ///  <summary>
  ///  Enum type defines <c>cipher algorithm</c> encode modes
  ///  </summary>
  TTaurusTLS_EncodeModeWide = (
    ///  <summary>
    ///  Stream Cipher
    ///  </summary>
    emStream=EVP_CIPH_STREAM_CIPHER,
    ///  <summary>
    ///  Electronic Codebook (ECB)
    ///  </summary>
    emECB=EVP_CIPH_ECB_MODE,
    ///  <summary>
    ///  Cipher block chaining (CBC)
    ///  </summary>
    emCBC=EVP_CIPH_CBC_MODE,
    ///  <summary>
    ///  Cipher Feedback (CFB)
    ///  </summary>
    emCFB=EVP_CIPH_CFB_MODE,
    ///  <summary>
    ///  Output Feedback (OFB)
    ///  </summary>
    emOFB=EVP_CIPH_OFB_MODE,
    ///  <summary>
    ///  Counter (CTR)
    ///  </summary>
    emCTR=EVP_CIPH_CTR_MODE,
    ///  <summary>
    ///  Galois/Counter Mode (GCM)
    ///  </summary>
    emGCM=EVP_CIPH_GCM_MODE,
    ///  <summary>
    ///  Counter with Cipher block chaining Message authentication code;
    ///  counter (CCM)
    ///  </summary>
    emCCM=EVP_CIPH_CCM_MODE);
  ///  <summary>
  ///  Enum type defines subset of <c>cipher algorithm</c> encode modes
  ///  from <see cref="emCFB">Cipher Feedback (CFB)</see>
  ///  to <see cref="emCTR">Counter (CTR)</see>
  ///  used by <see cref="TTaurusTLS_SimpleAESEncryptor" /> class.
  ///  </summary>
  TTaurusTLS_SimleAESEncodeMode = emCBC..emCTR;

  ///  <summary>
  ///  Implements symmetric Encryption and Decryption functionality
  ///  using subset of <c>cipher algorithms</c>
  ///  </summary>
  TTaurusTLS_SimpleAESEncryptor = class(TTaurusTLS_CustomEncryptor)
  protected
    ///  <summary>
    ///  Builds the Advanced Encryption Standard (AES) <c>cipher algorithm</c> name using parameters
    ///  </summary>
    ///  <param name="AKeySize">Advanced Encryption Standard (AES) <c>cipher algorithm</c> key size.
    ///  </param>
    ///  <param name="AEncoderMode">Advanced Encryption Standard (AES) <c>cipher algorithm</c> encode mode.
    ///  </param>
    class function BuildCipherName(AKeySize: TTaurusTLS_AESKeySize;
      AEncoderMode: TTaurusTLS_SimleAESEncodeMode): string; static; {$IFDEF USE_INLINE}inline;{$ENDIF}
  public
    ///  <summary>
    ///  Creates instance of <c>TTaurusTLS_SimpleAESEncryptor</c> type
    ///  with provided parameters.
    ///  </summary>
    ///  <param name="AKeySize">Advanced Encryption Standard (AES) <c>cipher algorithm</c> key size.
    ///  </param>
    ///  <param name="AEncoderMode">Advanced Encryption Standard (AES) <c>cipher algorithm</c> encode mode.
    ///  </param>
    constructor Create(AKeySize: TTaurusTLS_AESKeySize;
      AEncoderMode: TTaurusTLS_SimleAESEncodeMode);
    ///  <summary>
    ///  Implements <c>Advanced Encryption Standard (AES)</c> encryption mechanism
    ///  </summary>
    procedure Encrypt(const APlain: TBytes; out AEncrypted: TBytes); override;
    ///  <summary>
    ///  Implements <c>Advanced Encryption Standard (AES)</c> decryption mechanism
    ///  </summary>
    procedure Decrypt(const AEncrypted: TBytes; out APlain: TBytes); override;
  end;

  ///  <summary>
  ///  Implements authenticated symmetric Encryption and Decryption (AEAD)
  ///  using the <c>Advanced Encryption Standard (AES)</c>
  ///  in <c>Galois/Counter Mode (GCM)</c>.
  ///  </summary>
  ///  <remarks>
  ///  <see cref="Encrypt" /> generates a random 12-byte
  ///  <c>initialization vector</c> on every call and returns
  ///  <c>IV (12 bytes) || ciphertext (length of plain data) || tag (16 bytes)</c>.
  ///  The result is 28 bytes longer than the plain data.
  ///  <see cref="Decrypt" /> accepts this layout and raises
  ///  <see cref="ETaurusTLSAuthenticationError" /> when the data was modified;
  ///  it never returns unauthenticated data.
  ///  The optional <c>additional authenticated data (AAD)</c> is authenticated
  ///  but not stored in the result: pass the same AAD to Decrypt.
  ///  The instance shares one cipher context between calls and
  ///  is not thread-safe.
  ///  </remarks>
  TTaurusTLS_AESGCMEncryptor = class(TTaurusTLS_CustomEncryptor)
  public const
    ///  <summary>
    ///  Length in bytes of the <c>initialization vector</c> generated by
    ///  <see cref="Encrypt" />
    ///  </summary>
    cIVLen = 12;
    ///  <summary>
    ///  Length in bytes of the <c>authentication tag</c>
    ///  </summary>
    cTagLen = 16;
    ///  <summary>
    ///  Number of bytes <see cref="Encrypt" /> adds to the plain data
    ///  </summary>
    cOverhead = cIVLen + cTagLen;
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private
    procedure InitCipher(const AIV, AAAD: TBytes; AEncrypt: boolean);
  protected
    ///  <summary>
    ///  Builds the Advanced Encryption Standard (AES) GCM <c>cipher algorithm</c> name
    ///  </summary>
    ///  <param name="AKeySize">Advanced Encryption Standard (AES) <c>cipher algorithm</c> key size.
    ///  </param>
    class function BuildCipherName(AKeySize: TTaurusTLS_AESKeySize): string;
      static; {$IFDEF USE_INLINE}inline;{$ENDIF}
  public
    ///  <summary>
    ///  Creates instance of <c>TTaurusTLS_AESGCMEncryptor</c> type
    ///  with a random <c>encryption key</c>.
    ///  </summary>
    ///  <param name="AKeySize">Advanced Encryption Standard (AES) <c>cipher algorithm</c> key size.
    ///  </param>
    constructor Create(AKeySize: TTaurusTLS_AESKeySize); overload;
    ///  <summary>
    ///  Creates instance of <c>TTaurusTLS_AESGCMEncryptor</c> type
    ///  with the <c>encryption key</c> provided by the caller.
    ///  </summary>
    ///  <param name="AKeySize">Advanced Encryption Standard (AES) <c>cipher algorithm</c> key size.
    ///  </param>
    ///  <param name="AKey">The <c>encryption key</c>: 16, 24 or 32 bytes
    ///  matching <c>AKeySize</c>. The instance keeps a copy.
    ///  </param>
    constructor Create(AKeySize: TTaurusTLS_AESKeySize; const AKey: TBytes); overload;
    ///  <summary>
    ///  Encrypts <c>APlain</c> without additional authenticated data.
    ///  </summary>
    ///  <param name="APlain"> An <c>array of bytes</c> should be encrypted.
    ///  It can be empty.
    ///  </param>
    ///  <param name="AEncrypted"> Receives <c>IV || ciphertext || tag</c>.
    ///  </param>
    procedure Encrypt(const APlain: TBytes; out AEncrypted: TBytes); overload; override;
    ///  <summary>
    ///  Verifies and decrypts data produced by <see cref="Encrypt" />
    ///  without additional authenticated data.
    ///  </summary>
    ///  <param name="AEncrypted"> An <c>array of bytes</c> with
    ///  <c>IV || ciphertext || tag</c>.
    ///  </param>
    ///  <param name="APlain"> Receives the decrypted data.
    ///  </param>
    ///  <exception cref="ETaurusTLSAuthenticationError">
    ///  The data cannot be authenticated.
    ///  </exception>
    procedure Decrypt(const AEncrypted: TBytes; out APlain: TBytes); overload; override;
    ///  <summary>
    ///  Encrypts <c>APlain</c> and authenticates it together with <c>AAAD</c>.
    ///  </summary>
    ///  <param name="APlain"> An <c>array of bytes</c> should be encrypted.
    ///  It can be empty.
    ///  </param>
    ///  <param name="AAAD"> Additional authenticated data. It is not encrypted
    ///  and not part of <c>AEncrypted</c>. It can be empty.
    ///  </param>
    ///  <param name="AEncrypted"> Receives <c>IV || ciphertext || tag</c>.
    ///  </param>
    procedure Encrypt(const APlain, AAAD: TBytes; out AEncrypted: TBytes); reintroduce; overload;
    ///  <summary>
    ///  Verifies and decrypts data produced by <see cref="Encrypt" />
    ///  with additional authenticated data.
    ///  </summary>
    ///  <param name="AEncrypted"> An <c>array of bytes</c> with
    ///  <c>IV || ciphertext || tag</c>.
    ///  </param>
    ///  <param name="AAAD"> The additional authenticated data passed to Encrypt.
    ///  </param>
    ///  <param name="APlain"> Receives the decrypted data.
    ///  </param>
    ///  <exception cref="ETaurusTLSAuthenticationError">
    ///  The data cannot be authenticated.
    ///  </exception>
    procedure Decrypt(const AEncrypted, AAAD: TBytes; out APlain: TBytes); reintroduce; overload;
    ///  <summary>
    ///  Encrypts <c>APlain</c> with an <c>initialization vector</c> provided
    ///  by the caller and returns the ciphertext and the tag separately.
    ///  </summary>
    ///  <param name="AIV"> The <c>initialization vector</c>, 12 bytes recommended.
    ///  It must never be reused with the same key.
    ///  </param>
    ///  <param name="APlain"> An <c>array of bytes</c> should be encrypted.
    ///  It can be empty.
    ///  </param>
    ///  <param name="AAAD"> Additional authenticated data. It can be empty.
    ///  </param>
    ///  <param name="AEncrypted"> Receives the ciphertext, same length as <c>APlain</c>.
    ///  </param>
    ///  <param name="ATag"> Receives the 16-byte <c>authentication tag</c>.
    ///  </param>
    procedure EncryptDetached(const AIV, APlain, AAAD: TBytes;
      out AEncrypted, ATag: TBytes);
    ///  <summary>
    ///  Verifies and decrypts a ciphertext with an <c>initialization vector</c>
    ///  and an <c>authentication tag</c> provided by the caller.
    ///  </summary>
    ///  <param name="AIV"> The <c>initialization vector</c> used to encrypt.
    ///  </param>
    ///  <param name="AEncrypted"> The ciphertext.
    ///  </param>
    ///  <param name="AAAD"> The additional authenticated data used to encrypt.
    ///  </param>
    ///  <param name="ATag"> The 16-byte <c>authentication tag</c>.
    ///  </param>
    ///  <param name="APlain"> Receives the decrypted data.
    ///  </param>
    ///  <exception cref="ETaurusTLSAuthenticationError">
    ///  The data cannot be authenticated.
    ///  </exception>
    procedure DecryptDetached(const AIV, AEncrypted, AAAD, ATag: TBytes;
      out APlain: TBytes);
  end;

  ///  <summary>
  ///  This class implements singleton factory to issue instances of
  ///  <see cref="TTaurusTLS_SimpleAESEncryptor"> type.</see>
  ///  </summary>
  TTaurusTLS_SimpleAESFactory = class
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private class var
    FFactory: TTaurusTLS_SimpleAESFactory;
{$IFDEF DCC}
    FLock: TMultiReadExclusiveWriteSynchronizer;
{$ELSE}
    FLock: TIdCriticalSection;
{$ENDIF}
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict{$ENDIF} private
    FKeySize: TTaurusTLS_AESKeySize;
    FEncodeMode: TTaurusTLS_SimleAESEncodeMode;
    class function GetEncoderMode: TTaurusTLS_SimleAESEncodeMode; static;
    class function GetKeySize: TTaurusTLS_AESKeySize; static;
    class function GetEncodingModeName(AEncoderMode: TTaurusTLS_SimleAESEncodeMode): string;
      static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    class function GetKeySizeName(AKeySize: TTaurusTLS_AESKeySize): string;
      static; {$IFDEF USE_INLINE}inline;{$ENDIF}
  protected const
    // DO NOT LOCALIZE
    cKeySizes: array[TTaurusTLS_AESKeySize] of string = ('128','192','256');
    cEncoderModes: array[TTaurusTLS_SimleAESEncodeMode] of string =
      ('CBC','CFB','OFB','CTR');
    cDefaultKey = aks192;
    cDefaultEncoder = emCFB;
  protected
    class function BuildCipherName(AKeySize: TTaurusTLS_AESKeySize;
      AEncoderMode: TTaurusTLS_SimleAESEncodeMode): string; static;
      {$IFDEF USE_INLINE}inline;{$ENDIF}
    class procedure BeginRead; static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    class procedure BeginWrite; static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    class procedure EndRead; static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    class procedure EndWrite; static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    class function GetFactory: TTaurusTLS_SimpleAESFactory; static;
      {$IFDEF USE_INLINE}inline;{$ENDIF}
    class property Factory: TTaurusTLS_SimpleAESFactory read GetFactory;

{$IFDEF FPC}
  {$WARN 3018 off : Constructor should be public}
{$ENDIF}
    // constructor defined i protected section intentionally
    // the Factory instance can be created only by class Factory methods.
    constructor Create(AKeySize: TTaurusTLS_AESKeySize;
      AEncoderMode: TTaurusTLS_SimleAESEncodeMode);
{$IFDEF FPC}
  {$WARN 3018 on : Constructor should be public}
{$ENDIF}
  public
    ///  <summary>
    ///  Initializes the factory
    ///  </summary>
    class constructor Create;
    ///  <summary>
    ///  Releases resources used by a factory
    ///  </summary>
    class destructor Destroy;
    ///  <summary>
    ///  Changes the factory default <c>cipher algorithm</c> will be used
    ///  in the instances of <seealso cref="TTaurusTLS_SimpleAESEncryptor" /> class
    ///  issed after this call.
    ///  </summary>
    ///  <param name="AKeySize"> An <c>Advanced Encryption Standard (AES) cipher algorithm</c> key size
    ///  </param>
    ///  <param name="AEncoderMode"> An <c>Advanced Encryption Standard (AES) cipher algorithm</c> encode mode
    ///  </param>
    class procedure SetDefaultCipher(AKeySize: TTaurusTLS_AESKeySize;
      AEncoderMode: TTaurusTLS_SimleAESEncodeMode);
    ///  <summary>
    ///  Initializes and issues new instance of <seealso cref="TTaurusTLS_SimpleAESEncryptor" />
    ///  type with defualt <c>Advanced Encryption Standard (AES) cipher algorithm</c>.
    ///  </summary>
    ///  <returns>
    ///  An instance of <seealso cref="TTaurusTLS_SimpleAESEncryptor" /> type.
    ///  </returns>
    class function NewEncryptor: TTaurusTLS_SimpleAESEncryptor; overload;
      static; {$IFDEF USE_INLINE}inline;{$ENDIF}
    ///  <summary>
    ///  Initializes and issues new instance of <seealso cref="TTaurusTLS_SimpleAESEncryptor" />
    ///  type with cpecific <c>Advanced Encryption Standard (AES) cipher algorithm</c>.
    ///  </summary>
    ///  <param name="AKeySize"> An <c>Advanced Encryption Standard (AES) cipher algorithm</c> key size
    ///  </param>
    ///  <param name="AEncoderMode"> An <c>Advanced Encryption Standard (AES) cipher algorithm</c> encode mode
    ///  </param>
    ///  <returns>
    ///  An instance of <seealso cref="TTaurusTLS_SimpleAESEncryptor" /> type.
    ///  </returns>
    class function NewEncryptor(AKeySize: TTaurusTLS_AESKeySize;
      AEncoderMode: TTaurusTLS_SimleAESEncodeMode): TTaurusTLS_SimpleAESEncryptor;
      overload; static; {$IFDEF USE_INLINE}inline;{$ENDIF}

    ///  <summary>
    ///  Returns the encyption key size of default <c>Advanced Encryption Standard (AES) cipher algorithm</c>
    ///  used to issue <seealso cref="TTaurusTLS_SimpleAESEncryptor" /> instances.
    ///  </summary>
    class property DefaultKeySize: TTaurusTLS_AESKeySize read GetKeySize;
    ///  <summary>
    ///  Returns the encyption encode mode of default <c>Advanced Encryption Standard (AES) cipher algorithm</c>
    ///  used to issue <seealso cref="TTaurusTLS_SimpleAESEncryptor" /> instances.
    ///  </summary>
    class property DefaultEncodeMode: TTaurusTLS_SimleAESEncodeMode read GetEncoderMode;
    ///  <summary>
    ///  Returns string representing symbol name of AKeySize property
    ///  </summary>
    class property KeySizeName[AKeySize: TTaurusTLS_AESKeySize]: string
      read GetKeySizeName;
    ///  <summary>
    ///  Returns string representing symbol name of AEncoderMode property
    ///  </summary>
    class property EncodeModeName[AEncoderMode: TTaurusTLS_SimleAESEncodeMode]: string
      read GetEncodingModeName;
  end;

implementation

uses
  TaurusTLSHeaders_evperr, TaurusTLS_Extra_ResourceString;

function OsslSucceeded(AResult: TIdC_INT): boolean;
{$IFDEF USE_INLINE}inline;{$ENDIF}
begin
  Result:=AResult = 1;
end;

function OsslFailed(AResult: TIdC_INT): boolean;
{$IFDEF USE_INLINE}inline;{$ENDIF}
begin
  Result:=AResult <> 1;
end;

procedure WipeBytes(var ABytes: TBytes);
begin
  if Length(ABytes) > 0 then
    FillChar(ABytes[0], Length(ABytes), 0);
end;

{ TOSSLCipher }

constructor TTaurusTLS_Cipher.Create(ACipher: PEVP_CIPHER; AOwnCipher: boolean);

  {$R-}{$Q-}
  function BitsP2(ABytes: NativeUInt): byte; {$IFDEF USE_INLINE}inline;{$ENDIF}
  begin
    Result:=0;
    while ABytes > 1 do
    begin
      Inc(Result);
      ABytes:=ABytes shr 1;
    end;
  end;
  {$Q+}{$R+}

begin
  inherited Create;
  if not Assigned(ACipher) then
     ETaurusTLSCipherError.RaiseWithMessage(REVP_Cipher_NoCipherProvided);
  FCipher:=ACipher;
  FOwnCipher:=AOwnCipher;
  FKeyLen:=EVP_CIPHER_get_key_length(ACipher);
  if FKeyLen = 0 then
    FKeyLen:=EVP_MAX_KEY_LENGTH;
  FIVLen:=EVP_CIPHER_get_iv_length(ACipher);
  if FIVLen = 0 then
    FIVLen:=EVP_MAX_IV_LENGTH;
  FBlockSize:=EVP_CIPHER_get_block_size(ACipher);
  FBlock2P:=BitsP2(FBlockSize);
  FFlags:=EVP_CIPHER_get_flags(ACipher);
  FMode:=EVP_CIPHER_get_mode(ACipher);
end;

constructor TTaurusTLS_Cipher.Create(ACipherName: string);
begin
  Create(GetCipherByName(ACipherName), True);
end;

constructor TTaurusTLS_Cipher.Create(ACipherName: PIdAnsiChar);
begin
  Create(GetCipherByName(ACipherName), True);
end;

destructor TTaurusTLS_Cipher.Destroy;
begin
  if FOwnCipher and Assigned(FCipher) then
    EVP_CIPHER_free(FCipher);
  inherited;
end;

class function TTaurusTLS_Cipher.GetCipherByName(
  ACipherName: PIdAnsiChar): PEVP_CIPHER;
begin
  Result:=EVP_Cipher_fetch(nil, ACipherName, nil);
end;

class function TTaurusTLS_Cipher.GetCipherByName(
  ACipherName: string): PEVP_CIPHER;
var
  lAnsiStr: RawByteString;

begin
  lAnsiStr:=AnsiString(ACipherName); //expicit conversion from Unicode to Ansi string
  Result:=GetCipherByName(PIdAnsiChar(lAnsiStr));
end;

function TTaurusTLS_Cipher.NewIV: TBytes;
begin
  Result:=TTaurusTLS_Random.PublicRandom.Random(IVLen);
end;

function TTaurusTLS_Cipher.NewKey: TBytes;
begin
  Result:=TTaurusTLS_Random.PrivateRandom.Random(KeyLen);
end;

{ TTaurusTLS_CustomEncryptor }

constructor TTaurusTLS_CustomEncryptor.Create(ACipher: TTaurusTLS_Cipher);
begin
  inherited Create;
  if not Assigned(ACipher) then
    raise ETaurusTLSEncryptorError.Create(REVP_EncryptDecrypt_InitNoCipher);
  FCipher:=ACipher;
  FKey:=ACipher.NewKey;
  FIV:=ACipher.NewIV;
  FCtx:=NewContext;
end;

destructor TTaurusTLS_CustomEncryptor.Destroy;
begin
  WipeBytes(FKey);
  EVP_CIPHER_CTX_free(FCtx);
  FreeAndNil(FCipher);
  inherited;
end;

procedure TTaurusTLS_CustomEncryptor.DefaultEncrypt(const APlain: TBytes;
  var ASecret: TBytes);
var
  lLen, lResultLen: TIdC_INT;
  lCipher: PEVP_CIPHER;
  lCtx: PEVP_CIPHER_CTX;

  procedure RaiseException;
  begin
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Encrypt_Error);
  end;

begin
  lLen:=Length(APlain);
  if lLen = 0 then
  begin
    SetLength(ASecret, 0);
    Exit;
  end;
  try
    lCtx := Ctx;
    lCipher := FCipher.Cipher;
    SetLength(ASecret, GetAdjustedSize(lLen));
    if OsslFailed(EVP_CipherInit_ex(lCtx, lCipher, nil, @FKey[0], @FIV[0],
      Ord(True))) then
      RaiseException;
{$IFDEF FPC}
  {$warn 5057 OFF}
{$ENDIF}
    if OsslFailed(EVP_CipherUpdate(lCtx, ASecret[0], lResultLen, APlain[0],
      lLen)) then
{$IFDEF FPC}
  {$warn 5057 ON}
{$ENDIF}
      RaiseException;
    if OsslFailed(EVP_CipherFinal_ex(lCtx, ASecret[lResultLen], lLen)) then
      RaiseException;
    SetLength(ASecret, lResultLen + lLen);
  except
    SetLength(ASecret, 0);
    raise;
  end;
end;

procedure TTaurusTLS_CustomEncryptor.DefaultDecrypt(const ASecret: TBytes;
  var APlain: TBytes);
var
  lLen, lResultLen: TIdC_INT;
  lCipher: PEVP_CIPHER;
  lCtx: PEVP_CIPHER_CTX;

  procedure RaiseException;
  begin
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Decrypt_Error);
  end;

begin
  lLen:=Length(ASecret);
  if lLen = 0 then
  begin
    SetLength(APlain, 0);
    Exit;
  end;
  try
    lCtx := Ctx;
    lCipher := FCipher.Cipher;
    SetLength(APlain, GetAdjustedSize(lLen));
    if OsslFailed(EVP_CipherInit_ex(lCtx, lCipher, nil, @FKey[0], @FIV[0],
      Ord(False))) then
      RaiseException;
{$IFDEF FPC}
  {$warn 5057 OFF}
{$ENDIF}
    if OsslFailed(EVP_CipherUpdate(lCtx, APlain[0], lResultLen, ASecret[0],
      lLen)) then
{$IFDEF FPC}
  {$warn 5057 ON}
{$ENDIF}
      RaiseException;
    if OsslFailed(EVP_CipherFinal_ex(lCtx, APlain[lResultLen], lLen)) then
      RaiseException;
    SetLength(APlain, lResultLen + lLen);
  except
    SetLength(APlain, 0);
    raise;
  end;
end;

function TTaurusTLS_CustomEncryptor.GetAdjustedSize(
  ASize: TIdC_SIZET): TIdC_SIZET;
var
  lBlockSize: TIdC_UINT;
  lBits: TIdC_UINT;

begin
  lBlockSize:=FCipher.BlockSize;
  lBits:=FCipher.BlockPower2;
  Result:=(((ASize+lBlockSize) shr lBits) shl lBits)+lBlockSize;
end;

function TTaurusTLS_CustomEncryptor.GetBlockPower2: TIdC_UINT;
begin
  Result:=FCipher.BlockPower2;
end;

function TTaurusTLS_CustomEncryptor.GetBlockSize: TIdC_UINT;
begin
  Result:=FCipher.BlockSize;
end;

function TTaurusTLS_CustomEncryptor.GetFlags: TIdC_ULONG;
begin
  Result:=FCipher.Flags;
end;

function TTaurusTLS_CustomEncryptor.GetIVLen: TIdC_UINT;
begin
  Result:=FCipher.IVLen;
end;

function TTaurusTLS_CustomEncryptor.GetKeyLen: TIdC_UINT;
begin
  Result:=FCipher.KeyLen;
end;

function TTaurusTLS_CustomEncryptor.GetMode: TIdC_INT;
begin
  Result:=FCipher.Mode;
end;

function TTaurusTLS_CustomEncryptor.NewContext: PEVP_CIPHER_CTX;
begin
  Result:=EVP_CIPHER_CTX_new;
  if not Assigned(Result) then
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_CtxInitError);
end;

procedure TTaurusTLS_CustomEncryptor.SetKey(const AKey: TBytes);
var
  lKeyLen: integer;

begin
  lKeyLen:=KeyLen;
  if Length(AKey) <> lKeyLen then
    ETaurusTLSEncryptorError.RaiseWithMessage(
      Format(REVP_Encryptor_InvalidKeyLen, [lKeyLen, Length(AKey)]));
  WipeBytes(FKey);
  FKey:=Copy(AKey);
end;

{ TTaurusTLS_SimpleAESEncryptor }

constructor TTaurusTLS_SimpleAESEncryptor.Create(AKeySize: TTaurusTLS_AESKeySize;
  AEncoderMode: TTaurusTLS_SimleAESEncodeMode);
begin
  inherited Create(TTaurusTLS_Cipher.Create(
    BuildCipherName(AKeySize, AEncoderMode)));
end;

procedure TTaurusTLS_SimpleAESEncryptor.Encrypt(const APlain: TBytes;
  out AEncrypted: TBytes);
begin
{$IFDEF FPC}
  {$warn 5092 OFF}
{$ENDIF}
  DefaultEncrypt(APlain, AEncrypted);
{$IFDEF FPC}
  {$warn 5092 ON}
{$ENDIF}
end;

procedure TTaurusTLS_SimpleAESEncryptor.Decrypt(const AEncrypted: TBytes;
  out APlain: TBytes);
begin
{$IFDEF FPC}
  {$warn 5092 OFF}
{$ENDIF}
  DefaultDecrypt(AEncrypted, APlain);
{$IFDEF FPC}
  {$warn 5092 ON}
{$ENDIF}
end;

class function TTaurusTLS_SimpleAESEncryptor.BuildCipherName(
  AKeySize: TTaurusTLS_AESKeySize; AEncoderMode: TTaurusTLS_SimleAESEncodeMode): string;
begin
  Result:=TTaurusTLS_SimpleAESFactory.BuildCipherName(AKeySize, AEncoderMode);
end;

{ TTaurusTLS_SimpleAESFactory }

class constructor TTaurusTLS_SimpleAESFactory.Create;
begin
{$IFDEF DCC}
  FLock:=TMultiReadExclusiveWriteSynchronizer.Create;
{$ELSE}
  FLock:=TIdCriticalSection.Create;
{$ENDIF}
end;

constructor TTaurusTLS_SimpleAESFactory.Create(AKeySize: TTaurusTLS_AESKeySize;
  AEncoderMode: TTaurusTLS_SimleAESEncodeMode);
begin
  FKeySize:=AKeySize;
  FEncodeMode:=AEncoderMode;
end;

class destructor TTaurusTLS_SimpleAESFactory.Destroy;
begin
  FreeAndNil(FFactory);
  FreeAndNil(FLock);
end;

class function TTaurusTLS_SimpleAESFactory.BuildCipherName(
  AKeySize: TTaurusTLS_AESKeySize;
  AEncoderMode: TTaurusTLS_SimleAESEncodeMode): string;
begin
  Result:=Format('AES-%s-%s',
    [cKeySizes[AKeySize], cEncoderModes[AEncoderMode]]);
end;

class procedure TTaurusTLS_SimpleAESFactory.BeginRead;
begin
{$IFDEF DCC}
  FLock.BeginRead;
{$ELSE}
  FLock.Enter;
{$ENDIF}
end;

class procedure TTaurusTLS_SimpleAESFactory.BeginWrite;
begin
{$IFDEF DCC}
  FLock.BeginWrite;
{$ELSE}
  FLock.Enter;
{$ENDIF}
end;

class procedure TTaurusTLS_SimpleAESFactory.EndRead;
begin
{$IFDEF DCC}
  FLock.EndRead;
{$ELSE}
  FLock.Leave;
{$ENDIF}
end;

class procedure TTaurusTLS_SimpleAESFactory.EndWrite;
begin
{$IFDEF DCC}
  FLock.EndWrite;
{$ELSE}
  FLock.Leave;
{$ENDIF}
end;

class function TTaurusTLS_SimpleAESFactory.GetFactory: TTaurusTLS_SimpleAESFactory;
begin
  BeginRead;
  try
    if not Assigned(FFactory) then
      SetDefaultCipher(cDefaultKey, cDefaultEncoder);
    Result:=FFactory;
  finally
    EndRead;
  end;
end;

class function TTaurusTLS_SimpleAESFactory.GetKeySize: TTaurusTLS_AESKeySize;
begin
  Result:=GetFactory.FKeySize;
end;

class function TTaurusTLS_SimpleAESFactory.GetEncoderMode: TTaurusTLS_SimleAESEncodeMode;
begin
  Result:=GetFactory.FEncodeMode;
end;

class function TTaurusTLS_SimpleAESFactory.GetKeySizeName(
  AKeySize: TTaurusTLS_AESKeySize): string;
begin
  Result:=cKeySizes[AKeySize];
end;

class function TTaurusTLS_SimpleAESFactory.GetEncodingModeName(
  AEncoderMode: TTaurusTLS_SimleAESEncodeMode): string;
begin
  Result:=cEncoderModes[AEncoderMode];
end;

class function TTaurusTLS_SimpleAESFactory.NewEncryptor: TTaurusTLS_SimpleAESEncryptor;
var
  lFactory: TTaurusTLS_SimpleAESFactory;

begin
  BeginRead;
  try
    lFactory:=GetFactory;
    Result:=NewEncryptor(lFactory.FKeySize, lFactory.FEncodeMode);
  finally
    EndRead;
  end;
end;

class function TTaurusTLS_SimpleAESFactory.NewEncryptor(
  AKeySize: TTaurusTLS_AESKeySize;
  AEncoderMode: TTaurusTLS_SimleAESEncodeMode): TTaurusTLS_SimpleAESEncryptor;
begin
  Result:=TTaurusTLS_SimpleAESEncryptor.Create(AKeySize, AEncoderMode);
end;

class procedure TTaurusTLS_SimpleAESFactory.SetDefaultCipher(
  AKeySize: TTaurusTLS_AESKeySize; AEncoderMode: TTaurusTLS_SimleAESEncodeMode);
begin
  BeginWrite;
  try
    FFactory.Free;
    FFactory:=TTaurusTLS_SimpleAESFactory.Create(AKeySize, AEncoderMode);
  finally
    EndWrite;
  end;
end;

{ TTaurusTLS_AESGCMEncryptor }

class function TTaurusTLS_AESGCMEncryptor.BuildCipherName(
  AKeySize: TTaurusTLS_AESKeySize): string;
begin
  Result:=Format('AES-%s-GCM', [TTaurusTLS_SimpleAESFactory.KeySizeName[AKeySize]]);
end;

constructor TTaurusTLS_AESGCMEncryptor.Create(AKeySize: TTaurusTLS_AESKeySize);
begin
  inherited Create(TTaurusTLS_Cipher.Create(BuildCipherName(AKeySize)));
end;

constructor TTaurusTLS_AESGCMEncryptor.Create(AKeySize: TTaurusTLS_AESKeySize;
  const AKey: TBytes);
begin
  Create(AKeySize);
  SetKey(AKey);
end;

procedure TTaurusTLS_AESGCMEncryptor.Encrypt(const APlain: TBytes;
  out AEncrypted: TBytes);
begin
  Encrypt(APlain, nil, AEncrypted);
end;

procedure TTaurusTLS_AESGCMEncryptor.Decrypt(const AEncrypted: TBytes;
  out APlain: TBytes);
begin
  Decrypt(AEncrypted, nil, APlain);
end;

procedure TTaurusTLS_AESGCMEncryptor.Encrypt(const APlain, AAAD: TBytes;
  out AEncrypted: TBytes);
var
  lIV, lCipherText, lTag: TBytes;
  lCipherLen: integer;

begin
  lIV:=TTaurusTLS_Random.PublicRandom.Random(cIVLen);
  EncryptDetached(lIV, APlain, AAAD, lCipherText, lTag);
  lCipherLen:=Length(lCipherText);
{$IFDEF FPC}
  {$warn 5092 OFF}
{$ENDIF}
  SetLength(AEncrypted, lCipherLen + cOverhead);
{$IFDEF FPC}
  {$warn 5092 ON}
{$ENDIF}
  Move(lIV[0], AEncrypted[0], cIVLen);
  if lCipherLen > 0 then
    Move(lCipherText[0], AEncrypted[cIVLen], lCipherLen);
  Move(lTag[0], AEncrypted[cIVLen + lCipherLen], cTagLen);
end;

procedure TTaurusTLS_AESGCMEncryptor.Decrypt(const AEncrypted, AAAD: TBytes;
  out APlain: TBytes);
var
  lLen, lCipherLen: integer;

begin
  lLen:=Length(AEncrypted);
  if lLen < cOverhead then
    ETaurusTLSAuthenticationError.RaiseWithMessage(
      Format(REVP_Encryptor_DataTooShort, [cOverhead, lLen]));
  lCipherLen:=lLen - cOverhead;
  DecryptDetached(Copy(AEncrypted, 0, cIVLen),
    Copy(AEncrypted, cIVLen, lCipherLen), AAAD,
    Copy(AEncrypted, cIVLen + lCipherLen, cTagLen), APlain);
end;

procedure TTaurusTLS_AESGCMEncryptor.EncryptDetached(const AIV, APlain,
  AAAD: TBytes; out AEncrypted, ATag: TBytes);
var
  lCtx: PEVP_CIPHER_CTX;
  lPlainLen, lOutLen, lFinalLen: TIdC_INT;
  lFinal: TBytes;

begin
  try
    InitCipher(AIV, AAAD, True);
    lCtx:=Ctx;
    lPlainLen:=Length(APlain);
{$IFDEF FPC}
  {$warn 5091 OFF}
  {$warn 5092 OFF}
{$ENDIF}
    SetLength(AEncrypted, lPlainLen);
    SetLength(ATag, cTagLen);
    // GCM writes no output on finalization, the buffer is never filled
    SetLength(lFinal, EVP_MAX_BLOCK_LENGTH);
{$IFDEF FPC}
  {$warn 5092 ON}
  {$warn 5091 ON}
{$ENDIF}
    lOutLen:=0;
    if (lPlainLen > 0) and OsslFailed(EVP_CipherUpdate(lCtx, AEncrypted[0],
      lOutLen, APlain[0], lPlainLen)) then
      ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Encrypt_Error);
    lFinalLen:=0;
    if OsslFailed(EVP_CipherFinal_ex(lCtx, lFinal[0], lFinalLen)) then
      ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Encrypt_Error);
    if OsslFailed(EVP_CIPHER_CTX_ctrl(lCtx, EVP_CTRL_GCM_GET_TAG, cTagLen, //PALOFF - Redundant parentheses
      @ATag[0])) then
      ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Encrypt_Error);
  except
    SetLength(AEncrypted, 0);
    SetLength(ATag, 0);
    raise;
  end;
end;

procedure TTaurusTLS_AESGCMEncryptor.DecryptDetached(const AIV, AEncrypted,
  AAAD, ATag: TBytes; out APlain: TBytes);
var
  lCtx: PEVP_CIPHER_CTX;
  lCipherLen, lOutLen, lFinalLen: TIdC_INT;
  lPlain, lFinal: TBytes;

begin
  if Length(ATag) <> cTagLen then
    ETaurusTLSAuthenticationError.RaiseWithMessage(
      Format(REVP_Encryptor_InvalidTagLen, [cTagLen, Length(ATag)]));
  lCipherLen:=Length(AEncrypted);
{$IFDEF FPC}
  {$warn 5091 OFF}
{$ENDIF}
  // Decrypted data stays in a local buffer until the tag is verified
  SetLength(lPlain, lCipherLen);
  SetLength(lFinal, EVP_MAX_BLOCK_LENGTH);
{$IFDEF FPC}
  {$warn 5091 ON}
{$ENDIF}
  try
    InitCipher(AIV, AAAD, False);
    lCtx:=Ctx;
    lOutLen:=0;
    if (lCipherLen > 0) and OsslFailed(EVP_CipherUpdate(lCtx, lPlain[0],
      lOutLen, AEncrypted[0], lCipherLen)) then
      ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Decrypt_Error);
    if OsslFailed(EVP_CIPHER_CTX_ctrl(lCtx, EVP_CTRL_GCM_SET_TAG, cTagLen, //PALOFF - Redundant parentheses
      @ATag[0])) then
      ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_Decrypt_Error);
    lFinalLen:=0;
    if OsslFailed(EVP_CipherFinal_ex(lCtx, lFinal[0], lFinalLen)) then
      ETaurusTLSAuthenticationError.RaiseWithMessage(
        REVP_Encryptor_AuthenticationFailed);
    APlain:=lPlain;
  except
    WipeBytes(lPlain);
    raise;
  end;
end;

procedure TTaurusTLS_AESGCMEncryptor.InitCipher(const AIV, AAAD: TBytes;
  AEncrypt: boolean);
var
  lCtx: PEVP_CIPHER_CTX;
  lKey: TBytes;
  lAADLen, lOutLen: TIdC_INT;

begin
  if Length(AIV) = 0 then
    ETaurusTLSEncryptorError.RaiseWithMessage(REVP_Encryptor_EmptyIV);
  lCtx:=Ctx;
  lKey:=Key;
  if OsslFailed(EVP_CipherInit_ex(lCtx, Cipher.Cipher, nil, nil, nil,
    Ord(AEncrypt))) then
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_CtxInitError);
  if OsslFailed(EVP_CIPHER_CTX_ctrl(lCtx, EVP_CTRL_GCM_SET_IVLEN, Length(AIV),
    nil)) then
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_CtxInitError);
  if OsslFailed(EVP_CipherInit_ex(lCtx, nil, nil, @lKey[0], @AIV[0], //PALOFF - Redundant parentheses
    Ord(AEncrypt))) then
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_CtxInitError);
  lAADLen:=Length(AAAD);
  lOutLen:=0;
  // An update without output buffer passes the additional authenticated data
  if (lAADLen > 0) and OsslFailed(EVP_CipherUpdate(lCtx, PByte(nil)^,
    lOutLen, AAAD[0], lAADLen)) then
    ETaurusTLSEncryptorError.RaiseException(REVP_Encryptor_CtxInitError);
end;

end.
