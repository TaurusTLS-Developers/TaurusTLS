unit TaurusTLS.UT.Encryptors;

interface

uses
  System.SysUtils, DUnitX.TestFramework, DUnitX.Types,
  DUnitX.InternalDataProvider, DUnitX.TestDataProvider,
  IdGlobal, IdCTypes,
  TaurusTLS.UT.TestClasses, TaurusTLSHeaders_types,
  TaurusTLS_Encryptors;

type
  TTaurusTLS_EncodeMode = TTaurusTLS_SimleAESEncodeMode;

  [TestFixture]
  [Category('Ciphers')]
  TCipherFixture = class(TOsslAutoloadFixture)
  private
    FCipher: TTaurusTLS_Cipher;
    FCipherName: string;
  protected
    function GetCipher(ACipherName: string): TTaurusTLS_Cipher;
    procedure DoWithOSSLCipher(AOSSLCipherProc: TProc<PEVP_CIPHER>);
    {currently unused
    function CheckRandomFactor(ABytes: TBytes): NativeInt;
    }

    procedure CheckCipherKeyLen(const ACipherName: string; ALen: TIdC_UINT);
    procedure CheckCipherIVLen(const ACipherName: string; ALen: TIdC_UINT);
    procedure CheckCipherBlockSize(const ACipherName: string; ALen: TIdC_UINT);

  public
    property Cipher[ACipherName: string]: TTaurusTLS_Cipher read GetCipher;

    [Teardown]
    procedure Teardown;
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure GetCipherByNameAnsiPositive(const ACipherName: RawByteString);
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure GetCipherByNameUnicodePositive(const ACipherName: string);
    [TestCase('aes-wrong-name', 'aes-wrong-name')]
    procedure GetCipherByNameUnicodeNegative(const ACipherName: string);
    [TestCase('aes-wrong-name', 'aes-wrong-name')]
    procedure GetCipherByNameAnsiNegative(const ACipherName: RawByteString);
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure NewKey(const ACipherName: string);
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure NewIV(const ACipherName: string);
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure KeyLen(const ACipherName: string);
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure IVLen(const ACipherName: string);
    [AutoNameTestCase('DES3')]
    [AutoNameTestCase('ChaCha20')]
    [AutoNameTestCase('AES-128-CBC-CTS')]
    [AutoNameTestCase('ARIA-256-GCM')]
    [AutoNameTestCase('CAMELLIA-256-CFB')]
    procedure BlockSize(const ACipherName: string);
  end;

  [TestFixture]
  [Category('Encryptor')]
  TSimpleAESEncryptorFixture = class(TOsslAutoloadFixture)
  private var
    FKeySizeNames: array[TTaurusTLS_AESKeySize] of string;
    FEncoderModeNames: array[TTaurusTLS_EncodeMode] of string;

    function CompareBytes(const A, B: TBytes): boolean;
    procedure EncryptDecrypt(AEncryptor: TTaurusTLS_SimpleAESEncryptor;
      ADataSize: NativeUInt); overload;
    function GetKeySizeByName(AKeySizeName: string): TTaurusTLS_AESKeySize;
    function GetEncodingModeByName(AEncoderModeName: string): TTaurusTLS_EncodeMode;
  protected
    property KeySizeByName[AKeySizeName: string]: TTaurusTLS_AESKeySize
      read GetKeySizeByName;
    property EncodingModeByName[AEncoderModeName: string]: TTaurusTLS_EncodeMode
      read GetEncodingModeByName;
  public
    [Setup]
    procedure Setup;
    [Teardown]
    procedure Teardown;

    [AutoNameTestCase('CBC,1')]
    [AutoNameTestCase('CBC,1024')]
    [AutoNameTestCase('CBC,383')]
    [AutoNameTestCase('CFB,1')]
    [AutoNameTestCase('CFB,1024')]
    [AutoNameTestCase('CFB,383')]
    [AutoNameTestCase('CFB,1')]
    [AutoNameTestCase('CFB,1024')]
    [AutoNameTestCase('CFB,383')]
    [AutoNameTestCase('CTR,1')]
    [AutoNameTestCase('CTR,1024')]
    [AutoNameTestCase('CTR,383')]
    procedure TestEncryptor(AEncoderMode: string; ADataSize: NativeUInt);
  end;

  [TestFixture]
  [Category('SimpleAESFactory')]
  TSimpleAESFactoryFixture = class(TOsslAutoloadFixture)
  public
    [Test]
    procedure KeySizeNameAll;
    [Test]
    procedure EncodeModeNameAll;
    [AutoNameTestCase('128,CBC')]
    [AutoNameTestCase('192,CFB')]
    [AutoNameTestCase('256,OFB')]
    procedure NewEncryptor(AKeySizeName, AEncodeMode: string);
    [IgnoreMemoryLeaks] // The singleton intsantiates first time.
    [AutoNameTestCase('128,OFB')]
    [AutoNameTestCase('192,CBC')]
    [AutoNameTestCase('256,CFB')]
    procedure SetDefaultCipher(AKeySizeName, AEncodeMode: string);
    [AutoNameTestCase('128,OFB')]
    [AutoNameTestCase('192,CBC')]
    [AutoNameTestCase('256,CFB')]
    procedure NewEncyptorDefault(AKeySizeName, AEncodeMode: string);
  end;

  [TestFixture]
  [Category('AESGCMEncryptor')]
  TAESGCMEncryptorFixture = class(TOsslAutoloadFixture)
  public type
    TGCMVector = record
      Name: string;
      Key: string;
      IV: string;
      AAD: string;
      Plain: string;
      CipherText: string;
      Tag: string;
    end;
  strict private
    class function BytesToHex(const ABytes: TBytes): string; static;
    class function GetVector(const AName: string): TGCMVector; static;
    class function KeySizeOf(const AKey: TBytes): TTaurusTLS_AESKeySize; static;
    class function NewEncryptor(const AKeySizeName: string): TTaurusTLS_AESGCMEncryptor;
      static;
    class procedure FlipBit(var ABytes: TBytes; AIndex: integer); static;
    procedure CheckAuthenticationFails(AEncryptor: TTaurusTLS_AESGCMEncryptor;
      const AEncrypted, AAAD: TBytes);
  public
    [AutoNameTestCase('TC1')]
    [AutoNameTestCase('TC2')]
    [AutoNameTestCase('TC3')]
    [AutoNameTestCase('TC4')]
    [AutoNameTestCase('TC6')]
    [AutoNameTestCase('TC10')]
    [AutoNameTestCase('TC13')]
    [AutoNameTestCase('TC14')]
    [AutoNameTestCase('TC15')]
    [AutoNameTestCase('TC16')]
    procedure KnownAnswerEncrypt(const AVectorName: string);
    [AutoNameTestCase('TC1')]
    [AutoNameTestCase('TC2')]
    [AutoNameTestCase('TC3')]
    [AutoNameTestCase('TC4')]
    [AutoNameTestCase('TC6')]
    [AutoNameTestCase('TC10')]
    [AutoNameTestCase('TC13')]
    [AutoNameTestCase('TC14')]
    [AutoNameTestCase('TC15')]
    [AutoNameTestCase('TC16')]
    procedure KnownAnswerDecrypt(const AVectorName: string);
    [AutoNameTestCase('128,1')]
    [AutoNameTestCase('128,383')]
    [AutoNameTestCase('192,16')]
    [AutoNameTestCase('192,1024')]
    [AutoNameTestCase('256,15')]
    [AutoNameTestCase('256,1024')]
    procedure RoundTrip(const AKeySizeName: string; ADataSize: NativeUInt);
    [AutoNameTestCase('128')]
    [AutoNameTestCase('192')]
    [AutoNameTestCase('256')]
    procedure RoundTripWithAAD(const AKeySizeName: string);
    [AutoNameTestCase('128')]
    [AutoNameTestCase('192')]
    [AutoNameTestCase('256')]
    procedure CipherProperties(const AKeySizeName: string);
    [Test]
    procedure EmptyPlain;
    [Test]
    procedure OutputLayout;
    [Test]
    procedure UniqueIVPerCall;
    [Test]
    procedure TamperedCipherText;
    [Test]
    procedure TamperedTag;
    [Test]
    procedure TamperedIV;
    [Test]
    procedure TamperedAAD;
    [Test]
    procedure MissingAAD;
    [Test]
    procedure WrongKey;
    [Test]
    procedure TruncatedData;
    [Test]
    procedure DetachedTamperedTag;
    [Test]
    procedure DetachedInvalidTagLength;
    [Test]
    procedure EmptyIV;
    [Test]
    procedure InvalidKeyLength;
    [Test]
    procedure BytesVault;
  end;

implementation

uses
  System.RTTI, System.NetEncoding, System.TypInfo, TaurusTLSHeaders_bio,
  TaurusTLSExceptionHandlers,
  TaurusTLSHeaders_evp, TaurusTLSHeaders_evperr, TaurusTLS_Random,
  TaurusTLS_SSLContainers;

const
  // Test cases from "The Galois/Counter Mode of Operation (GCM)",
  // D. McGrew and J. Viega, Appendix B.
  // DO NOT LOCALIZE
  cGCMKey128 = 'feffe9928665731c6d6a8f9467308308';
  cGCMKey192 = 'feffe9928665731c6d6a8f9467308308feffe9928665731c';
  cGCMKey256 = 'feffe9928665731c6d6a8f9467308308'+
    'feffe9928665731c6d6a8f9467308308';
  cGCMIV = 'cafebabefacedbaddecaf888';
  cGCMAAD = 'feedfacedeadbeeffeedfacedeadbeefabaddad2';
  cGCMPlain60 = 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d'+
    '8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39';
  cGCMPlain64 = cGCMPlain60+'1aafd255';

  cGCMVectors: array[0..9] of TAESGCMEncryptorFixture.TGCMVector = (
    (Name: 'TC1'; Key: '00000000000000000000000000000000';
     IV: '000000000000000000000000'; AAD: ''; Plain: ''; CipherText: '';
     Tag: '58e2fccefa7e3061367f1d57a4e7455a'),
    (Name: 'TC2'; Key: '00000000000000000000000000000000';
     IV: '000000000000000000000000'; AAD: '';
     Plain: '00000000000000000000000000000000';
     CipherText: '0388dace60b6a392f328c2b971b2fe78';
     Tag: 'ab6e47d42cec13bdf53a67b21257bddf'),
    (Name: 'TC3'; Key: cGCMKey128; IV: cGCMIV; AAD: ''; Plain: cGCMPlain64;
     CipherText: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e23'+
       '29aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091'+
       '473f5985';
     Tag: '4d5c2af327cd64a62cf35abd2ba6fab4'),
    (Name: 'TC4'; Key: cGCMKey128; IV: cGCMIV; AAD: cGCMAAD; Plain: cGCMPlain60;
     CipherText: '42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e23'+
       '29aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091';
     Tag: '5bc94fbc3221a5db94fae95ae7121a47'),
    // 60-byte IV
    (Name: 'TC6'; Key: cGCMKey128;
     IV: '9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728'+
       'c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b';
     AAD: cGCMAAD; Plain: cGCMPlain60;
     CipherText: '8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3c'+
       'ca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5';
     Tag: '619cc5aefffe0bfa462af43c1699d050'),
    (Name: 'TC10'; Key: cGCMKey192; IV: cGCMIV; AAD: cGCMAAD; Plain: cGCMPlain60;
     CipherText: '3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b4'+
       '0ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710';
     Tag: '2519498e80f1478f37ba55bd6d27618c'),
    (Name: 'TC13';
     Key: '0000000000000000000000000000000000000000000000000000000000000000';
     IV: '000000000000000000000000'; AAD: ''; Plain: ''; CipherText: '';
     Tag: '530f8afbc74536b9a963b4f1c4cb738b'),
    (Name: 'TC14';
     Key: '0000000000000000000000000000000000000000000000000000000000000000';
     IV: '000000000000000000000000'; AAD: '';
     Plain: '00000000000000000000000000000000';
     CipherText: 'cea7403d4d606b6e074ec5d3baf39d18';
     Tag: 'd0d1c8a799996bf0265b98b5d48ab919'),
    (Name: 'TC15'; Key: cGCMKey256; IV: cGCMIV; AAD: ''; Plain: cGCMPlain64;
     CipherText: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd'+
       '2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'+
       '898015ad';
     Tag: 'b094dac5d93471bdec1a502270e3cc6c'),
    (Name: 'TC16'; Key: cGCMKey256; IV: cGCMIV; AAD: cGCMAAD; Plain: cGCMPlain60;
     CipherText: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd'+
       '2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662';
     Tag: '76fc6ece0f4e1768cddf8853bb2d551b')
  );
  cGCMDataSize = 100;

type
  TSimpleAESEnums = class
  protected const
    // DO NOT LOCALIZE
    cKeySizes: array[TTaurusTLS_AESKeySize] of string = ('128','192','256');
    cIntKeySizes: array[TTaurusTLS_AESKeySize] of cardinal = (128, 192, 256);
    cEncoderModes: array[TTaurusTLS_EncodeMode] of string =
      ('CBC','CFB','OFB','CTR');
  protected
    class function GetKeySizeNameToEnum(AName: string): TTaurusTLS_AESKeySize;
      static;
    class function GetEncodeModeNameToEnum(AName: string): TTaurusTLS_EncodeMode;
      static;
    class function GetEncodeModeToName(AValue: TTaurusTLS_EncodeMode): string;
      static;
    class function GetKeySizeEnumToName(AValue: TTaurusTLS_AESKeySize): string;
      static;
    class function GetKeySizeNameToInt(AValue: TTaurusTLS_AESKeySize): cardinal;
      static;
  public
    class property KeySize[AName: string]: TTaurusTLS_AESKeySize
      read GetKeySizeNameToEnum;
    class property KeySizeName[AValue: TTaurusTLS_AESKeySize]: string
      read GetKeySizeEnumToName;
    class property EncodeMode[AName: string]: TTaurusTLS_EncodeMode
      read GetEncodeModeNameToEnum;
    class property EncodeModeName[AValue: TTaurusTLS_EncodeMode]: string
      read GetEncodeModeToName;
    class property KeySizeInt[AValue: TTaurusTLS_AESKeySize]: cardinal
      read GetKeySizeNameToInt;
  end;

class function TSimpleAESEnums.GetEncodeModeNameToEnum(
  AName: string): TTaurusTLS_EncodeMode;
var
  lMode: TTaurusTLS_EncodeMode;
begin
  for lMode:=Low(TTaurusTLS_EncodeMode) to High(TTaurusTLS_EncodeMode) do
    if AName.CompareTo(cEncoderModes[lMode]) = 0 then
      Exit(lMode);
  Result:=Low(TTaurusTLS_EncodeMode); // never used: Assert.Fail always raises
  Assert.FailFmt('Unable to convert string value ''%s'' to the value '+
    'of ''TTaurusTLS_EncodeMode'' type.', [AName]);
end;

class function TSimpleAESEnums.GetEncodeModeToName(
  AValue: TTaurusTLS_EncodeMode): string;
begin
  Result:=cEncoderModes[AValue];
end;

class function TSimpleAESEnums.GetKeySizeEnumToName(
  AValue: TTaurusTLS_AESKeySize): string;
begin
  Result:=cKeySizes[AValue];
end;

class function TSimpleAESEnums.GetKeySizeNameToEnum(
  AName: string): TTaurusTLS_AESKeySize;
var
  lKeySize: TTaurusTLS_AESKeySize;
begin
  for lKeySize:=Low(TTaurusTLS_AESKeySize) to High(TTaurusTLS_AESKeySize) do
    if AName.CompareTo(cKeySizes[lKeySize]) = 0 then
      Exit(lKeySize);
  Result:=Low(TTaurusTLS_AESKeySize); // never used: Assert.Fail always raises
  Assert.FailFmt('Unable to convert string value ''%s'' to the value '+
    'of ''TTaurusTLS_AESKeySize'' type.', [AName]);
end;

class function TSimpleAESEnums.GetKeySizeNameToInt(
  AValue: TTaurusTLS_AESKeySize): cardinal;
begin
  Result:=cIntKeySizes[AValue];
end;

{ TCipherFixture }

procedure TCipherFixture.Teardown;
begin
  FreeAndNil(FCipher);
  FCipherName := '';
end;

function TCipherFixture.GetCipher(ACipherName: string): TTaurusTLS_Cipher;
begin
  if CompareText(FCipherName, ACipherName) <> 0 then
  begin
    FreeAndNil(FCipher);
    FCipherName:=ACipherName;
  end;
  if not Assigned(FCipher) then
    FCipher:=TTaurusTLS_Cipher.Create(FCipherName);
  Assert.IsNotNull(FCipher,
    Format('Unable to create TTaurusTLS_Cipher instance '+
    'with the cipher name ''%s''.', [ACipherName]));
  Result:=FCipher;
end;

(*currently unused
function TCipherFixture.CheckRandomFactor(ABytes: TBytes): NativeInt;
var
  i, lChunkStart, lChunkEnd: NativeInt;
  lBits: set of byte;
  lVal, lUniqueCount: byte;

begin
  Result:=Length(ABytes);
  if Result = 0 then
    Exit;

  lChunkStart:=0;
  repeat
    lChunkEnd:=lChunkStart+High(Byte)+1;
    if lChunkEnd >= Result then
      lChunkEnd:=Result-1;
    lBits:=[];
    for i:=lChunkStart to lChunkEnd do
    begin
      lVal:=ABytes[i];
      if not (lVal in lBits) then
      begin
//        lUniqueCount:=
      end;
    end;

    Inc(lChunkStart);
  until lChunkEnd >= Result;


end;
*)

procedure TCipherFixture.DoWithOSSLCipher(AOSSLCipherProc: TProc<PEVP_CIPHER>);
var
  lOSSLCipher: PEVP_CIPHER;
  lCipherName: RawByteString;

begin
  if not Assigned(AOSSLCipherProc) then
    Assert.Fail(ClassName+'.DoWithOSSLCipher: AOSSLCipherProc should not be ''nil''.');
  lOSSLCipher:=nil;
  lCipherName:=AnsiString(FCipherName);
  try
    lOSSLCipher:=EVP_Cipher_fetch(nil, PIdAnsiChar(lCipherName), nil);
    if not Assigned(lOSSLCipher) then
      Assert.Fail(Format('Unable to initialize Cipher the name ''%s''.',
        [FCipherName]));
    AOSSLCipherProc(lOSSLCipher);
  finally
    if Assigned(lOSSLCipher) then
      EVP_CIPHER_free(lOSSLCipher);
  end;
end;

procedure TCipherFixture.CheckCipherBlockSize(const ACipherName: string;
  ALen: TIdC_UINT);
var
  lOSSLCipherBlockSize: TIdC_UINT;

begin
  DoWithOSSLCipher(
    procedure(AOSSLCipher: PEVP_CIPHER)
    begin
      lOSSLCipherBlockSize:=EVP_CIPHER_get_block_size(AOSSLCipher);
      Assert.AreNotEqual<TIdC_UINT>(0, lOSSLCipherBlockSize,
        'Cipher Block Size is not initialized.');
    end
  );

  Assert.AreEqual<TIdC_UINT>(lOSSLCipherBlockSize, ALen,
    'Invalid Cipher Block Length.');
end;

procedure TCipherFixture.CheckCipherKeyLen(const ACipherName: string;
  ALen: TIdC_UINT);
var
  lOSSLCipherLen: TIdC_UINT;

begin
  DoWithOSSLCipher(
    procedure(AOSSLCipher: PEVP_CIPHER)
    begin
      lOSSLCipherLen:=EVP_CIPHER_get_key_length(AOSSLCipher);
      if lOSSLCipherLen = 0 then
        lOSSLCipherLen:=EVP_MAX_KEY_LENGTH;
    end
  );

  Assert.AreEqual<TIdC_UINT>(lOSSLCipherLen, ALen,
    'Invalid Cipher Key Length.');
end;

procedure TCipherFixture.CheckCipherIVLen(const ACipherName: string; ALen: TIdC_UINT);
var
  lOSSLCipherIVLen: TIdC_UINT;

begin
  DoWithOSSLCipher(
    procedure(AOSSLCipher: PEVP_CIPHER)
    begin
      lOSSLCipherIVLen:=EVP_CIPHER_get_iv_length(AOSSLCipher);
      if lOSSLCipherIVLen = 0 then
        lOSSLCipherIVLen:=EVP_MAX_KEY_LENGTH;
    end
  );

  Assert.AreEqual<TIdC_UINT>(lOSSLCipherIVLen, ALen,
    'Invalid Cipher IV Length.');
end;

procedure TCipherFixture.GetCipherByNameAnsiPositive(
  const ACipherName: RawByteString);
var
  lCipher: PEVP_CIPHER;

begin
  lCipher:=TTaurusTLS_Cipher.GetCipherByName(PIdAnsiChar(ACipherName));
  try
    Assert.IsNotNull(lCipher,
      'TTaurusTLS_Cipher.GetCipherByName returns empty Cipher method implementation.')
  finally
    if Assigned(lCipher) then
      EVP_CIPHER_free(lCipher);
  end;
end;

procedure TCipherFixture.GetCipherByNameUnicodePositive(const ACipherName: string);
var
  lCipher: PEVP_CIPHER;

begin
  lCipher:=TTaurusTLS_Cipher.GetCipherByName(ACipherName);
  try
    Assert.IsNotNull(lCipher,
      'TTaurusTLS_Cipher.GetCipherByName returns empty Cipher method implementation.')
  finally
    if Assigned(lCipher) then
      EVP_CIPHER_free(lCipher);
  end;

end;

procedure TCipherFixture.GetCipherByNameAnsiNegative(
  const ACipherName: RawByteString);
var
  lCipher: PEVP_CIPHER;

begin

  lCipher:=TTaurusTLS_Cipher.GetCipherByName(PIdAnsiChar(ACipherName));
  try
    Assert.IsNull(lCipher,
      'TTaurusTLS_Cipher.GetCipherByName should return '+
      'empty Cipher method implementation for this Cipher name.')
  finally
    if Assigned(lCipher) then
      EVP_CIPHER_free(lCipher);
  end;

end;

procedure TCipherFixture.GetCipherByNameUnicodeNegative(const ACipherName: string);
var
  lCipher: PEVP_CIPHER;

begin
  lCipher:=TTaurusTLS_Cipher.GetCipherByName(ACipherName);
  try
    Assert.IsNull(lCipher,
      'TTaurusTLS_Cipher.GetCipherByName should return '+
      'empty Cipher method implementation for this Cipher name.')
  finally
    if Assigned(lCipher) then
      EVP_CIPHER_free(lCipher);
  end;
end;

procedure TCipherFixture.NewKey(const ACipherName: string);
begin
  CheckCipherKeyLen(ACipherName, Length(Cipher[ACipherName].NewKey));
end;

procedure TCipherFixture.NewIV(const ACipherName: string);
begin
  CheckCipherIVLen(ACipherName, Length(Cipher[ACipherName].NewIV));
end;

procedure TCipherFixture.KeyLen(const ACipherName: string);
begin
  CheckCipherKeyLen(ACipherName, Cipher[ACipherName].KeyLen);
end;

procedure TCipherFixture.IVLen(const ACipherName: string);
begin
  CheckCipherIVLen(ACipherName, Cipher[ACipherName].IVLen);
end;

procedure TCipherFixture.BlockSize(const ACipherName: string);
begin
  CheckCipherBlockSize(ACipherName, Cipher[ACipherName].BlockSize);
end;

{ TAESEncryptDecryptFixture }

procedure TSimpleAESEncryptorFixture.Setup;
var
  lKeySize: TTaurusTLS_AESKeySize;
  lEncoderMode: TTaurusTLS_EncodeMode;

begin
  for lKeySize:=Low(TTaurusTLS_AESKeySize) to High(TTaurusTLS_AESKeySize) do
    FKeySizeNames[lKeySize]:=TTaurusTLS_SimpleAESFactory.KeySizeName[lKeySize];
  for lEncoderMode:=Low(TTaurusTLS_EncodeMode) to High(TTaurusTLS_EncodeMode) do
    FEncoderModeNames[lEncoderMode]:=
      TTaurusTLS_SimpleAESFactory.EncodeModeName[lEncoderMode];
end;

procedure TSimpleAESEncryptorFixture.Teardown;
var
  lKeySize: TTaurusTLS_AESKeySize;
  lEncoderMode: TTaurusTLS_EncodeMode;

begin
  for lKeySize:=Low(TTaurusTLS_AESKeySize) to High(TTaurusTLS_AESKeySize) do
    FKeySizeNames[lKeySize]:='';
  for lEncoderMode:=Low(TTaurusTLS_EncodeMode) to High(TTaurusTLS_EncodeMode) do
    FEncoderModeNames[lEncoderMode]:='';
end;

function TSimpleAESEncryptorFixture.CompareBytes(const A, B: TBytes): boolean;
var
  lLenA, lLenb, lMinLen: NativeUInt;

begin
  lLenA:=Length(A);
  lLenB:=Length(B);
  if lLenA < lLenB then
    lMinLen:=lLenA
  else
    lMinLen:=lLenB;
  Result:=CompareMem(@A[0], @B[0], lMinLen);
end;

procedure TSimpleAESEncryptorFixture.EncryptDecrypt(
  AEncryptor: TTaurusTLS_SimpleAESEncryptor; ADataSize: NativeUInt);
var
  lPlain, lEnc, lDec: TBytes;

begin
  Assert.IsNotNull(AEncryptor, 'AEncryptor must not be ''nil''.');
  Assert.AreNotEqual<TIdC_UINT>(0, ADataSize, 'ADataSize is Zero.');
  lPlain:=TTaurusTLS_Random.PublicRandom.Random(ADataSize);

  AEncryptor.Encrypt(lPlain, lEnc);
  Assert.AreNotEqual<NativeUInt>(0, Length(lEnc), 'Encrypted size is Zero.');

  // A few bytes of encrypted data can match the plain data by chance
  if ADataSize >= SizeOf(Integer) then
    Assert.IsFalse(CompareBytes(lPlain, lEnc),
      'Content of Plan and Encrypted data is partially or fully equal.');

  AEncryptor.Decrypt(lEnc, lDec);
  Assert.AreNotEqual<NativeUInt>(0, Length(lEnc),  'Decrypted size is Zero.');
  Assert.IsTrue(CompareBytes(lPlain, lDec),
    'Content of Plan and Encrypted data is NOT partially or fully equal.');
  Assert.AreEqual(Length(lPlain), Length(lDec),
    'Length of Plain and Decrypted data are not equal.')
end;

function TSimpleAESEncryptorFixture.GetKeySizeByName(
  AKeySizeName: string): TTaurusTLS_AESKeySize;
var
  lKeySize: TTaurusTLS_AESKeySize;
begin
  for lKeySize:=Low(TTaurusTLS_AESKeySize) to High(TTaurusTLS_AESKeySize) do
    if CompareStr(FKeySizeNames[lKeySize], AKeySizeName) = 0 then
      Exit(lKeySize);
  Result:=Low(TTaurusTLS_AESKeySize); // never used: Assert.Fail always raises
  Assert.Fail(Format('Unknown TTaurusTLS_AESKeySize name ''%s''.',
    [AKeySizeName]));
end;

function TSimpleAESEncryptorFixture.GetEncodingModeByName(
  AEncoderModeName: string): TTaurusTLS_EncodeMode;
var
  lMode: TTaurusTLS_EncodeMode;
begin
  for lMode:=Low(TTaurusTLS_EncodeMode) to High(TTaurusTLS_EncodeMode) do
    if CompareStr(FEncoderModeNames[lMode], AEncoderModeName) = 0 then
      Exit(lMode);
  Result:=Low(TTaurusTLS_EncodeMode); // never used: Assert.Fail always raises
  Assert.Fail(Format('Unknown TTaurusTLS_EncodeMode name ''%s''.',
    [AEncoderModeName]));
end;

procedure TSimpleAESEncryptorFixture.TestEncryptor(AEncoderMode: string;
  ADataSize: NativeUInt);
var
  lEncryptor: TTaurusTLS_SimpleAESEncryptor;
  lKeySize: TTaurusTLS_AESKeySize;

begin
  for lKeySize:=Low(TTaurusTLS_AESKeySize) to High(TTaurusTLS_AESKeySize) do
  begin
    lEncryptor:=nil;
    try
      lEncryptor:=TTaurusTLS_SimpleAESEncryptor.Create(lKeySize,
        EncodingModeByName[AEncoderMode]);
      EncryptDecrypt(lEncryptor, ADataSize);
    finally
      lEncryptor.Free;
    end;
  end;
end;

{ TSimpleAESFactoryFixture }

procedure TSimpleAESFactoryFixture.KeySizeNameAll;
var
  i: TTaurusTLS_AESKeySize;

begin
  for i:=Low(TTaurusTLS_AESKeySize) to High(TTaurusTLS_AESKeySize) do
    Assert.AreEqual(TSimpleAESEnums.KeySizeName[i],
      TTaurusTLS_SimpleAESFactory.KeySizeName[i], 'KeySize Name is invalid.');
end;

procedure TSimpleAESFactoryFixture.EncodeModeNameAll;
var
  i: TTaurusTLS_EncodeMode;

begin
  for i:=Low(TTaurusTLS_EncodeMode) to High(TTaurusTLS_EncodeMode) do
    Assert.AreEqual(TSimpleAESEnums.EncodeModeName[i],
      TTaurusTLS_SimpleAESFactory.EncodeModeName[i], 'EncodeMode Name is invalid.');
end;

procedure TSimpleAESFactoryFixture.NewEncryptor;
var
  lKeySize: TTaurusTLS_AESKeySize;
  lEncodeMode: TTaurusTLS_EncodeMode;
  lEncryptor: TTaurusTLS_CustomEncryptor;

begin
  lKeySize:=TSimpleAESEnums.KeySize[AKeySizeName];
  lEncodeMode:=TSimpleAESEnums.EncodeMode[AEncodeMode];
  lEncryptor:=nil;
  try
    lEncryptor:=TTaurusTLS_SimpleAESFactory.NewEncryptor(lKeySize, lEncodeMode);
    Assert.IsNotNull(lEncryptor, 'NewEncryptor failed to create Encryptor instance');
    Assert.InheritsFrom(lEncryptor.ClassType, TTaurusTLS_SimpleAESEncryptor,
      'Encyptor instance inherits from a unexpected class.');
    Assert.AreEqual(TSimpleAESEnums.KeySizeInt[lKeySize], lEncryptor.KeyLen*8,
      'Invalid Encryptor Cipher KeyLen.');
    Assert.AreEqual<TIdC_INT>(TIdC_INT(lEncodeMode), lEncryptor.Mode,
      'Invalid Encryptor Cipher EncodeMode.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TSimpleAESFactoryFixture.SetDefaultCipher(AKeySizeName,
  AEncodeMode: string);
var
  lKeySize: TTaurusTLS_AESKeySize;
  lEncodeMode: TTaurusTLS_EncodeMode;

begin
  lKeySize:=TSimpleAESEnums.KeySize[AKeySizeName];
  lEncodeMode:=TSimpleAESEnums.EncodeMode[AEncodeMode];
  TTaurusTLS_SimpleAESFactory.SetDefaultCipher(lKeySize, lEncodeMode);
  Assert.AreEqual<TTaurusTLS_AESKeySize>(lKeySize,
    TTaurusTLS_SimpleAESFactory.DefaultKeySize, 'DefaultKeySize was not updated.');
  Assert.AreEqual<TTaurusTLS_EncodeMode>(lEncodeMode,
    TTaurusTLS_SimpleAESFactory.DefaultEncodeMode, 'DefaultKeySize was not updated.');
end;

procedure TSimpleAESFactoryFixture.NewEncyptorDefault(AKeySizeName,
  AEncodeMode: string);
var
  lEncryptor: TTaurusTLS_CustomEncryptor;
  lKeySize: TTaurusTLS_AESKeySize;
  lEncodeMode: TTaurusTLS_EncodeMode;

begin
  lEncryptor:=nil;
  try
    SetDefaultCipher(AKeySizeName, AEncodeMode);
    lEncryptor:=TTaurusTLS_SimpleAESFactory.NewEncryptor;
    lKeySize:=TSimpleAESEnums.KeySize[AKeySizeName];
    lEncodeMode:=TSimpleAESEnums.EncodeMode[AEncodeMode];
    Assert.AreEqual(TSimpleAESEnums.KeySizeInt[lKeySize], lEncryptor.KeyLen*8,
      'Invalid Encryptor Cipher KeyLen.');
    Assert.AreEqual<TIdC_INT>(TIdC_INT(lEncodeMode), lEncryptor.Mode,
      'Invalid Encryptor Cipher EncodeMode.');
  finally
    lEncryptor.Free;
  end;
end;

{ TAESGCMEncryptorFixture }

class function TAESGCMEncryptorFixture.BytesToHex(const ABytes: TBytes): string;
var
  i: integer;

begin
  Result:='';
  for i:=0 to High(ABytes) do
    Result:=Result+LowerCase(IntToHex(ABytes[i], 2));
end;

class function TAESGCMEncryptorFixture.GetVector(
  const AName: string): TGCMVector;
var
  i: integer;

begin
  for i:=Low(cGCMVectors) to High(cGCMVectors) do
    if CompareStr(cGCMVectors[i].Name, AName) = 0 then
      Exit(cGCMVectors[i]);
  Result:=cGCMVectors[0]; // never used: Assert.Fail always raises
  Assert.Fail(Format('Unknown GCM test vector ''%s''.', [AName]));
end;

class function TAESGCMEncryptorFixture.KeySizeOf(
  const AKey: TBytes): TTaurusTLS_AESKeySize;
begin
  case Length(AKey) of
    16: Result:=aks128;
    24: Result:=aks192;
    32: Result:=aks256;
  else
    Result:=aks128; // never used: Assert.Fail always raises
    Assert.Fail(Format('Unexpected AES key length %d.', [Length(AKey)]));
  end;
end;

class function TAESGCMEncryptorFixture.NewEncryptor(
  const AKeySizeName: string): TTaurusTLS_AESGCMEncryptor;
begin
  Result:=TTaurusTLS_AESGCMEncryptor.Create(
    TSimpleAESEnums.KeySize[AKeySizeName]);
end;

class procedure TAESGCMEncryptorFixture.FlipBit(var ABytes: TBytes;
  AIndex: integer);
begin
  ABytes[AIndex]:=ABytes[AIndex] xor $01;
end;

procedure TAESGCMEncryptorFixture.CheckAuthenticationFails(
  AEncryptor: TTaurusTLS_AESGCMEncryptor; const AEncrypted, AAAD: TBytes);
var
  lPlain: TBytes;

begin
  Assert.WillRaise(
    procedure
    begin
      AEncryptor.Decrypt(AEncrypted, AAAD, lPlain);
    end,
    ETaurusTLSAuthenticationError,
    'Decrypt must reject data that fails authentication.');
  Assert.AreEqual(0, Length(lPlain),
    'Decrypt must not return data that fails authentication.');
end;

procedure TAESGCMEncryptorFixture.KnownAnswerEncrypt(const AVectorName: string);
var
  lVector: TGCMVector;
  lKey, lEncrypted, lTag: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lVector:=GetVector(AVectorName);
  lKey:=TBytes.FromHexStr(lVector.Key);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(KeySizeOf(lKey), lKey);
  try
    lEncryptor.EncryptDetached(TBytes.FromHexStr(lVector.IV),
      TBytes.FromHexStr(lVector.Plain), TBytes.FromHexStr(lVector.AAD), lEncrypted, lTag);
    Assert.AreEqual(lVector.CipherText, BytesToHex(lEncrypted),
      'Ciphertext does not match the test vector.');
    Assert.AreEqual(lVector.Tag, BytesToHex(lTag),
      'Authentication tag does not match the test vector.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.KnownAnswerDecrypt(const AVectorName: string);
var
  lVector: TGCMVector;
  lKey, lPlain: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lVector:=GetVector(AVectorName);
  lKey:=TBytes.FromHexStr(lVector.Key);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(KeySizeOf(lKey), lKey);
  try
    lEncryptor.DecryptDetached(TBytes.FromHexStr(lVector.IV),
      TBytes.FromHexStr(lVector.CipherText), TBytes.FromHexStr(lVector.AAD),
      TBytes.FromHexStr(lVector.Tag), lPlain);
    Assert.AreEqual(lVector.Plain, BytesToHex(lPlain),
      'Decrypted data does not match the test vector.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.RoundTrip(const AKeySizeName: string;
  ADataSize: NativeUInt);
var
  lPlain, lEncrypted, lDecrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lPlain:=TTaurusTLS_Random.PublicRandom.Random(ADataSize);
  lEncryptor:=NewEncryptor(AKeySizeName);
  try
    lEncryptor.Encrypt(lPlain, lEncrypted);
    Assert.AreEqual<NativeInt>(
      Length(lPlain)+TTaurusTLS_AESGCMEncryptor.cOverhead, Length(lEncrypted),
      'Encrypted data must be IV, ciphertext and tag.');
    lEncryptor.Decrypt(lEncrypted, lDecrypted);
    Assert.AreEqual(BytesToHex(lPlain), BytesToHex(lDecrypted),
      'Decrypted data does not match the plain data.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.RoundTripWithAAD(const AKeySizeName: string);
var
  lPlain, lAAD, lEncrypted, lDecrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lPlain:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  lAAD:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  lEncryptor:=NewEncryptor(AKeySizeName);
  try
    lEncryptor.Encrypt(lPlain, lAAD, lEncrypted);
    lEncryptor.Decrypt(lEncrypted, lAAD, lDecrypted);
    Assert.AreEqual(BytesToHex(lPlain), BytesToHex(lDecrypted),
      'Decrypted data does not match the plain data.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.CipherProperties(const AKeySizeName: string);
var
  lEncryptor: TTaurusTLS_AESGCMEncryptor;
  lKeySize: TTaurusTLS_AESKeySize;

begin
  lKeySize:=TSimpleAESEnums.KeySize[AKeySizeName];
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(lKeySize);
  try
    Assert.AreEqual(TSimpleAESEnums.KeySizeInt[lKeySize], lEncryptor.KeyLen*8,
      'Invalid Encryptor Cipher KeyLen.');
    Assert.AreEqual<TIdC_INT>(TIdC_INT(emGCM), lEncryptor.Mode,
      'Invalid Encryptor Cipher EncodeMode.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.EmptyPlain;
var
  lEncrypted, lDecrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(nil, lEncrypted);
    Assert.AreEqual<NativeInt>(TTaurusTLS_AESGCMEncryptor.cOverhead,
      Length(lEncrypted),
      'Empty plain data must still produce IV and tag.');
    lEncryptor.Decrypt(lEncrypted, lDecrypted);
    Assert.AreEqual(0, Length(lDecrypted), 'Decrypted data must be empty.');
    FlipBit(lEncrypted, TTaurusTLS_AESGCMEncryptor.cOverhead-1);
    CheckAuthenticationFails(lEncryptor, lEncrypted, nil);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.OutputLayout;
var
  lPlain, lAAD, lEncrypted, lIV, lCipherText, lTag: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lPlain:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  lAAD:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks128);
  try
    lEncryptor.Encrypt(lPlain, lAAD, lEncrypted);
    lIV:=Copy(lEncrypted, 0, TTaurusTLS_AESGCMEncryptor.cIVLen);
    lEncryptor.EncryptDetached(lIV, lPlain, lAAD, lCipherText, lTag);
    Assert.AreEqual(BytesToHex(lIV)+BytesToHex(lCipherText)+BytesToHex(lTag),
      BytesToHex(lEncrypted),
      'Encrypted data must be laid out as IV, ciphertext and tag.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.UniqueIVPerCall;
var
  lPlain, lFirst, lSecond: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lPlain:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(lPlain, lFirst);
    lEncryptor.Encrypt(lPlain, lSecond);
    Assert.AreNotEqual(
      BytesToHex(Copy(lFirst, 0, TTaurusTLS_AESGCMEncryptor.cIVLen)),
      BytesToHex(Copy(lSecond, 0, TTaurusTLS_AESGCMEncryptor.cIVLen)),
      'Every Encrypt call must use a new IV.');
    Assert.AreNotEqual(BytesToHex(lFirst), BytesToHex(lSecond),
      'Encrypting the same data twice must give different results.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.TamperedCipherText;
var
  lEncrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize),
      lEncrypted);
    FlipBit(lEncrypted, TTaurusTLS_AESGCMEncryptor.cIVLen);
    CheckAuthenticationFails(lEncryptor, lEncrypted, nil);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.TamperedTag;
var
  lEncrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize),
      lEncrypted);
    FlipBit(lEncrypted, High(lEncrypted));
    CheckAuthenticationFails(lEncryptor, lEncrypted, nil);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.TamperedIV;
var
  lEncrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize),
      lEncrypted);
    FlipBit(lEncrypted, 0);
    CheckAuthenticationFails(lEncryptor, lEncrypted, nil);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.TamperedAAD;
var
  lAAD, lEncrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lAAD:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize),
      lAAD, lEncrypted);
    FlipBit(lAAD, 0);
    CheckAuthenticationFails(lEncryptor, lEncrypted, lAAD);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.MissingAAD;
var
  lEncrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lEncryptor.Encrypt(TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize),
      TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize), lEncrypted);
    CheckAuthenticationFails(lEncryptor, lEncrypted, nil);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.WrongKey;
var
  lEncrypted: TBytes;
  lEncryptor, lOtherEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lOtherEncryptor:=nil;
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
  try
    lOtherEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256);
    lEncryptor.Encrypt(TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize),
      lEncrypted);
    CheckAuthenticationFails(lOtherEncryptor, lEncrypted, nil);
  finally
    lOtherEncryptor.Free;
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.TruncatedData;
var
  lEncrypted: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks128);
  try
    lEncryptor.Encrypt(nil, lEncrypted);
    SetLength(lEncrypted, TTaurusTLS_AESGCMEncryptor.cOverhead-1);
    CheckAuthenticationFails(lEncryptor, lEncrypted, nil);
    CheckAuthenticationFails(lEncryptor, nil, nil);
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.DetachedTamperedTag;
var
  lVector: TGCMVector;
  lKey, lTag, lPlain: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lVector:=GetVector('TC4');
  lKey:=TBytes.FromHexStr(lVector.Key);
  lTag:=TBytes.FromHexStr(lVector.Tag);
  FlipBit(lTag, 0);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(KeySizeOf(lKey), lKey);
  try
    Assert.WillRaise(
      procedure
      begin
        lEncryptor.DecryptDetached(TBytes.FromHexStr(lVector.IV),
          TBytes.FromHexStr(lVector.CipherText), TBytes.FromHexStr(lVector.AAD), lTag, lPlain);
      end,
      ETaurusTLSAuthenticationError,
      'DecryptDetached must reject a modified tag.');
    Assert.AreEqual(0, Length(lPlain),
      'DecryptDetached must not return data that fails authentication.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.DetachedInvalidTagLength;
var
  lVector: TGCMVector;
  lKey, lTag, lPlain: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lVector:=GetVector('TC4');
  lKey:=TBytes.FromHexStr(lVector.Key);
  lTag:=Copy(TBytes.FromHexStr(lVector.Tag), 0, 12);
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(KeySizeOf(lKey), lKey);
  try
    Assert.WillRaise(
      procedure
      begin
        lEncryptor.DecryptDetached(TBytes.FromHexStr(lVector.IV),
          TBytes.FromHexStr(lVector.CipherText), TBytes.FromHexStr(lVector.AAD), lTag, lPlain);
      end,
      ETaurusTLSAuthenticationError,
      'DecryptDetached must reject a truncated tag.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.EmptyIV;
var
  lEncrypted, lTag: TBytes;
  lEncryptor: TTaurusTLS_AESGCMEncryptor;

begin
  lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks128);
  try
    Assert.WillRaise(
      procedure
      begin
        lEncryptor.EncryptDetached(nil,
          TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize), nil,
          lEncrypted, lTag);
      end,
      ETaurusTLSEncryptorError,
      'EncryptDetached must reject an empty IV.');
  finally
    lEncryptor.Free;
  end;
end;

procedure TAESGCMEncryptorFixture.InvalidKeyLength;
begin
  Assert.WillRaise(
    procedure
    var
      lEncryptor: TTaurusTLS_AESGCMEncryptor;
    begin
      lEncryptor:=TTaurusTLS_AESGCMEncryptor.Create(aks256,
        TTaurusTLS_Random.PublicRandom.Random(16));
      lEncryptor.Free;
    end,
    ETaurusTLSEncryptorError,
    'A key that does not match the key size must be rejected.');
end;

procedure TAESGCMEncryptorFixture.BytesVault;
var
  lPlain, lRead: TBytes;
  lVault: ITaurusTLS_Bytes;
  lBio: ITaurusTLS_Bio;
  lBioPtr: PBIO;
  lReadLen: TIdC_INT;

begin
  lPlain:=TTaurusTLS_Random.PublicRandom.Random(cGCMDataSize);
  // The vault wipes the array it receives, so it gets a copy.
  lVault:=TTaurusTLS_BytesVault.Create(Copy(lPlain),
    TTaurusTLS_AESGCMEncryptor.Create(aks256));
  Assert.AreEqual<TIdC_UInt>(Length(lPlain), lVault.Size,
    'Vault size must be the plain data size.');
  Assert.AreEqual<NativeInt>(
    Length(lPlain)+TTaurusTLS_AESGCMEncryptor.cOverhead, Length(lVault.Bytes),
    'Vault must keep IV, ciphertext and tag.');
  lBio:=lVault.NewBio;
  lBioPtr:=lBio.Bio;
  SetLength(lRead, Length(lPlain));
  lReadLen:=BIO_read(lBioPtr, lRead[0], Length(lRead));
  lBio:=nil;
  Assert.AreEqual(Length(lPlain), lReadLen, 'Unexpected BIO data length.');
  Assert.AreEqual(BytesToHex(lPlain), BytesToHex(lRead),
    'Vault BIO must return the plain data.');
end;

initialization
  TDUnitX.RegisterTestFixture(TCipherFixture);
  TDUnitX.RegisterTestFixture(TSimpleAESEncryptorFixture);
  TDUnitX.RegisterTestFixture(TSimpleAESFactoryFixture);
  TDUnitX.RegisterTestFixture(TAESGCMEncryptorFixture);

end.
