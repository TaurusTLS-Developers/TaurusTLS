unit TaurusTLS.UT.Signers;

interface

uses
  System.SysUtils, DUnitX.TestFramework,
  TaurusTLS.UT.TestClasses, TaurusTLS_Signers;

type
  [TestFixture]
  [Category('Signers')]
  TPKeyFixture = class(TOsslAutoloadFixture)
  strict private
    procedure CheckSignsLikeRSAPrivateKey(const AKey: ITaurusTLS_PKey);
  public
    [Test]
    procedure LoadPrivateKey_String_HasPrivateKey;
    [Test]
    procedure LoadPrivateKey_Bytes_SignsLikeString;
    [Test]
    procedure LoadPrivateKey_EncryptedRightPassword_SignsLikePlainKey;
    [Test]
    procedure LoadPrivateKey_Vaults_SignsLikePlainKey;
    [TestCase('NoPassword', '')]
    [TestCase('WrongPassword', 'NotTaurusTLS')]
    procedure LoadPrivateKey_EncryptedWrongPassword_Raises(const APassword: string);
    [Test]
    procedure LoadPrivateKey_WrongPassword_LeavesErrorQueueEmpty;
    [TestCase('Empty', '')]
    [TestCase('NotPem', 'not a PEM key')]
    procedure LoadPrivateKey_InvalidPem_Raises(const APem: string);
    [Test]
    procedure LoadPrivateKey_PublicKeyPem_Raises;
    [Test]
    procedure LoadPublicKey_String_HasNoPrivateKey;
    [TestCase('Empty', '')]
    [TestCase('NotPem', 'not a PEM key')]
    procedure LoadPublicKey_InvalidPem_Raises(const APem: string);
    [Test]
    procedure LoadPublicKey_PrivateKeyPem_Raises;
  end;

  [TestFixture]
  [Category('Signers')]
  TSignerFixture = class(TOsslAutoloadFixture)
  strict private
    class function TamperedBytes(const ABytes: TBytes): TBytes;
  protected
    class function MessageBytes: TBytes;
  public
    [Test]
    procedure SignRS256_FixedKey_MatchesOpenSSLSignature;
    [Test]
    procedure VerifyRS256_OpenSSLSignature_ReturnsTrue;
    [Test]
    procedure VerifyPS256_OpenSSLSignature_ReturnsTrue;
    [Test]
    procedure VerifyRS256_PS256Signature_ReturnsFalse;
    [Test]
    procedure VerifyES256_OpenSSLSignature_ReturnsTrue;
    [TestCase('RS256', 'sdSHA256,rpPKCS1')]
    [TestCase('RS384', 'sdSHA384,rpPKCS1')]
    [TestCase('RS512', 'sdSHA512,rpPKCS1')]
    [TestCase('PS256', 'sdSHA256,rpPSS')]
    [TestCase('PS384', 'sdSHA384,rpPSS')]
    [TestCase('PS512', 'sdSHA512,rpPSS')]
    procedure SignVerify_RSAKey_RoundTrips(ADigest: TTaurusTLS_SignDigest;
      ARSAPadding: TTaurusTLS_RSAPadding);
    [TestCase('ES256', 'sdSHA256')]
    [TestCase('ES384', 'sdSHA384')]
    [TestCase('ES512', 'sdSHA512')]
    procedure SignVerify_ECKey_RoundTrips(ADigest: TTaurusTLS_SignDigest);
    [Test]
    procedure SignVerify_EmptyData_RoundTrips;
    [Test]
    procedure Verify_TamperedMessage_ReturnsFalse;
    [Test]
    procedure Verify_TamperedSignature_ReturnsFalse;
    [Test]
    procedure Verify_EmptySignature_ReturnsFalse;
    [Test]
    procedure Verify_WrongKey_ReturnsFalse;
    [Test]
    procedure Verify_InvalidSignature_LeavesErrorQueueEmpty;
    [Test]
    procedure Sign_PublicKey_Raises;
    [Test]
    procedure Sign_PSSWithECKey_Raises;
    [Test]
    procedure Create_NilKey_Raises;
  end;

implementation

uses
  IdCTypes, TaurusTLSHeaders_err, TaurusTLS_SSLContainers, TaurusTLS_Encryptors;

// Test keys and signatures were generated with the OpenSSL 3.5 command line:
//   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem
//   openssl pkcs8 -topk8 -in rsa.pem -v2 aes-256-cbc -passout pass:TaurusTLS
//   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.pem
//   openssl dgst -sha256 -sign rsa.pem msg.txt
//   openssl dgst -sha256 -sigopt rsa_padding_mode:pss
//     -sigopt rsa_pss_saltlen:digest -sign rsa.pem msg.txt
//   openssl dgst -sha256 -sign ec.pem msg.txt
// where msg.txt holds cMessage without a line break. The RS256 signature was
// also checked with a second, independent RSA implementation.
const
  cMessage = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0YXVydXN0bHMifQ';
  cPassword = 'TaurusTLS';
  cWrongPassword = 'NotTaurusTLS';
  cErrorQueueNotEmpty = 'The OpenSSL error queue is not empty.';

  cRSAPrivateKey =
    '-----BEGIN PRIVATE KEY-----'+sLineBreak+
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDh48K4j5Mh7GnL'+sLineBreak+
    'xHKPYrlJU7TQ0G2ssAUmxZIBYCz6UcrUg/539FmQwvSaK2Z28Efmmlkcab+jHmUg'+sLineBreak+
    'aZ3g2zQQwd9tyCGGReSdW6qz9SkpXtBYdyKSDx9Xnid8s2huINczMUGf9M5An8em'+sLineBreak+
    '6I788QopVxuVAYKA6/A1AVlh0iqti8nLXHkZlqZ1pjMswwSj1LoqonJETTm3CAp4'+sLineBreak+
    'ecp14bX0aTIKqe1kEoDfqqJU0fcJOI6cv//VNYuxT1SYpPpuAM6yeJTk+2CO8/BP'+sLineBreak+
    'RLRkHy7+pI1Fxx7ykWe5+ylvmJapXDz0EhhKS+b4uIom3NHFImUpvSFER29wKDCr'+sLineBreak+
    'qEmYwFL/AgMBAAECggEADxr6dfoP5jhXeMtZt9HrvwYMdNxDQUWCCq4yjcn/J/wZ'+sLineBreak+
    'Oq3a8e2SobYPwlF9qB14SWjv5ZECwicxrwGxD4zJBgfY54/3AfIhkA5Fs4QE7SHM'+sLineBreak+
    'f+Xzl13QhDzsug+LP7YNffxgvZASzMqCgNxTV4HM4qfTDdtMfU+JwBmnfv2dYf5z'+sLineBreak+
    'ZN+nKnVvZEECNv97w1ra72XRhecnXA00hl405rx5bGJwj+2QOsZmCZqUK0hMlOch'+sLineBreak+
    'hpetIoOrLa2TDUPeeAcTK1U4ayza1PgSPvx1FuSW/1nDQcIS2+eypzxDnHSD7qey'+sLineBreak+
    'Bd8/igN0l0NgNlushQxMYxeIAjgdeG7Buh6zTKtxGQKBgQD0yvWCkFR8kQ4Q8SmS'+sLineBreak+
    'mZWv2DWj0zZT/BAEgG2Qn6BJNigavQcpuYVfG6RqdCT0+UxtNyPcCzKWoUrxahEs'+sLineBreak+
    'nDKYS7SmgXjU+jIGqE3YlNX/ECmaU9V66r6BdWBFaeHqO/IPZCHgKVjDZ0vlsWky'+sLineBreak+
    'ApS8dlhPhkdfL6o/uBKYecCDKQKBgQDsO0BvxKjkxyjMVZx/OMugUJH2YlRc6ZRd'+sLineBreak+
    'Q70tBLO7YHp08ulKSoLNtSauO5lrBUdRsT6ThjRG2fCowzd+92vyyt1MJkakIBSz'+sLineBreak+
    'wwU5XmPcFN9T0uCiqLjm2ySj5mVtETrSqnjEe4zoeCmGp2cDhLQR8LRJLzqVWIQf'+sLineBreak+
    'sKV36XpR5wKBgQDJ4gyiNigHZ5XjMREpH1MM59ItHwbiMrJ/E+/IY21Mk8Z1bsnW'+sLineBreak+
    'hnNRIbnyNYE5K9T1CZGgave4tKLbAK/TS6qKYX1GCOc/NmxFg05YPT9TkN/OsC8S'+sLineBreak+
    'pUCiAcx40r8Hb5LNULaDaXYUCT/V2f+4x9okp7FjPInmHahZzpQ/fcHgKQKBgFWT'+sLineBreak+
    'XVNf3YMK9qeW99tKetF3fnjPxBnob9udV2GAi498cr/84zALb/kO/5Usd/ZB8kUQ'+sLineBreak+
    'vUd53WQxPTIVjfwLq2pHvQUB9KMuD/HS2wiePfSTBxf5k3C5SEow5sQNCX8KN9Hq'+sLineBreak+
    '+VbMHw5zwS9LY1Dt+MFq/hRo7IL/jtVgC4E17h7PAoGANqdJvHENh7grpp5oHBWs'+sLineBreak+
    '1VFYBL+soRoKHGnaoeLcwTGFc0OfSlPmMEO2ZUQw20kbyeN0LKhS6iJ8Oxg41dao'+sLineBreak+
    'jPstKQYJvUOGtoEs3epfefESVXQfOczyeNecND3xZFlQfXBNnyOvUW0N1Tf0WekD'+sLineBreak+
    'uUYcht4bMvs4zwr4uJ6zXhI='+sLineBreak+
    '-----END PRIVATE KEY-----';

  cRSAPublicKey =
    '-----BEGIN PUBLIC KEY-----'+sLineBreak+
    'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4ePCuI+TIexpy8Ryj2K5'+sLineBreak+
    'SVO00NBtrLAFJsWSAWAs+lHK1IP+d/RZkML0mitmdvBH5ppZHGm/ox5lIGmd4Ns0'+sLineBreak+
    'EMHfbcghhkXknVuqs/UpKV7QWHcikg8fV54nfLNobiDXMzFBn/TOQJ/HpuiO/PEK'+sLineBreak+
    'KVcblQGCgOvwNQFZYdIqrYvJy1x5GZamdaYzLMMEo9S6KqJyRE05twgKeHnKdeG1'+sLineBreak+
    '9GkyCqntZBKA36qiVNH3CTiOnL//1TWLsU9UmKT6bgDOsniU5PtgjvPwT0S0ZB8u'+sLineBreak+
    '/qSNRcce8pFnufspb5iWqVw89BIYSkvm+LiKJtzRxSJlKb0hREdvcCgwq6hJmMBS'+sLineBreak+
    '/wIDAQAB'+sLineBreak+
    '-----END PUBLIC KEY-----';

  cRSAEncryptedPrivateKey =
    '-----BEGIN ENCRYPTED PRIVATE KEY-----'+sLineBreak+
    'MIIFNTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQ2G+KomqhoY+VhJHy'+sLineBreak+
    '6ZwMvAICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEBQmPLFk7zHjmpe5'+sLineBreak+
    'uv4ZwYAEggTQvnG6mJkDocu7B/MkgGJbgFmVPKAUeppHGEZJIYjki6C7RVo8SeCY'+sLineBreak+
    'cu696Pby7yjOuEtLt5AnNC8OIHoU9bjzyOGw6IIncjrmQLzb0d5b6h6KT8v0xMRm'+sLineBreak+
    'fQniZCuLyQLFVP/OsFi4a5A4nWNpvh6dlwqhdTdFnQsbOZclaeIFh01spghV/5r6'+sLineBreak+
    'fXf6FgyPZ0NiezVKizRbYgmzGSzqjise3VunqmoEXAnYmXUdd/T69nbLW5HVPDan'+sLineBreak+
    'sWDbmZUSfWhdOQQ/eezNMB7a9Ap3Zmp5qwPi1hPdTZpgPi3w0J1pTuusnC+RoqZd'+sLineBreak+
    'e3quFa9pCEq1bfR+7h9mT6uehSfECZXTCbRAv3Sw5HKH4v6ggJy3/XWlFXuZdZUe'+sLineBreak+
    'DyWynBUfwFuv8ADQV0hFOAluWW+9yJdczjTETGa/0CH5EGBrXRGVn7ds1wxaucgQ'+sLineBreak+
    '2bNuOW+LVm4W5CGGDE2txWBm66NE1d0Ub3eGVpD35XBTin6Zkto6bU25VONJmZlz'+sLineBreak+
    '8WB+DPY3uibJS2k2Yj4mfRpaZekjjgwNDfs2TwERwS20z/idc+y/7PSVX3IitFME'+sLineBreak+
    'MLGm0xcVUV+3iT0PHnkhX/h6FuFS68AbuMrgXJ2IZW5Fh2qiaM8vRCkGDiFiw9am'+sLineBreak+
    'MEcqrj8T1Xi/HO58TnkEN4wEq9Fa1cK1TQ3/ifEPLArx8UYiljjVp/icmWT9pkZB'+sLineBreak+
    'csElRWIjF0qScDjsJItMLJH11g2LnCa/lT0YCVRpgbpsC386bUMzsE7emYd/zkL9'+sLineBreak+
    'fa7cmaBEF6z9BBW4uroaXMvParpBMolXD2MT7na25mQX71ftEsARVF1Tvg0ZA7RF'+sLineBreak+
    'VyBkU07+z6qEcWjUBi500LkayK2Clp2kPVUYwPShNXdKBkHh1D+zEDwli9JEWJX+'+sLineBreak+
    'yDhsjgTRiXdi+PWYJU9jROa+PlcMdsOlnVFD2OWt+iJgtDt4zIEUaX/5b5IVQDJn'+sLineBreak+
    'rqHbWOBy6j3ZKSelEn/S4D3EJ3HTu49/QAi+I4ayvH2v3SvJl+0vtW4hr5y9cd6m'+sLineBreak+
    'ehNxz/MTmUm3feVlfWKjqgdvRro0ShrUAFPfGwh74/M08nMJKAJ4R5l//0vg22ph'+sLineBreak+
    'I9dfRnj1wJapuzCCGigxUGYoT2T/PqwhGPF6Xi1aOn1ZaZQ+FvwyGPzTm+S9scvE'+sLineBreak+
    'rtcFLA73theYItiQ5QXDJoMdjpVaKh7iKZoPCQd8nRV9kaGu5L0mKwaOtgmrR2Tf'+sLineBreak+
    'yqRRiQu49BX6mLN39browEPuUJX6ocaJx1KT6cOnKeygPy/8yemup+8azIBVtq1e'+sLineBreak+
    'keAIxCbRCwBxaj/6Gl0/VzIwxfOgZ8gN/3YVBsmbAD4+BQLQ5Qc013UkpLQ4hQm4'+sLineBreak+
    '1jRpZS0I5a+bQzvjYT0edAUuSTo3T7LDnuvdc0fn7fxusU8Bvsc+YKrQiX40EzAd'+sLineBreak+
    'U76tosEWYjWEurAnBroEJx6LPLK+J9ZkgKjZAyVNqoAAoP+a1nuUu6pDe6Xd2bV8'+sLineBreak+
    'e3CuYNvoa1CgRJvhVLgEbU3ILbsmaY5CzSJGGZJ39gu9uRb0bVke0AUxzYCPFojt'+sLineBreak+
    'y9OeAkOP5+dben/2CYZ/K+hMae0eqLOgkohG0k/MBGH4M2JEXC1xD35es7gWDe/W'+sLineBreak+
    '/yTKdVt/jvrVKCehXoAhGvNtTpt5Sme6J0Xb5KEmyX3s4AheEDWD6iA='+sLineBreak+
    '-----END ENCRYPTED PRIVATE KEY-----';

  cOtherRSAPublicKey =
    '-----BEGIN PUBLIC KEY-----'+sLineBreak+
    'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuKYQ20GWUs1kIzyhu94C'+sLineBreak+
    'Ypt4PV2Ux6RTlEQnxB6JGcjGrWF4pvo8MlbT5CT4MTT4FsIGg382v23ULzjhGFAF'+sLineBreak+
    '5MmKGzWRf+u+9AbyZKpDxkdUGJd/+5u3HxRyrbdLVzbpAaB0IZyMSFx4JTQtY+qq'+sLineBreak+
    'taSYDebE72s4piKfEkQc8vTc3rl+o4KdAvFBrhRO6QyKHXqqpd1I5rIW4OirrNnK'+sLineBreak+
    'zOajvE8tjFASQqCRp+FfMkXyKum95NUe3NSCdSklYJ3GPULCun3prto3jz76wZz9'+sLineBreak+
    'fX1Vvlnye0k74FgNgqfdzlIG289uTDPU7NVi8B8vI6Lw966+yb+Mv+mS5Tz0Gekl'+sLineBreak+
    'AQIDAQAB'+sLineBreak+
    '-----END PUBLIC KEY-----';

  cECPrivateKey =
    '-----BEGIN PRIVATE KEY-----'+sLineBreak+
    'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJzf9Rro/pF42gcMy'+sLineBreak+
    'jqHSRlj/yBN1Bo64oy7lxmR0VkehRANCAARzNTDolE8fkgh3DiyH1/2x9Q1Fcacf'+sLineBreak+
    '1QTXVxN60NB+jH9boqDawRgP4UzfEYBBGAC4sD33DVlvEQkVFox3TTta'+sLineBreak+
    '-----END PRIVATE KEY-----';

  cECPublicKey =
    '-----BEGIN PUBLIC KEY-----'+sLineBreak+
    'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEczUw6JRPH5IIdw4sh9f9sfUNRXGn'+sLineBreak+
    'H9UE11cTetDQfox/W6Kg2sEYD+FM3xGAQRgAuLA99w1ZbxEJFRaMd007Wg=='+sLineBreak+
    '-----END PUBLIC KEY-----';

  cRS256Signature =
    'B6688D196E6E893AA55AA2B55A028BBB6E18158F3E5B29FB95A1C15279DF24BD'+
    '07535360281767304E15E20C6D923B22654941233DE086B98BF5627123D0A0D5'+
    '29D7432D2A4FB8EFE439C2950555DE294AC212DD0359C8A5393AD6DA79183C59'+
    '4E195E43B9ACC7772D60F673DDF53B9784EE1F072FA63295CD36FC08DFA88A24'+
    '725A824D8EEF53E15E972A6C9CD8ECEBE3FAB038127D46108204EBDB405F25F3'+
    '0608FEB6C32E581C23A90C6C8491CBC385E66DD5DDD19EE2AAE3DCEC3B699C8B'+
    '5BF566DE6D5F799346744B7338154A446685E5DF1AB38F07642100127B69CF6D'+
    '211F55438C4C0B7B0701DB4BEA1DA7F3A73FF990B92DFB5A44070961F65DE4BB';

  cPS256Signature =
    '4A3C7D82249C60E996FEB614199DA01A5C0896931DA4C1E98F4B663C1A1B50E8'+
    '77898C59F4BC509B74649AB7FDF16B18859C160F6E016F337015B05824E189D2'+
    '8B70DC89CEA4AA4F8CD095FD024621EE99F29A6CA90BC38A6301AE77C1254783'+
    'FCEF4A0536119F652AA2E3EA05F49A6F7C4D0715B35D4FA5448DC7C0A0E06827'+
    '032AB5CDEDDC46AD8C0F8337166A1D37936829B1D12C89CF73F1B4DE747D730F'+
    'A601604F48E2D7019D759C4F56BC283D448EBCE692A53A32E4B5E697966461F8'+
    'B44FE41751E5DC6292AFFC1A3A868F4286457F81D3EF2E7355AFE4EE6FF684C2'+
    'BAEB5EAB556A4467DE6187851BAEB7603D1ADDBA60F9B2C827DA1823A085B309';

  cES256Signature =
    '304502205A07F55C31ACC8B3FFB4EC523839976E3BA32156962AC6C9B6AAA214'+
    '7E6B6B96022100F0420D348535812AD2CB8D32D79F4605546719A4888973DFF5'+
    '17358F36FC1716';

function NewEncryptor: TTaurusTLS_CustomEncryptor;
begin
  Result:=TTaurusTLS_SimpleAESEncryptor.Create(aks256, emCBC);
end;

{ TPKeyFixture }

procedure TPKeyFixture.CheckSignsLikeRSAPrivateKey(const AKey: ITaurusTLS_PKey);
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(AKey);
  try
    Assert.AreEqual<Byte>(TBytes.FromHexStr(cRS256Signature),
      lSigner.Sign(TSignerFixture.MessageBytes),
      'The key does not sign like the plain RSA private key.');
  finally
    lSigner.Free;
  end;
end;

procedure TPKeyFixture.LoadPrivateKey_String_HasPrivateKey;
var
  lKey: ITaurusTLS_PKey;

begin
  lKey:=TTaurusTLS_PKey.LoadPrivateKey(cRSAPrivateKey);

  Assert.IsTrue(Assigned(lKey.PKey));
  Assert.IsTrue(lKey.HasPrivateKey);
end;

procedure TPKeyFixture.LoadPrivateKey_Bytes_SignsLikeString;
begin
  CheckSignsLikeRSAPrivateKey(
    TTaurusTLS_PKey.LoadPrivateKey(TEncoding.UTF8.GetBytes(cRSAPrivateKey)));
end;

procedure TPKeyFixture.LoadPrivateKey_EncryptedRightPassword_SignsLikePlainKey;
begin
  CheckSignsLikeRSAPrivateKey(
    TTaurusTLS_PKey.LoadPrivateKey(cRSAEncryptedPrivateKey, cPassword));
end;

procedure TPKeyFixture.LoadPrivateKey_Vaults_SignsLikePlainKey;
var
  lPem: ITaurusTLS_Bytes;
  lPassword: UnicodeString;
  lPassphrase: ITaurusTLS_PassphraseVault;

begin
  lPem:=TTaurusTLS_BytesVault.Create(
    TEncoding.UTF8.GetBytes(cRSAEncryptedPrivateKey), NewEncryptor);
  lPassword:=Copy(cPassword, 1, MaxInt);
  lPassphrase:=TTaurusTLS_PassphraseVault.Create(lPassword, NewEncryptor);

  CheckSignsLikeRSAPrivateKey(TTaurusTLS_PKey.LoadPrivateKey(lPem, lPassphrase));
end;

procedure TPKeyFixture.LoadPrivateKey_EncryptedWrongPassword_Raises(
  const APassword: string);
begin
  Assert.WillRaise(
    procedure
    begin
      TTaurusTLS_PKey.LoadPrivateKey(cRSAEncryptedPrivateKey, APassword); // PALOFF - Functions called as procedures
    end,
    ETaurusTLSKeyError);
end;

procedure TPKeyFixture.LoadPrivateKey_WrongPassword_LeavesErrorQueueEmpty;
begin
  // Errors left in the queue by earlier tests are not part of this check.
  ERR_clear_error;

  Assert.WillRaise(
    procedure
    begin
      TTaurusTLS_PKey.LoadPrivateKey(cRSAEncryptedPrivateKey, cWrongPassword); // PALOFF - Functions called as procedures
    end,
    ETaurusTLSKeyError);

  Assert.AreEqual<TIdC_ULONG>(0, ERR_peek_error, cErrorQueueNotEmpty);
end;

procedure TPKeyFixture.LoadPrivateKey_InvalidPem_Raises(const APem: string);
begin
  Assert.WillRaise(
    procedure
    begin
      TTaurusTLS_PKey.LoadPrivateKey(APem); // PALOFF - Functions called as procedures
    end,
    ETaurusTLSKeyError);
end;

procedure TPKeyFixture.LoadPrivateKey_PublicKeyPem_Raises;
begin
  Assert.WillRaise(
    procedure
    begin
      TTaurusTLS_PKey.LoadPrivateKey(cRSAPublicKey); // PALOFF - Functions called as procedures
    end,
    ETaurusTLSKeyError);
end;

procedure TPKeyFixture.LoadPublicKey_String_HasNoPrivateKey;
var
  lKey: ITaurusTLS_PKey;

begin
  lKey:=TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey);

  Assert.IsTrue(Assigned(lKey.PKey));
  Assert.IsFalse(lKey.HasPrivateKey);
end;

procedure TPKeyFixture.LoadPublicKey_InvalidPem_Raises(const APem: string);
begin
  Assert.WillRaise(
    procedure
    begin
      TTaurusTLS_PKey.LoadPublicKey(APem); // PALOFF - Functions called as procedures
    end,
    ETaurusTLSKeyError);
end;

procedure TPKeyFixture.LoadPublicKey_PrivateKeyPem_Raises;
begin
  Assert.WillRaise(
    procedure
    begin
      TTaurusTLS_PKey.LoadPublicKey(cRSAPrivateKey); // PALOFF - Functions called as procedures
    end,
    ETaurusTLSKeyError);
end;

{ TSignerFixture }

class function TSignerFixture.MessageBytes: TBytes;
begin
  Result:=TEncoding.UTF8.GetBytes(cMessage);
end;

class function TSignerFixture.TamperedBytes(const ABytes: TBytes): TBytes;
var
  lMiddle: NativeInt;

begin
  Result:=Copy(ABytes);
  lMiddle:=Length(Result) div 2;
  Result[lMiddle]:=Result[lMiddle] xor $01;
end;

procedure TSignerFixture.SignRS256_FixedKey_MatchesOpenSSLSignature;
var
  lSigner: TTaurusTLS_Signer;
  lSignature: TBytes;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPrivateKey(cRSAPrivateKey));
  try
    lSignature:=lSigner.Sign(MessageBytes);
  finally
    lSigner.Free;
  end;

  Assert.AreEqual<Byte>(TBytes.FromHexStr(cRS256Signature), lSignature);
end;

procedure TSignerFixture.VerifyRS256_OpenSSLSignature_ReturnsTrue;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.IsTrue(lSigner.Verify(MessageBytes,
      TBytes.FromHexStr(cRS256Signature)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.VerifyPS256_OpenSSLSignature_ReturnsTrue;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey), sdSHA256, rpPSS);
  try
    Assert.IsTrue(lSigner.Verify(MessageBytes,
      TBytes.FromHexStr(cPS256Signature)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.VerifyRS256_PS256Signature_ReturnsFalse;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.IsFalse(lSigner.Verify(MessageBytes,
      TBytes.FromHexStr(cPS256Signature)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.VerifyES256_OpenSSLSignature_ReturnsTrue;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cECPublicKey));
  try
    Assert.IsTrue(lSigner.Verify(MessageBytes,
      TBytes.FromHexStr(cES256Signature)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.SignVerify_RSAKey_RoundTrips(
  ADigest: TTaurusTLS_SignDigest; ARSAPadding: TTaurusTLS_RSAPadding);
var
  lSigner, lVerifier: TTaurusTLS_Signer;
  lSignature: TBytes;

begin
  lSigner:=nil;
  lVerifier:=nil;
  try
    lSigner:=TTaurusTLS_Signer.Create(
      TTaurusTLS_PKey.LoadPrivateKey(cRSAPrivateKey), ADigest, ARSAPadding);
    lVerifier:=TTaurusTLS_Signer.Create(
      TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey), ADigest, ARSAPadding);

    lSignature:=lSigner.Sign(MessageBytes);

    Assert.AreEqual(256, Length(lSignature));
    Assert.IsTrue(lVerifier.Verify(MessageBytes, lSignature));
  finally
    lVerifier.Free;
    lSigner.Free;
  end;
end;

procedure TSignerFixture.SignVerify_ECKey_RoundTrips(
  ADigest: TTaurusTLS_SignDigest);
var
  lSigner, lVerifier: TTaurusTLS_Signer;

begin
  lSigner:=nil;
  lVerifier:=nil;
  try
    lSigner:=TTaurusTLS_Signer.Create(
      TTaurusTLS_PKey.LoadPrivateKey(cECPrivateKey), ADigest);
    lVerifier:=TTaurusTLS_Signer.Create(
      TTaurusTLS_PKey.LoadPublicKey(cECPublicKey), ADigest);

    Assert.IsTrue(lVerifier.Verify(MessageBytes, lSigner.Sign(MessageBytes)));
  finally
    lVerifier.Free;
    lSigner.Free;
  end;
end;

procedure TSignerFixture.SignVerify_EmptyData_RoundTrips;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPrivateKey(cRSAPrivateKey));
  try
    Assert.IsTrue(lSigner.Verify(nil, lSigner.Sign(nil)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Verify_TamperedMessage_ReturnsFalse;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.IsFalse(lSigner.Verify(TamperedBytes(MessageBytes),
      TBytes.FromHexStr(cRS256Signature)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Verify_TamperedSignature_ReturnsFalse;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.IsFalse(lSigner.Verify(MessageBytes,
      TamperedBytes(TBytes.FromHexStr(cRS256Signature))));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Verify_EmptySignature_ReturnsFalse;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.IsFalse(lSigner.Verify(MessageBytes, nil));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Verify_WrongKey_ReturnsFalse;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cOtherRSAPublicKey));
  try
    Assert.IsFalse(lSigner.Verify(MessageBytes,
      TBytes.FromHexStr(cRS256Signature)));
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Verify_InvalidSignature_LeavesErrorQueueEmpty;
var
  lSigner: TTaurusTLS_Signer;

begin
  // Errors left in the queue by earlier tests are not part of this check.
  ERR_clear_error;

  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.IsFalse(lSigner.Verify(MessageBytes, TBytes.FromHexStr('00FF')));
  finally
    lSigner.Free;
  end;

  Assert.AreEqual<TIdC_ULONG>(0, ERR_peek_error, cErrorQueueNotEmpty);
end;

procedure TSignerFixture.Sign_PublicKey_Raises;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPublicKey(cRSAPublicKey));
  try
    Assert.WillRaise(
      procedure
      begin
        lSigner.Sign(MessageBytes); // PALOFF - Functions called as procedures
      end,
      ETaurusTLSSignerError);
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Sign_PSSWithECKey_Raises;
var
  lSigner: TTaurusTLS_Signer;

begin
  lSigner:=TTaurusTLS_Signer.Create(
    TTaurusTLS_PKey.LoadPrivateKey(cECPrivateKey), sdSHA256, rpPSS);
  try
    Assert.WillRaise(
      procedure
      begin
        lSigner.Sign(MessageBytes); // PALOFF - Functions called as procedures
      end,
      ETaurusTLSSignerError);
  finally
    lSigner.Free;
  end;
end;

procedure TSignerFixture.Create_NilKey_Raises;
begin
  Assert.WillRaise(
    procedure
    var
      lSigner: TTaurusTLS_Signer;

    begin
      lSigner:=TTaurusTLS_Signer.Create(nil);
      lSigner.Free;
    end,
    ETaurusTLSSignerError);
end;

initialization
  TDUnitX.RegisterTestFixture(TPKeyFixture);
  TDUnitX.RegisterTestFixture(TSignerFixture);

end.
