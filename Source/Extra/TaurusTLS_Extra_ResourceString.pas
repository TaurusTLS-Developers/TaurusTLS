unit TaurusTLS_Extra_ResourceString;

interface

resourcestring
  // TTaurusTLS_CustomEncryptor's descendants errors
  REVP_Encryptor_CtxInitError = 'Error initialization Encrypt/Decrypt context.';
  REVP_EncryptDecrypt_InitNoCipher = 'Unable to initializate EncyptDecrypt '+
    'instance. No OpenSSL Cipher provided.';
  REVP_Encryptor_Encrypt_Error = 'Error in Encrypting data.';
  REVP_Encryptor_Decrypt_Error = 'Error in Decrypting data.';
  REVP_Encryptor_InvalidKeyLen = 'Invalid encryption key length. Expected %d '+
    'bytes, got %d bytes.';
  REVP_Encryptor_EmptyIV = 'The initialization vector must not be empty.';
  REVP_Encryptor_InvalidTagLen = 'Invalid authentication tag length. '+
    'Expected %d bytes, got %d bytes.';
  REVP_Encryptor_DataTooShort = 'Encrypted data is too short. Expected at '+
    'least %d bytes, got %d bytes.';
  REVP_Encryptor_AuthenticationFailed = 'Encrypted data failed authentication. '+
    'The data, the tag, the additional authenticated data or the key does '+
    'not match.';
  RSOSSLCertificateDoesNotMatch = 'SSL certificate does not match host name';

  // TaurusTLS_SSLContainersHelpers messages
  RSMSG_TMemoryStreamWipeOutOfRange = 'Unable to wipe a stream buffer memory. '+
    'Start position or Length is out of range.';
  RSMSG_UTF8NoMapping = 'Unable to convert character(s) to UTF8.';
  RSMSG_UnicodeNoMapping = 'Unable to convert character(s) to Unicode.';
  // ITaurusTLS_Bytes Interface errors
  RIB_Bytes_CanNotChange = 'Unable to set a data to the ITaurusTLS_Bytes '+
    'instance. It was initialized already.';

  // TTaurusTLS_Cipher errors
  REVP_Cipher_NoCipherProvided = 'Unable to initializate Cipher instance. '+
    'No OpenSSL Cipher provided.';
  REVP_Cipher_ZeroKeyLen = 'Unable to initializate Cipher instance with a '+
    'zero Key length.';
  REVP_Cipher_IVKeyLen = 'Unable to initializate Cipher instance with a '+
    'zero IV length.';
implementation

end.
