unit TaurusTLS_Extra_ResourceString;

interface

resourcestring
  // TTaurusTLS_CustomEncryptor's descendants errors
  REVP_Encryptor_CtxInitError = 'Error initialization Encrypt/Decrypt context.';
  REVP_EncryptDecrypt_InitNoCipher = 'Unable to initializate EncyptDecrypt '+
    'instance. No OpenSSL Cipher provided.';
  REVP_Encryptor_Encrypt_Error = 'Error in Encrypting data.';
  REVP_Encryptor_Decrypt_Error = 'Error in Decrypting data.';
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

  // TTaurusTLS_PKey errors
  REVP_PKey_EmptyPem = 'Unable to load a key. The PEM data is empty.';
  REVP_PKey_BioError = 'Unable to load a key. Error creating a memory BIO.';
  REVP_PKey_PrivateKeyLoadError = 'Unable to load a private key from the PEM data.';
  REVP_PKey_PublicKeyLoadError = 'Unable to load a public key from the PEM data.';

  // TTaurusTLS_Signer errors
  REVP_Signer_NoKey = 'Unable to initialize Signer instance. No key provided.';
  REVP_Signer_NoPrivateKey = 'Unable to sign data. The key is not a private key.';
  REVP_Signer_CtxInitError = 'Error initializing Sign/Verify context.';
  REVP_Signer_InitError = 'Error initializing Sign/Verify operation with the key.';
  REVP_Signer_RSAPaddingError = 'Unable to set the RSA-PSS padding. '+
    'RSA-PSS needs an RSA key.';
  REVP_Signer_SignError = 'Error in Signing data.';
implementation

end.
