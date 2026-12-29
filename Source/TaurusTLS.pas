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
{
  Rev 1.41    22/02/2024 AWhyman
  a. Property SSLProtocolVersion added to TSocket. This returns the SSL/TLS protocol
  version that was negotiated when the session was created.

  b. SSL Headers now loaded using the OpenSSLLoader unit in order to support
  OpenSSL 3 and later.

  c. New property TOpenSSLSSLOptions.UseSystemRootCACertificateStore. Defaults to true.
  If true then SSL_CTX_set_default_verify_paths is called. This causes the
  certs in OPENSSLDIR/certs to be used for certificate verification

  d. Windows only: if OPENSSL_DONT_USE_WINDOWS_CERT_STORE not defined  and
  TOpenSSLSSLOptions.UseSystemRootCACertificateStore is true then
  Windows Root Certificate store is also loaded into SSL Context X.509 certificate store.

  e. Direct access to OpenSSL internal data structures (exposed in earlier versions,
  but now opaque (typically 1.1.1 onwards) now uses getter and setter functions
  provided by later versions of OpenSSL libraries with forwards compatibility
  functions (in appropriate SSL Header unit) used to provide getters and setters
  for earlier versions.

  f. New functions: OPenSSLVersion and OpenSSLDir. These are information access
  that return, respectively, the OpenSSL Version string and the OpenSSL Directory.

  Rev 1.40    03/11/2009 09:04:00  AWinkelsdorf
  Implemented fix for Vista+ SSL_Read and SSL_Write to allow connection
  timeout.

  Rev 1.39    16/02/2005 23:26:08  CCostelloe
  Changed OnVerifyPeer.  Breaks existing implementation of OnVerifyPeer.  See
  long comment near top of file.

  Rev 1.38    1/31/05 6:02:28 PM  RLebeau
  Updated _GetThreadId() callback to reflect changes in IdGlobal unit

  Rev 1.37    7/27/2004 1:54:26 AM  JPMugaas
  Now should use the Intercept property for sends.

  Rev 1.36    2004-05-18 21:38:36  Mattias
  Fixed unload bug

  Rev 1.35    2004-05-07 16:34:26  Mattias
  Implemented  OpenSSL locking callbacks

  Rev 1.34    27/04/2004 9:38:48  HHariri
  Added compiler directive so it works in BCB

  Rev 1.33    4/26/2004 12:41:10 AM  BGooijen
  Fixed WriteDirect

  Rev 1.32    2004.04.08 10:55:30 PM  czhower
  IOHandler changes.

  Rev 1.31    3/7/2004 9:02:58 PM  JPMugaas
  Fixed compiler warning about visibility.

  Rev 1.30    2004.03.07 11:46:40 AM  czhower
  Flushbuffer fix + other minor ones found

  Rev 1.29    2/7/2004 5:50:50 AM  JPMugaas
  Fixed Copyright.

  Rev 1.28    2/6/2004 3:45:56 PM  JPMugaas
  Only a start on NET porting.  This is not finished and will not compile on
  DotNET>

  Rev 1.27    2004.02.03 5:44:24 PM  czhower
  Name changes

  Rev 1.26    1/21/2004 4:03:48 PM  JPMugaas
  InitComponent

  Rev 1.25    1/14/2004 11:39:10 AM  JPMugaas
  Server IOHandler now works.  Accept was commented out.

  Rev 1.24    2003.11.29 10:19:28 AM  czhower
  Updated for core change to InputBuffer.

  Rev 1.23    10/21/2003 10:09:14 AM  JPMugaas
  Intercept enabled.

  Rev 1.22    10/21/2003 09:41:38 AM  JPMugaas
  Updated for new API.  Verified with TIdFTP with active and passive transfers
  as well as clear and protected data channels.

  Rev 1.21    10/21/2003 07:32:38 AM  JPMugaas
  Checked in what I have.  Porting still continues.

  Rev 1.20    10/17/2003 1:08:08 AM  DSiders
  Added localization comments.

  Rev 1.19    2003.10.12 6:36:44 PM  czhower
  Now compiles.

  Rev 1.18    9/19/2003 11:24:58 AM  JPMugaas
  Should compile.

  Rev 1.17    9/18/2003 10:20:32 AM  JPMugaas
  Updated for new API.

  Rev 1.16    2003.07.16 3:26:52 PM  czhower
  Fixed for a core change.

  Rev 1.15    6/30/2003 1:52:22 PM  BGooijen
  Changed for new buffer interface

  Rev 1.14    6/29/2003 5:42:02 PM  BGooijen
  fixed problem in TIdOpenSSLIOHandlerSocket.SetPassThrough that Henrick
  Hellstrom reported

  Rev 1.13    5/7/2003 7:13:00 PM  BGooijen
  changed Connected to BindingAllocated in ReadFromSource

  Rev 1.12    3/30/2003 12:16:40 AM  BGooijen
  bugfixed+ added MakeFTPSvrPort/MakeFTPSvrPasv

  Rev 1.11    3/14/2003 06:56:08 PM  JPMugaas
  Added a clone method to the SSLContext.

  Rev 1.10    3/14/2003 05:29:10 PM  JPMugaas
  Change to prevent an AV when shutting down the FTP Server.

  Rev 1.9    3/14/2003 10:00:38 PM  BGooijen
  Removed TIdServerIOHandlerSSLBase.PeerPassthrough, the ssl is now enabled in
  the server-protocol-files

  Rev 1.8    3/13/2003 11:55:38 AM  JPMugaas
  Updated registration framework to give more information.

  Rev 1.7    3/13/2003 11:07:14 AM  JPMugaas
  OpenSSL classes renamed.

  Rev 1.6    3/13/2003 10:28:16 AM  JPMugaas
  Forgot the reegistration - OOPS!!!

  Rev 1.5    3/13/2003 09:49:42 AM  JPMugaas
  Now uses an abstract SSL base class instead of OpenSSL so 3rd-party vendors
  can plug-in their products.

  Rev 1.4    3/13/2003 10:20:08 AM  BGooijen
  Server side fibers

  Rev 1.3    2003.02.25 3:56:22 AM  czhower

  Rev 1.2    2/5/2003 10:27:46 PM  BGooijen
  Fixed bug in OpenEncodedConnection

  Rev 1.1    2/4/2003 6:31:22 PM  BGooijen
  Fixed for Indy 10

  Rev 1.0    11/13/2002 08:01:24 AM  JPMugaas
}
/// <summary>
/// This unit contains the <see cref="TTaurusTLSIOHandlerSocket" /> and
/// <see cref="TTaurusTLSServerIOHandler" /> classes plus helper classes.
/// The <see cref="TaurusTLSIdFIPS" /> unit is registered meaning hash
/// support routines are called by Indy - Internet Direct.
/// </summary>
unit TaurusTLS;
{
  Author: Gregor Ibic (gregor.ibic@intelicom.si)
  Copyright: (c) Gregor Ibic, Intelicom d.o.o and Indy Working Group.
}

{
  Indy TaurusTLS now uses the standard TaurusTLS libraries
  for pre-compiled win32 dlls, see:
  http://www.openssl.org/related/binaries.html
  recommended v0.9.8a or later
}

{
  Important information concerning OnVerifyPeer:
  Rev 1.39 of February 2005 deliberately broke the OnVerifyPeer interface,
  which (obviously?) only affects programs that implemented that callback
  as part of the SSL negotiation.  Note that you really should always
  implement OnVerifyPeer, otherwise the certificate of the peer you are
  connecting to is NOT checked to ensure it is valid.

  Prior to this, if the SSL library detected a problem with a certificate
  or the Depth was insufficient (i.e. the "Ok" parameter in VerifyCallback
  is 0 / FALSE), then irrespective of whether your OnVerifyPeer returned True
  or False, the SSL connection would be deliberately failed.

  This created a problem in that even if there was only a very minor
  problem with one of the certificates in the chain (OnVerifyPeer is called
  once for each certificate in the certificate chain), which the user may
  have been happy to accept, the SSL negotiation would be failed.  However,
  changing the code to allow the SSL connection when a user returned True
  for OnVerifyPeer would have meant that existing code which depended on
  automatic rejection of invalid certificates would then be accepting
  invalid certificates, which would have been an unacceptable security
  change.

  Consequently, OnVerifyPeer was changed to deliberately break existing code
  by adding an AOk parameter.  To preserve the previous functionality, your
  OnVerifyPeer event should do "Result := AOk;".  If you wish to consider
  accepting certificates that the SSL library has considered invalid, then
  in your OnVerifyPeer, make sure you satisfy yourself that the certificate
  really is valid and then set Result to True.  In reality, in addition to
  checking AOk, you should always implement code that ensures you are only
  accepting certificates which are valid (at least from your point of view).

  Ciaran Costelloe, ccostelloe@flogas.ie
}
{
  RLebeau 1/12/2011: Breaking OnVerifyPeer event again, this time to add an
  additional AError parameter (patch courtesy of "jvlad", dmda@yandex.ru).
  This helps user code distinquish between Self-signed and invalid certificates.
}

interface

{$I TaurusTLSLinkDefines.inc}

{$TYPEDADDRESS OFF}

uses
  // facilitate inlining only.
{$IFDEF WINDOWS}
  {$IFDEF VCL_XE2_OR_ABOVE}
  WinAPI.Windows,
  {$ELSE}
  Windows,
  {$ENDIF}
{$ENDIF}
{$IFDEF SIGPIPE_MASK}
  {$IFDEF FPC}
  BaseUnix,
  pthreads,
  {$ELSE}
  Posix.Signal,
  {$ENDIF}
{$ENDIF}
  Classes,
  IdCTypes,
  IdGlobal,
  IdStackConsts,
  IdSocketHandle,
  IdComponent,
  IdIOHandler,
  IdGlobalProtocols,
  IdThread,
  IdIOHandlerSocket,
  IdSSL,
  IdYarn,
  SysUtils,
  TaurusTLSLoader,
  TaurusTLSExceptionHandlers,
  TaurusTLSHeaders_types,
  TaurusTLSHeaders_ssl,
  TaurusTLSHeaders_ssl3,
  TaurusTLSHeaders_tls1,
  TaurusTLS_Utils,
  TaurusTLS_X509,
  TaurusTLSIdFIPS {Ensure FIPS functions initialised};

{$IF DECLARED(TIdSSLVersion)}

const
  /// <summary>
  /// SSL 2.0
  /// </summary>
  SSLv2 = sslvSSLv2;
  /// <summary>
  /// SSL 2.0 or 3.0
  /// </summary>
  SSLv23 = sslvSSLv23;
  /// <summary>
  /// SSL 3.0
  /// </summary>
  SSLv3 = sslvSSLv3;
  /// <summary>
  /// TLS 1.0
  /// </summary>
  TLSv1 = sslvTLSv1;
  /// <summary>
  /// TLS 1.1
  /// </summary>
  TLSv1_1 = sslvTLSv1_1;
  /// <summary>
  /// TLS 1.2
  /// </summary>
  TLSv1_2 = sslvTLSv1_2;
  /// <summary>
  /// TLS 1.3
  /// </summary>
  TLSv1_3 = sslvTLSv1_3;

type

  /// <summary>
  /// Type for specifying a version of the TLS Protocol.
  /// </summary>
  TTaurusTLSSSLVersion = TIdSSLVersion;
  /// <summary>
  /// Can be one of the following values<para>
  /// <c>sslmUnassigned</c> Initial default value
  /// </para>
  /// <para>
  /// <c>sslmClient</c> Use Client method
  /// </para>
  /// <para>
  /// <c>sslmServer</c> Use Server method
  /// </para>
  /// <para>
  /// <c>sslmBoth</c> Use Client/Server method
  /// </para>
  /// </summary>
  TTaurusTLSSSLMode = TIdSSLMode;
  /// <summary>
  /// Can be one of the following values<para>
  /// <c>sslCtxClient</c>
  /// </para>
  /// <para>
  /// <c>sslCtxServer</c>
  /// </para>
  /// </summary>
  TTaurusTLSCtxMode = TIdSSLCtxMode;
{$ELSE}

type
  /// <summary>Type for specifying a version of the TLS Protocol.</summary>
  TTaurusTLSSSLVersion = (
    /// <summary>SSL 2.0</summary>
    SSLv2,
    /// <summary>SSL 2.0 or 3.0</summary>
    SSLv23,
    /// <summary>SSL 3.0</summary>
    SSLv3,
    /// <summary>TLS 1.0</summary>
    TLSv1,
    /// <summary>TLS 1.1</summary>
    TLSv1_1,
    /// <summary>TLS 1.2</summary>
    TLSv1_2,
    /// <summary>TLS 1.3</summary>
    TLSv1_3);
  { May need to update constants below if adding to this set }
  /// <summary>
  /// Type that determines which OpenSSL method should be callled.
  /// </summary>
  TTaurusTLSSSLMode = (
    /// <summary>Initial default value</summary>
    sslmUnassigned,
    /// <summary>Use Client method</summary>
    sslmClient,
    /// <summary>Use Server method</summary>
    sslmServer,
    /// <summary>Use Client/Server method</summary>
    sslmBoth);

  /// <summary>Can be one of the following values
  /// <para><c>sslCtxClient</c></para>
  /// <para><c>sslCtxServer</c></para>
  /// </summary>
  TTaurusTLSCtxMode = (
    /// <summary>Client</summary>
    sslCtxClient,
    /// <summary>Server</summary>
    sslCtxServer);
{$IFEND}
  /// <summary>
  /// Type used to specify a peer verification value.
  /// </summary>
  TTaurusTLSVerifyMode = (
    /// <summary>
    /// For servers, send certificate. For clients, verify server certificate.
    /// </summary>
    sslvrfPeer,
    /// <summary>
    /// For servers, require client certificate
    /// </summary>
    sslvrfFailIfNoPeerCert,
    /// <summary>
    /// For servers, request client certificate only at initial handshake. Do
    /// not ask for certificate during renegotiation.
    /// </summary>
    sslvrfClientOnce,
    /// <summary>
    /// For servers, server will not send client certificate request during
    /// initial handshake. Send the request during the
    /// SSL_verify_client_post_handshake call.
    /// </summary>
    sslvrfPostHandshake);
  /// <summary>
  /// Controls the peer verification. Can contain the following:<para>
  /// <c>sslvrfPeer</c> For servers, send certificate. For clients, verify
  /// server certificate.
  /// </para>
  /// <para>
  /// <c>sslvrfFailIfNoPeerCert</c> For servers, require client certificate
  /// </para>
  /// <para>
  /// <c>sslvrfClientOnce</c> For servers, request client certificate only
  /// at initial handshake. Do not ask for certificate during renegotiation.
  /// </para>
  /// <para>
  /// <c>sslvrfPostHandshake</c> For servers, server will not send client
  /// certificate request during initial handshake. Send the request during
  /// the SSL_verify_client_post_handshake call.
  /// </para>
  /// </summary>
  TTaurusTLSVerifyModeSet = set of TTaurusTLSVerifyMode;
    /// <summary>
    ///   OpenSSL security level from <c>0</c> (permit anything) to <c>5</c>
    ///   (most restrictive). It may be one of the following values:<br />
    ///   <para>
    ///     <c>0</c> Permit anything This retains compatibility with previous
    ///     versions of OpenSSL.
    ///   </para>
    ///   <para>
    ///     <c>1</c> SSL 3.0 or later required. Cipher must have a minimum of 80
    ///     security bits. As a result RSA, DSA and DH keys shorter than 1024
    ///     bits and ECC keys shorter than 160 bits are prohibited. All export
    ///     cipher suites are prohibited since they all offer less than 80 bits
    ///     of security. Signatures using SHA1 and MD5 are also forbidden at
    ///     this level as they have less than 80 security bits.
    ///   </para>
    ///   <para>
    ///     <c>2</c> TLS 1.0 or later required. Cipher must have a minimum of
    ///     112 security bits. As a result RSA, DSA and DH keys shorter than
    ///     2048 bits and ECC keys shorter than 224 bits are prohibited. Any
    ///     cipher suite using RC4 is also prohibited. Compression is disabled.
    ///      <br />
    ///   </para>
    ///   <para>
    ///     <c>3</c> TLS 1.1 or later required. Cipher must have a minimum of
    ///     128 security bits. As a result RSA, DSA and DH keys shorter than
    ///     3072 bits and ECC keys shorter than 256 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled. <br />
    ///   </para>
    ///   <para>
    ///     <c>4</c> TLS 1.2 or later required. Cipher must have a minimum of
    ///     192 security bits. As a result RSA, DSA and DH keys shorter than
    ///     7680 bits and ECC keys shorter than 384 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled. <br />
    ///   </para>
    ///   <para>
    ///     <c>5</c> TLS 1.2 or later required. Cipher must have a minimum of
    ///     256 security bits. As a result RSA, DSA and DH keys shorter than
    ///     15360 bits and ECC keys shorter than 512 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled.
    ///   </para>
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_security_level/#default-callback-behaviour">
    ///   default-callback-behaviour
    /// </seealso>
  TTaurusTLSSecurityLevel = 0 .. 5;

const
  /// <summary>
  /// The default value for the TSSLOptions.MinTLSVersion property
  /// </summary>
  DEF_MIN_TLSVERSION = TLSv1_2;
  /// <summary>
  /// The default value for TSLLOptions.SecurityLevel property.
  /// </summary>
  /// <seealso
  /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_security_level/#default-callback-behaviour">
  /// default-callback-behaviour
  /// </seealso>
  DEF_SECURITY_LEVEL = 2;

  /// <summary>
  ///   The default value for TSSLOptions.VerifyDepth property.
  /// </summary>
  /// <seealso
  /// href="https://docs.openssl.org/1.0.2/man3/SSL_CTX_set_verify/#notes">
  ///   SSL_CTX_set_verify
  /// </seealso>
  DEFAULT_VERIFY_DEPTH = 100;
  /// <summary>
  /// The default value for TSLLOptions.VerifyHostname property.
  /// </summary>
  DEF_VERIFY_HOSTNAME = True;
  //20260605 xjikka
  /// <summary>
  /// The default value for the TTaurusTLSOptions.UseBidirectionalShutdown and
  /// TTaurusTLSContext.UseBidirectionalShutdown properties.
  /// </summary>
  DEF_USE_BIDIRECTIONAL_SHUTDOWN = False;
  /// <summary>
  /// The default value for the TTaurusTLSOptions.CipherServerPreference and
  /// TTaurusTLSContext.CipherServerPreference properties.
  /// </summary>
  DEF_CIPHER_SERVER_PREFERENCE = False;

type
  /// <summary>
  /// TLS version reported in the TOnDebugMessageEvent callback type.
  /// </summary>
  TTaurusMsgCBVer = (
    /// <summary>
    /// SSL 3.0 header
    /// </summary>
    verSSL3Header,
    /// <summary>
    /// TLS 1.0
    /// </summary>
    verTLS1,
    /// <summary>
    /// TLS 1.1
    /// </summary>
    verTLS1_1,
    /// <summary>
    /// TLS 1.2
    /// </summary>
    verTLS1_2,
    /// <summary>
    /// TLS 1.3
    /// </summary>
    verTLS1_3,
    /// <summary>
    /// DTLS 1.0
    /// </summary>
    verDTLS1,
    /// <summary>
    /// DTLS 1.2
    /// </summary>
    verDTLS1_2,
    /// <summary>
    /// DTLS Bad Version
    /// </summary>
    verDTLSBadVer,
    /// <summary>
    /// QUIC
    /// </summary>
    verQUIC,
    /// <summary>
    /// TLS Any Version
    /// </summary>
    verTLSAny);
  TTaurusTLSIOHandlerSocket = class;
  TTaurusTLSCipher = class;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnDebugMessage" /> and <see
  /// cref="TTaurusTLSServerIOHandler.OnDebugMessage" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event.
  /// </param>
  /// <param name="AWrite">
  /// True if packet was written. False if packet was read.
  /// </param>
  /// <param name="AVersion">
  /// TLS version of packet.
  /// </param>
  /// <param name="AContentType">
  /// Integer value may be one of the SSL3_RT_ and TLS1_RT_ content-type
  /// constants
  /// </param>
  /// <param name="buf">
  /// The contents of the packet.
  /// </param>
  /// <param name="SSL">
  /// The SSL object where the event occurred.
  /// </param>
  TOnDebugMessageEvent = procedure(ASender: TObject; const AWrite: Boolean;
    AVersion: TTaurusMsgCBVer; AContentType: TIdC_INT; const buf: TIdBytes;
    SSL: PSSL) of object;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnStatusInfo" /> and <see
  /// cref="TTaurusTLSServerIOHandler.OnStatusInfo" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event.
  /// </param>
  /// <param name="AsslSocket">
  /// The PSSL value associated with the event.
  /// </param>
  /// <param name="AWhere">
  /// A set of bitmasks that indicate where the event was called
  /// </param>
  /// <param name="Aret">
  /// A value indicating a particular message
  /// </param>
  /// <param name="AType">
  /// The AWhere value represented as a string
  /// </param>
  /// <param name="AMsg">
  /// The Aret value represented as a string
  /// </param>
  TOnStatusEvent = procedure(ASender: TObject; const AsslSocket: PSSL;
    const AWhere, Aret: TIdC_INT; const AType, AMsg: String) of object;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnSecurityLevel" /> and <see
  /// cref="TTaurusTLSServerIOHandler.OnSecurityLevel" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event.
  /// </param>
  /// <param name="AsslSocket">
  /// The SSL socket where the event occurred.
  /// </param>
  /// <param name="ACtx">
  /// The SSL_CTX object where the event occurred.
  /// </param>
  /// <param name="op">
  /// The operation expressed as an integer. This is one of the SSL_SECOP_*
  /// values.
  /// </param>
  /// <param name="bits">
  /// Number of security bits the cipher has.
  /// </param>
  /// <param name="ACipherNid">
  /// The Numeric Identifier (NID) of the cipher.
  /// </param>
  /// <param name="ACipher">
  /// The name of the cipher.
  /// </param>
  /// <param name="VAccepted">
  /// Return true if you will accept the connection attempt.
  /// </param>
  TOnSecurityLevelEvent = procedure(ASender: TObject; const AsslSocket: PSSL;
    ACtx: PSSL_CTX; op: TIdC_INT; bits: TIdC_INT; const ACipherNid: TIdC_INT;
    const ACipher: String; var VAccepted: Boolean) of object;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnGetPassword" /> and <see
  /// cref="TTaurusTLSServerIOHandler.OnGetPassword" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event.
  /// </param>
  /// <param name="VPassword">
  /// Return value indicating the password.
  /// </param>
  /// <param name="AIsWrite">
  /// True if the password is written/encrypted and typically the password is
  /// prompted for twice to prevent entry error.
  /// </param>
  /// <param name="VOk">
  /// Set this value to true if a password was retreived or false if password
  /// retreival failed (for example, the user clicked a cancel button).
  /// </param>
  TOnGetPasswordEvent = procedure(ASender: TObject; var VPassword: String;
    const AIsWrite: Boolean; var VOk: Boolean) of object;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnVerifyError" /> and <see
  /// cref="TTaurusTLSServerIOHandler.OnVerifyError" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event.
  /// </param>
  /// <param name="ACertificate">
  /// The certificate that raised the error
  /// </param>
  /// <param name="AError">
  /// The validation error code.
  /// </param>
  /// <param name="AMsg">
  /// The message string OpenSSL returned describing the failure breifly.
  /// </param>
  /// <param name="ADescr">
  /// A description of the failure in a long form for display to user in
  /// something such as a message-box.
  /// </param>
  /// <param name="VOk">
  /// Set to True if you wish the certificate to pass validation or False if
  /// you want it to fail validation.
  /// </param>
  TOnVerifyErrorEvent = procedure(ASender: TObject;
    ACertificate: TTaurusTLSX509; const AError: TIdC_LONG;
    const AMsg, ADescr: String; var VOk: Boolean) of object;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnVerifyCallback" /> and <see
  /// cref="TTaurusTLSServerIOHandler.OnVerifyCallback" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event (TTaurusTLSIOHandlerSocket or TTaurusTLSServerIOHandler).
  /// </param>
  /// <param name="APreverify_ok">
  /// Indicates whether the certificate at the current depth passed internal OpenSSL verification so far.
  /// 1 = passed, 0 = failed.
  /// </param>
  /// <param name="ACertificate">
  /// The current certificate being verified, wrapped in a TTaurusTLSX509 helper for easier inspection.
  /// </param>
  /// <param name="ADepth">
  /// The position of the certificate in the chain, where 0 is the peer/leaf certificate.
  /// </param>
  /// <param name="AError">
  /// The OpenSSL error code associated with this certificate, if any.
  /// </param>
  /// <param name="AMsg">
  /// The OpenSSL error string corresponding to AError.
  /// </param>
  /// <param name="ADescr">
  /// A descriptive message suitable for logging or display.
  /// </param>
  /// <param name="VContinue">
  /// Set to False to immediately terminate verification with failure.
  /// Set to True to allow verification to proceed.
  /// </param>
  TOnVerifyCallbackEvent = procedure(ASender: TObject;
    const APreverify_ok: TIdC_INT; ACertificate: TTaurusTLSX509;
    const ADepth: Integer; const AError: TIdC_LONG; const AMsg, ADescr: String;
    var VContinue: Boolean) of object;
  /// <summary>
  /// <see cref="TTaurusTLSIOHandlerSocket.OnBeforeConnect" />, <see
  /// cref="TTaurusTLSIOHandlerSocket.OnSSLNegotiated" />, and <see
  /// cref="TTaurusTLSServerIOHandler.OnSSLNegotiated" /> events
  /// </summary>
  /// <param name="ASender">
  /// The object that triggers the event.
  /// </param>
  TOnIOHandlerNotify = procedure(ASender: TTaurusTLSIOHandlerSocket) of object;

  TTaurusTLSContext = class;

  /// <summary>
  /// Object encapsolating published X509 Certificates.
  /// </summary>
  TTaurusTLSX509File = class(TCollectionItem)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    FPublicKey: TFileName;
    FPrivateKey: TFileName;
    FRootKey: TFileName;
    fDHParamsFile: TFileName;
    fCtx: PSSL_CTX;
    fContext: TTaurusTLSContext;
    procedure AssignTo(Destination: TPersistent); override;
    function GetCtx: PSSL_CTX;
    function GetX509: PX509;
  public
    /// <summary>
    ///   Creates a new TTaurus​TLSX509File object with Collection as the owner.
    /// </summary>
    constructor Create(Collection: TCollection); override;
    /// <summary>
    /// Frees resources and destroys the current instance.
    /// </summary>
    destructor Destroy; override;
    /// <summary>
    /// The OpenSSL SSL_CTX Object associated with this TTaurusTLSX509File
    /// </summary>
    property Context: TTaurusTLSContext read fContext write fContext;
    /// <summary>
    /// The OpenSSL SSL_CTX object for this certificate.
    /// </summary>
    property ctx: PSSL_CTX read GetCtx;
    /// <summary>
    /// The OpenSSL X509 object for this certificate.
    /// </summary>
    property x509: PX509 read GetX509;
  published
    /// <summary>
    /// Private Key file for certificate.
    /// </summary>
    property PrivateKey: TFileName read FPrivateKey write FPrivateKey;

    /// <summary>
    /// Public key file for the certificate.
    /// </summary>
    property PublicKey: TFileName read FPublicKey write FPublicKey;
    /// <summary>
    /// Public Root certificate chain file for the certificate.
    /// </summary>
    property RootKey: TFileName read FRootKey write FRootKey;
    /// <summary>
    /// DH Parameters file.
    /// </summary>
    property DHParamsFile: TFileName read fDHParamsFile write fDHParamsFile;
  end;

  /// <summary>
  /// A Collection of TTaurus​TLSX509File used to display and set
  /// certificate filenames.
  /// </summary>
  TTaurusTLSX509Files = class(TOwnedCollection)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    function GetX509FilesItem(Index: Integer): TTaurusTLSX509File;
    procedure SetX509FilesItem(Index: Integer; const Value: TTaurusTLSX509File);
  public

    /// <summary>
    ///   Creates a new TTaurus​TLSX509Files object with AOwner as the owner of
    ///   the collection.
    /// </summary>
    /// <param name="AOwner">
    ///   The owner of the collection being created.
    /// </param>
    constructor Create(AOwner: TPersistent);

    /// <summary>Use this method to add a new item to the collection.</summary>
    function AddX509File: TTaurusTLSX509File;

    /// <summary>
    /// Individual TTaurus​TLSX509File objects that the collection contains.
    /// </summary>
    ///  Note that you can not use GetItem or SetIem since that's in an anscestor.
    property Items[Index: Integer]: TTaurusTLSX509File read GetX509FilesItem  //FI:C110 - getter or setter name is different
      write SetX509FilesItem; default;

  end;

  /// <summary>
  ///   <see cref="TaurusTLS|TTaurusTLSIOHandlerSocket.OnContextLoaderCustom" />
  ///   and
  ///   <see cref="TaurusTLS|TTaurusTLSServerIOHandler.OnContextLoaderCustom" />
  ///   and
  ///   <see cref="TaurusTLS|TTaurusTLSContext.OnContextLoaderCustom" />
  ///   event.
  /// </summary>
  /// <param name="ASender">
  ///   The object that triggers the event. Normally this is <c>TTaurusTLSContext.Parent</c>,
  ///   which is typically an instance of <c>TTaurusTLSServerIOHandler</c> or
  ///   <c>TTaurusTLSIOHandlerSocket</c>.
  /// </param>
  /// <param name="AContext">
  ///   The Context object that was created.
  /// </param>
  /// <param name="ASkipDefaultLoader">
  ///   Set to <c>True</c> to prevent execution of the default context loader.
  ///   Use this when you fully handle context initialization in this event.
  /// </param>
  TTaurusContextLoaderEvent = procedure (ASender: TObject; AContext: TTaurusTLSContext;
    var ASkipDefaultLoader: Boolean) of object;
  { TTaurusTLSOptions }
  /// <summary>
  /// Class that provides properties that effect TLS.
  /// </summary>
  TTaurusTLSOptions = class(TPersistent)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    FParent: TObject;
    fUseSystemRootCACertificateStore: Boolean;

    fMode: TTaurusTLSSSLMode;
    fMinTLSVersion: TTaurusTLSSSLVersion;
    fVerifyDepth: Integer;
    FSecurityLevel: TTaurusTLSSecurityLevel;
    fMethod: TTaurusTLSSSLVersion;
    fVerifyHostname: Boolean;
    fUseBidirectionalShutdown: Boolean;  //20260605 xjikka
    fVerifyDirs: String;
    fCipherList: String;
    fCipherSuites: String;
    fCipherServerPreference: Boolean;
    fVerifyMode: TTaurusTLSVerifyModeSet;
    procedure AssignTo(Destination: TPersistent); override;
    procedure SetMinTLSVersion(const AValue: TTaurusTLSSSLVersion);
    procedure SetSecurityLevel(const AValue: TTaurusTLSSecurityLevel);
  public

    /// <summary>
    /// Creates a new instance of TTaurusTLSOptions.
    /// </summary>
    constructor Create(AOwner: TObject);
    //
    /// <summary>
    /// The object that owns this TTaurusTLSOptions.
    /// </summary>
    /// <remarks>
    /// Should only be set by TaurusTLS itself.
    /// </remarks>
    property Parent: TObject read FParent write FParent;
    // procedure Assign(ASource: TPersistent); override;
  published
    /// <summary>
    ///   The Minimum TLS version you will accept. The maximum TLS version that
    ///   is accepted is TLS version 1.3.
    /// </summary>
    /// <remarks>
    ///   There is no guarantee that the minimum version you specify will be
    ///   available because that is partly determined by the Security level and
    ///   what is supported by the particular version of OpenSSL that is
    ///   deployed.
    /// </remarks>
    property MinTLSVersion: TTaurusTLSSSLVersion read fMinTLSVersion
      write fMinTLSVersion default DEF_MIN_TLSVERSION;
    /// <summary>
    ///   OpenSSL security level from <c>0</c> (permit anything) to <c>5</c>
    ///   (most restrictive). It may be one of the following values:<br />
    ///   <para>
    ///     <c>0</c> Permit anything This retains compatibility with previous
    ///     versions of OpenSSL.
    ///   </para>
    ///   <para>
    ///     <c>1</c> SSL 3.0 or later required. Cipher must have a minimum of 80
    ///     security bits. As a result RSA, DSA and DH keys shorter than 1024
    ///     bits and ECC keys shorter than 160 bits are prohibited. All export
    ///     cipher suites are prohibited since they all offer less than 80 bits
    ///     of security. Signatures using SHA1 and MD5 are also forbidden at
    ///     this level as they have less than 80 security bits.
    ///   </para>
    ///   <para>
    ///     <c>2</c> TLS 1.0 or later required. Cipher must have a minimum of
    ///     112 security bits. As a result RSA, DSA and DH keys shorter than
    ///     2048 bits and ECC keys shorter than 224 bits are prohibited. Any
    ///     cipher suite using RC4 is also prohibited. Compression is disabled.
    ///      <br />
    ///   </para>
    ///   <para>
    ///     <c>3</c> TLS 1.1 or later required. Cipher must have a minimum of
    ///     128 security bits. As a result RSA, DSA and DH keys shorter than
    ///     3072 bits and ECC keys shorter than 256 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled. <br />
    ///   </para>
    ///   <para>
    ///     <c>4</c> TLS 1.2 or later required. Cipher must have a minimum of
    ///     192 security bits. As a result RSA, DSA and DH keys shorter than
    ///     7680 bits and ECC keys shorter than 384 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled. <br />
    ///   </para>
    ///   <para>
    ///     <c>5</c> TLS 1.2 or later required. Cipher must have a minimum of
    ///     256 security bits. As a result RSA, DSA and DH keys shorter than
    ///     15360 bits and ECC keys shorter than 512 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled.
    ///   </para>
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_security_level/#default-callback-behaviour">
    ///   default-callback-behaviour
    /// </seealso>
    property SecurityLevel: TTaurusTLSSecurityLevel read FSecurityLevel
      write SetSecurityLevel default DEF_SECURITY_LEVEL;
    /// <summary>
    /// Determines which OpenSSL method should be callled.
    /// </summary>
    property Mode: TTaurusTLSSSLMode read fMode write fMode;
    /// <summary>
    /// Controls the peer verification. Can contain the following:<para>
    /// <c>sslvrfPeer</c> For servers, send certificate. For clients, verify
    /// server certificate.
    /// </para>
    /// <para>
    /// <c>sslvrfFailIfNoPeerCert</c> For servers, require client
    /// certificate.
    /// </para>
    /// <para>
    /// <c>sslvrfClientOnce</c> For servers, request client certificate only
    /// at initial handshake. Do not ask for certificate during
    /// renegotiation.
    /// </para>
    /// <para>
    /// <c>sslvrfPostHandshake</c> For servers, server will not send client
    /// certificate request during initial handshake. Send the request
    /// during the SSL_verify_client_post_handshake call.
    /// </para>
    /// </summary>
    property VerifyMode: TTaurusTLSVerifyModeSet read fVerifyMode
      write fVerifyMode;
    /// <summary>
    /// The maximum depth for the certificate chain verification allowed.
    /// </summary>
    property VerifyDepth: Integer read fVerifyDepth write fVerifyDepth;
    // property VerifyFile: String read fVerifyFile write fVerifyFile;
    /// <summary>
    /// Directories where to load root certificates from separated by colons.
    /// </summary>
    /// <remarks>
    /// Only the PEM files in the directories are loaded.
    /// </remarks>
    property VerifyDirs: String read fVerifyDirs write fVerifyDirs;
    /// <summary>
    /// Requires a TLS client to validate the certificate chain and match the
    /// peer certificate against the expected DNS name or IP address. With this
    /// option disabled, sslvrfPeer still requires chain verification.
    /// </summary>
    property VerifyHostname: Boolean read fVerifyHostname write fVerifyHostname
      default DEF_VERIFY_HOSTNAME;
    //20260605 xjikka
    /// <summary>
    /// When True, the TLS connection is shut down bidirectionally - a
    /// close_notify is sent and the peer's close_notify is awaited - instead of
    /// a one-way shutdown. This prevents the peer from treating the data stream
    /// as truncated (e.g. large FTPS uploads were being cut short at the end).
    /// Default is False (one-way shutdown, the historical behaviour).
    /// </summary>
    property UseBidirectionalShutdown: Boolean read fUseBidirectionalShutdown
      write fUseBidirectionalShutdown default DEF_USE_BIDIRECTIONAL_SHUTDOWN;
    /// <summary>
    /// Use the system's ROOT and CA certificate stores to verify certificates.
    /// </summary>
    property UseSystemRootCACertificateStore: Boolean
      read fUseSystemRootCACertificateStore write fUseSystemRootCACertificateStore
      default True;
    /// <summary>
    /// The colon-separated (:) list of ciphersuits you wish to use or left
    /// empty to use the default ciphers. The list should only contain ciphers
    /// that were:<list type="bullet">
    /// <item>
    /// Were compiled into the OpenSSL library.
    /// </item>
    /// <item>
    /// Are availble for the particular security level you set with the
    /// <see cref="TaurusTLS|TTaurusTLSOptions.SecurityLevel" />
    /// property
    /// </item>
    /// <item>
    /// Are avaiable with the TLS version used in the session. That can be
    /// between the <see
    /// cref="TaurusTLS|TTaurusTLSOptions.MinTLSVersion" /> property
    /// and TLS 1.3.
    /// </item>
    /// </list>
    /// <para>
    /// This property only controls ciphers used for TLS 1.2 and earlier. To
    /// control ciphersuites used for TLS 1.3, use the <see
    /// cref="TaurusTLS|TTaurusTLSOptions.CipherSuites" /> property instead.
    /// </para>
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.1/man3/SSL_CTX_set_cipher_list/">
    /// SSL_CTX_set_cipher_list
    /// </seealso>
    property CipherList: String read fCipherList write fCipherList;
    /// <summary>
    /// The colon-separated (:) list of TLS 1.3 ciphersuites you wish to use,
    /// using their standard TLS 1.3 names (for example
    /// <c>TLS_AES_256_GCM_SHA384</c>), or left empty to use OpenSSL's
    /// default. This property only controls ciphersuites used for TLS 1.3.
    /// To control ciphers used for TLS 1.2 and earlier, use the <see
    /// cref="TaurusTLS|TTaurusTLSOptions.CipherList" /> property instead.
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.1/man3/SSL_CTX_set_ciphersuites/">
    /// SSL_CTX_set_ciphersuites
    /// </seealso>
    property CipherSuites: String read fCipherSuites write fCipherSuites;
    /// <summary>
    /// When True, and this end of the connection is a TLS server, the
    /// server's cipher preference order is used to select the cipher instead
    /// of the client's. When False, the server follows the client's cipher
    /// preference order instead. Default is False.
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_options/">
    /// SSL_CTX_set_options
    /// </seealso>
    property CipherServerPreference: Boolean read fCipherServerPreference
      write fCipherServerPreference default DEF_CIPHER_SERVER_PREFERENCE;
  end;

  /// <summary>
  /// The TLS Context encapsolated into an object. This object is for internal
  /// use only. You should not be using it directly.
  /// </summary>
  TTaurusTLSContext = class(TObject)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    fUseSystemRootCACertificateStore: Boolean;
{$IFDEF USE_OBJECT_ARC}[Weak]
{$ENDIF} FParent: TObject;

    fMode: TTaurusTLSSSLMode;
    fsRootPublicKey, fsPublicKey, fsPrivateKey, fsDHParamsFile: String;
    fVerifyDepth: Integer;
    fVerifyMode: TTaurusTLSVerifyModeSet;
    FSecurityLevel: TTaurusTLSSecurityLevel;
    fMinTLSVersion: TTaurusTLSSSLVersion;

    // fVerifyFile: String;
    fVerifyDirs: String;
    fCipherList: String;
    fCipherSuites: String;
    fCipherServerPreference: Boolean;
    fContext: PSSL_CTX;
    fStatusInfoOn: Boolean;
    fMessageCBOn: Boolean;
    fSecurityLevelCBOn: Boolean;
    // fPasswordRoutineOn: Boolean;
    fVerifyOn: Boolean;
    fSessionId: Integer;
    fVerifyHostname: Boolean;
    fUseBidirectionalShutdown: Boolean;  //20260605 xjikka
    //20260116 xjikka:
    //  OnContextLoaderCustom allows custom TLS context initialization/loading
    //  (e.g. loading certificates/keys from TBytes, TStream, or other custom sources).
    //  Set ASkipDefaultLoader := True to prevent the default loader from running.
    //
    //  If TTaurusTLSIOHandlerSocket.OnContextLoaderCustom
    //  or TTaurusTLSServerIOHandler.OnContextLoaderCustom is assigned, it is propagated to
    //  TTaurusTLSContext.OnContextLoaderCustom in TTaurusTLSServerIOHandler.Init
    //  and TTaurusTLSIOHandlerSocket.Init after the TTaurusTLSContext instance is created.
    fOnContextLoaderCustom: TTaurusContextLoaderEvent;
{$IFDEF USE_WINDOWS_CERT_STORE}
    procedure LoadWindowsCertStore;  //PALOFF "Methods only called once from other method of the same class"
{$ENDIF}
    procedure SetSecurityLevel(const AValue: TTaurusTLSSecurityLevel);
    procedure DestroyContext;
    function GetSSLMethod: PSSL_METHOD; //PALOFF "Methods only called once from other method of the same class"
    function GetVerifyMode: TTaurusTLSVerifyModeSet;
  public

    /// <summary>
    ///   Creates an inactive context without loading OpenSSL.
    /// </summary>
    constructor Create;
    /// <summary>
    /// Frees resources and destroys the current instance.
    /// </summary>
    destructor Destroy; override;
    /// <summary>
    /// Initializes this TTaurusTLSContext after the properties have been set.
    /// </summary>
    procedure InitContext(CtxMode: TTaurusTLSCtxMode);
    /// <summary>
    /// Makes a copy of this TTaurusTLSContext.
    /// </summary>
    function Clone: TTaurusTLSContext;

    /// <summary>
    /// The OpenSSL SSL_CTX Object associated with this TTaurusTLSContext
    /// </summary>
    property Context: PSSL_CTX read fContext;
    /// <summary>
    /// The object that owns this one.
    /// </summary>
    property Parent: TObject read FParent write FParent;
    /// <summary>
    /// Set to True to set the Message callback.
    /// </summary>
    property MessageCBOn: Boolean read fMessageCBOn write fMessageCBOn;
    /// <summary>
    /// Set to True to set the StatusInfo callback.
    /// </summary>
    property StatusInfoOn: Boolean read fStatusInfoOn write fStatusInfoOn;
    /// <summary>
    /// Set to True to set the Verify callback.
    /// </summary>
    property VerifyOn: Boolean read fVerifyOn write fVerifyOn;
    /// <summary>
    /// Set to true to set the SecurityLevel callback.
    /// </summary>
    property SecurityLevelCBOn: Boolean read fSecurityLevelCBOn
      write fSecurityLevelCBOn;
    // THese can't be published in a TObject without a compiler warning.
    // published
    /// <summary>
    /// The Minimum TLS version you will accept. The maximum TLS version that
    /// is accepted is TLS version 1.3.
    /// </summary>
    property MinTLSVersion: TTaurusTLSSSLVersion read fMinTLSVersion
      write fMinTLSVersion;
    /// <summary>
    /// Determines which OpenSSL method should be callled.
    /// </summary>
    property Mode: TTaurusTLSSSLMode read fMode write fMode;
    /// <summary>
    ///   OpenSSL security level from <c>0</c> (permit anything) to <c>5</c>
    ///   (most restrictive). It may be one of the following values:<br />
    ///   <para>
    ///     <c>0</c> Permit anything This retains compatibility with previous
    ///     versions of OpenSSL.
    ///   </para>
    ///   <para>
    ///     <c>1</c> SSL 3.0 or later required. Cipher must have a minimum of 80
    ///     security bits. As a result RSA, DSA and DH keys shorter than 1024
    ///     bits and ECC keys shorter than 160 bits are prohibited. All export
    ///     cipher suites are prohibited since they all offer less than 80 bits
    ///     of security. Signatures using SHA1 and MD5 are also forbidden at
    ///     this level as they have less than 80 security bits.
    ///   </para>
    ///   <para>
    ///     <c>2</c> TLS 1.0 or later required. Cipher must have a minimum of
    ///     112 security bits. As a result RSA, DSA and DH keys shorter than
    ///     2048 bits and ECC keys shorter than 224 bits are prohibited. Any
    ///     cipher suite using RC4 is also prohibited. Compression is disabled.
    ///      <br />
    ///   </para>
    ///   <para>
    ///     <c>3</c> TLS 1.1 or later required. Cipher must have a minimum of
    ///     128 security bits. As a result RSA, DSA and DH keys shorter than
    ///     3072 bits and ECC keys shorter than 256 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled. <br />
    ///   </para>
    ///   <para>
    ///     <c>4</c> TLS 1.2 or later required. Cipher must have a minimum of
    ///     192 security bits. As a result RSA, DSA and DH keys shorter than
    ///     7680 bits and ECC keys shorter than 384 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled. <br />
    ///   </para>
    ///   <para>
    ///     <c>5</c> TLS 1.2 or later required. Cipher must have a minimum of
    ///     256 security bits. As a result RSA, DSA and DH keys shorter than
    ///     15360 bits and ECC keys shorter than 512 bits are prohibited. Cipher
    ///     suites not offering forward secrecy are prohibited. Compression is
    ///     disabled. Session tickets are disabled.
    ///   </para>
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_security_level/#default-callback-behaviour">
    ///   default-callback-behaviour
    /// </seealso>
    property SecurityLevel: TTaurusTLSSecurityLevel read FSecurityLevel
      write SetSecurityLevel;
    /// <summary>
    /// Root certificate file.
    /// </summary>
    property RootPublicKey: String read fsRootPublicKey write fsRootPublicKey;
    /// <summary>
    /// Client or Server certificate file.
    /// </summary>
    property PublicKey: String read fsPublicKey write fsPublicKey;
    /// <summary>
    /// The colon-separated (:) list of ciphersuits you wish to use or left
    /// empty to use the default ciphers. The list should only contain ciphers
    /// that were:<list type="bullet">
    /// <item>
    /// Were compiled into the OpenSSL library.
    /// </item>
    /// <item>
    /// Are availble for the particular security level you set with the
    /// <see cref="TaurusTLS|TTaurusTLSOptions.SecurityLevel" />
    /// property
    /// </item>
    /// <item>
    /// Are avaiable with the TLS version used in the session. That can be
    /// between the <see
    /// cref="TaurusTLS|TTaurusTLSOptions.MinTLSVersion" /> property
    /// and TLS 1.3.
    /// </item>
    /// </list>
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.1/man3/SSL_CTX_set_cipher_list/">
    /// SSL_CTX_set_cipher_list
    /// </seealso>
    property CipherList: String read fCipherList write fCipherList;
    /// <summary>
    /// The colon-separated (:) list of TLS 1.3 ciphersuites you wish to use,
    /// using their standard TLS 1.3 names (for example
    /// <c>TLS_AES_256_GCM_SHA384</c>), or left empty to use OpenSSL's
    /// default. This only controls ciphersuites used for TLS 1.3. To control
    /// ciphers used for TLS 1.2 and earlier, use <see
    /// cref="TaurusTLS|TTaurusTLSContext.CipherList" /> instead.
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.1/man3/SSL_CTX_set_ciphersuites/">
    /// SSL_CTX_set_ciphersuites
    /// </seealso>
    property CipherSuites: String read fCipherSuites write fCipherSuites;
    /// <summary>
    /// When True, and this context is used as a TLS server, the server's
    /// cipher preference order is used to select the cipher instead of the
    /// client's. When False, the server follows the client's cipher
    /// preference order instead. Default is False.
    /// </summary>
    /// <seealso
    /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_options/">
    /// SSL_CTX_set_options
    /// </seealso>
    property CipherServerPreference: Boolean read fCipherServerPreference
      write fCipherServerPreference default DEF_CIPHER_SERVER_PREFERENCE;
    /// <summary>
    /// Private Key file.
    /// </summary>
    property PrivateKey: String read fsPrivateKey write fsPrivateKey;
    /// <summary>
    /// DH Parameters file.
    /// </summary>
    property DHParamsFile: String read fsDHParamsFile write fsDHParamsFile;
    /// <summary>
    /// Use system's certificate store to verify certificates.
    /// </summary>
    property UseSystemRootCACertificateStore: Boolean
      read fUseSystemRootCACertificateStore write fUseSystemRootCACertificateStore;
    /// <summary>
    /// Directories where to load root certificates from separated by colons.
    /// </summary>
    /// <remarks>
    /// Only the PEM files in the directories are loaded.
    /// </remarks>
    property VerifyDirs: String read fVerifyDirs write fVerifyDirs;
    /// <summary>
    /// Controls the peer verification. Can contain the following:<para>
    /// <c>sslvrfPeer</c> For servers, send certificate. For clients, verify
    /// server certificate.
    /// </para>
    /// <para>
    /// <c>sslvrfFailIfNoPeerCert</c> For servers, require client
    /// certificate
    /// </para>
    /// <para>
    /// <c>sslvrfClientOnce</c> For servers, request client certificate only
    /// at initial handshake. Do not ask for certificate during
    /// renegotiation.
    /// </para>
    /// <para>
    /// <c>sslvrfPostHandshake</c> For servers, server will not send client
    /// certificate request during initial handshake. Send the request
    /// during the SSL_verify_client_post_handshake call.
    /// </para>
    /// </summary>
    property VerifyMode: TTaurusTLSVerifyModeSet read fVerifyMode
      write fVerifyMode;
    /// <summary>
    ///   The maximum depth for the certificate chain verification allowed.
    /// </summary>
    /// <remarks>
    ///   This value should be at least 3 since most certificate validity chains
    ///   are 3 certificates deep. Those certificatse usually are the root
    ///   certificate for the certificate authority, an intermediate certificate
    ///   for the certificate authority, and the server or leaf certificate.
    /// </remarks>
    property VerifyDepth: Integer read fVerifyDepth write fVerifyDepth
       default DEFAULT_VERIFY_DEPTH;
    /// <summary>
    /// Peer Certificate must match hostname
    /// </summary>
    property VerifyHostname: Boolean read fVerifyHostname write fVerifyHostname
       default DEF_VERIFY_HOSTNAME;
    //20260605 xjikka
    /// <summary>
    /// Use bidirectional TLS shutdown (send close_notify and wait for peer's)
    /// </summary>
    property UseBidirectionalShutdown: Boolean read fUseBidirectionalShutdown
       write fUseBidirectionalShutdown default DEF_USE_BIDIRECTIONAL_SHUTDOWN;
  /// <summary>
  ///   This event is triggered when the context is initialized and permits you
  ///   to customize the initialization behavior.
  /// </summary>
  /// <param name="ASender">
  ///   The object that triggers the event. Normally this is <c>TTaurusTLSContext.Parent</c>,
  ///   which is typically an instance of <c>TTaurusTLSServerIOHandler</c> or
  ///   <c>TTaurusTLSIOHandlerSocket</c>.
  /// </param>
  /// <param name="AContext">
  ///   The Context object that was created.
  /// </param>
  /// <param name="ASkipDefaultLoader">
  ///   Set to <c>True</c> to prevent execution of the default context loader.
  ///   Use this when you fully handle context initialization in this event.
  /// </param>
    property OnContextLoaderCustom: TTaurusContextLoaderEvent read fOnContextLoaderCustom
      write fOnContextLoaderCustom;
  end;

  /// <summary>
  ///   Read status of TLS Connection.
  /// </summary>
  TTaurusTLSReadStatus = (
    /// <summary>
    ///   if application data pending, or if it looks like we have disconnected
    /// </summary>
   sslDataAvailable,
    /// <summary>
   ///   try again later
   /// </summary>
   sslNoData,
   /// <summary>
   ///   if the connection has been shutdown
   /// </summary>
   sslEOF,
   /// <summary>
   ///   error state indicated
   /// </summary>
   sslUnrecoverableError);
  { TTaurusTLSSocket }
  /// <summary>
  ///   Properties and methods for dealing with a TLS Socket.
  /// </summary>
  TTaurusTLSSocket = class(TObject)
{$IFDEF SIGPIPE_MASK}
{ BUGFIX: Fixes issue #217 and #240 }
  {$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict {$ENDIF}private class var
    /// <summary>
    /// This variable needs to mitigate SIGPIPE crash in Linux environment
    /// This variable is initialized in the <c>class constructor Create</c>
    /// once and used in the methods <c>Accpet</c> and <c>Connect</c> to setup
    /// POSIX thread.
    /// </summary>
    FSigSet: sigset_t;
{$ENDIF}
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict {$ENDIF}private
    function GetHasPendingAppData: boolean; {$IFDEF USE_INLINE}inline; {$ENDIF}
  private type
    THandshakeFlag = (hfComplete, hfCertificateVerified, hfHostnameChecked,
      hfVerificationErrorAccepted);
    THandshakeFlags = set of THandshakeFlag;
  private
    FHandshakeFlags: THandshakeFlags;
    FSessionHost: string;
    FRejectedVerifyError: TIdC_LONG;
    FVerifyException: TObject;
    procedure ShutdownTLS(ABidirectional: Boolean);
      {$IFDEF USE_INLINE}inline; {$ENDIF}
    function VerifyPeerCertificate(APreverifyOK: TIdC_INT;
      AStore: PX509_STORE_CTX): TIdC_INT;
    function CanReuseSession(ASource: TTaurusTLSSocket;
      APolicy: TTaurusTLSIOHandlerSocket; AVerifyPeer: Boolean;
      const AIdentity: string): Boolean;
{$IFDEF USE_STRICT_PRIVATE_PROTECTED}strict {$ENDIF}protected
    fSession: PSSL_SESSION;
{$IFDEF USE_OBJECT_ARC}[Weak]
{$ENDIF} FParent: TObject;
    fPeerCert: TTaurusTLSX509; //PALOFF "Created and freed objects"
    fSSL: PSSL;
    fSSLCipher: TTaurusTLSCipher;
    fSSLContext: TTaurusTLSContext;
    fHostName: String;
    fVerifyHostname: Boolean;

    function GetSSLProtocolVersion: TTaurusTLSSSLVersion;
    function GetSSLProtocolVersionStr: string;
    function GetPeerCert: TTaurusTLSX509;

    function GetCipher: TTaurusTLSCipher;
    function GetVerifyHostname: Boolean;
    procedure SetVerifyHostName(const Value: Boolean);
{$IFDEF SIGPIPE_MASK}
{ BUGFIX: Fixes issue #217 and #240 }
    /// <summary>
    /// The <c>MaskSigPipe</c> excludes the POSIX SIGPIPE signal
    /// for the running thread.
    /// </summary>
    class procedure MaskSigPipe;  {$IFDEF USE_INLINE}inline; {$ENDIF}
{$ENDIF}
  public
{$IFDEF SIGPIPE_MASK}
{ BUGFIX: Fixes issue #217 and #240 }
    /// <summary>
    /// Initialized the <c>FSigSet</c> variable once on application starts.
    /// </summary>
    class constructor Create;
{$ENDIF}
    /// <summary>
    /// Creates a new instance of TTaurusTLSSocket.
    /// </summary>
    /// <param name="AParent">
    /// The TObject that will own the new instance.
    /// </param>
    constructor Create(AParent: TObject);
    /// <summary>
    /// Frees resources and destroys the current instance.
    /// </summary>
    destructor Destroy; override;
    /// <summary>
    /// Return an error code for the previous I/O operation.
    /// </summary>
    /// <param name="retCode">
    /// Return code from the previous function.
    /// </param>
    /// <returns>
    /// The error code
    /// </returns>
    function GetSSLError(retCode: Integer): Integer;
    /// <summary>
    /// Accept a TLS connection.
    /// </summary>
    /// <param name="pHandle">
    /// The connection to negotiate TLS with.
    /// </param>
    procedure Accept(const pHandle: TIdStackSocketHandle);
    /// <summary>
    /// Make a TLS connection.
    /// </summary>
    /// <param name="pHandle">
    /// The connection to negotiate TLS with.
    /// </param>
    procedure Connect(const pHandle: TIdStackSocketHandle);
    /// <summary>
    /// Encrypt bytes and send them to the peer.
    /// </summary>
    /// <param name="ABuffer">
    /// Buffer to encrypt and send.
    /// </param>
    /// <param name="AOffset">
    /// Offset into buffer.
    /// </param>
    /// <param name="ALength">
    /// number of bytes to send.
    /// </param>
    /// <returns>
    /// Number of bytes sent.
    /// </returns>
    function Send(const ABuffer: TIdBytes; const AOffset, ALength: TIdC_SIZET)
      : TIdC_SIZET;
    /// <summary>
    /// Receives bytes that after they have been decrypted.
    /// </summary>
    /// <param name="VBuffer">
    /// The buffer for bytes read
    /// </param>
    /// <returns>
    /// The number of bytes read.
    /// </returns>
    function Recv(var VBuffer: TIdBytes): TIdC_SIZET;
    /// <summary>
    ///   Checks the TLS Connection for data avilablity.
    /// </summary>
    /// <returns>
    ///   Read status of TLS Connection.
    /// </returns>
    function Readable: TTaurusTLSReadStatus;
    /// <summary>
    /// The Session ID as a string
    /// </summary>
    /// <returns>
    /// Session ID
    /// </returns>
    function GetSessionIDAsString: String;
    /// <summary>
    ///   Displays if the underlayed SSL object contains decoded data for
    ///   reading.
    /// </summary>
    property HasPendingAppData: boolean read GetHasPendingAppData;
    /// <summary>
    /// OpenSSL SSL object.
    /// </summary>
    property SSL: PSSL read fSSL;
    /// <summary>
    /// SSL Context for this connection.
    /// </summary>
    property SSLContext: TTaurusTLSContext read fSSLContext write fSSLContext;
    /// <summary>
    /// The TTaurusTLSIOHandlerSocket or TTaurusTLSServerIOHandler that owns
    /// this object.
    /// </summary>
    property Parent: TObject read FParent;
    /// <summary>
    /// The peer's certificate encapsolated in a <see cref="TTaurusTLSX509" /> object.
    /// </summary>
    property PeerCert: TTaurusTLSX509 read GetPeerCert;
    /// <summary>
    /// TLS Cipher information.
    /// </summary>
    property Cipher: TTaurusTLSCipher read GetCipher;
    /// <summary>
    /// Name of peer you are connected to.
    /// </summary>
    /// <remarks>
    /// Used to verify that the Peer Certificate matches the HostName.
    /// </remarks>
    property HostName: String read fHostName write fHostName;
    /// <summary>
    /// TLS Protocol version in use.
    /// </summary>
    property SSLProtocolVersion: TTaurusTLSSSLVersion read GetSSLProtocolVersion;
    /// <summary>
    /// TLS Protocol version in use as a string.
    /// </summary>
    property SSLProtocolVersionStr: string read GetSSLProtocolVersionStr;
    /// <summary>
    /// Peer Certificate must match hostname
    /// </summary>
    property VerifyHostname: Boolean read GetVerifyHostname
      write SetVerifyHostName;
  end;

  /// <summary>
  /// TTaurusTLSIOHandlerSocket and TTaurusTLSServerIOHandler common
  /// interface. This is here because both classes do not share a common
  /// anscestor. This bridges the gap.
  /// </summary>
  ITaurusTLSCallbackHelper = interface(IInterface)
    ['{F79BDC4C-4B26-446A-8EF1-9B0818321FAF}']
    /// <summary>
    /// Called when the Debug Message Callback is invoked.
    /// </summary>
    /// <param name="AWrite">
    /// True if packet was written. False if packet was read.
    /// </param>
    /// <param name="AVersion">
    /// TLS version of packet.
    /// </param>
    /// <param name="AContentType">
    /// Integer value may be one of the SSL3_RT_ and TLS1_RT_ content-type
    /// constants
    /// </param>
    /// <param name="buf">
    /// The contents of the packet.
    /// </param>
    /// <param name="SSL">
    /// The SSL object where the event occurred.
    /// </param>
    procedure DoOnDebugMessage(const AWrite: Boolean; AVersion: TTaurusMsgCBVer;
      AContentType: TIdC_INT; const buf: TIdBytes; SSL: PSSL);
    /// <summary>
    /// Called when the GetPassword callback is invoked.
    /// </summary>
    /// <param name="AIsWrite">
    /// True if the password is written/encrypted and typically the password
    /// is prompted for twice to prevent entry error.
    /// </param>
    /// <param name="VOk">
    /// Set this value to true if a password was retreived or false if password
    /// retreival failed (for example, the user clicked a cancel button).
    /// </param>
    /// <returns>
    /// The password the event handler returned.
    /// </returns>
    function GetPassword(const AIsWrite: Boolean; out VOk: Boolean): string;
    /// <summary>
    /// Called when the StatusInfo callback is invoked.
    /// </summary>
    /// <param name="ASSL">
    /// The PSSL value associated with the event.
    /// </param>
    /// <param name="AWhere">
    /// A set of bitmasks that indicate where the event was called
    /// </param>
    /// <param name="Aret">
    /// A value indicating a particular message
    /// </param>
    procedure StatusInfo(const ASSL: PSSL; AWhere, Aret: TIdC_INT);
    /// <summary>
    /// Called when the VerifyError callback is invoked.
    /// </summary>
    /// <param name="ACertificate">
    /// The certificate to be validated as a <see cref="TTaurusTLSX509" />
    /// </param>
    /// <param name="AError">
    /// The validation error if the certificate failed validation.
    /// </param>
    /// <returns>
    /// True if the certificate if you wish to accept the certificate or false
    /// if you wish to reject it.
    /// </returns>
    function VerifyError(ACertificate: TTaurusTLSX509;
      const AError: TIdC_LONG): Boolean;
    /// <summary>
    /// Handles certificate verification during the TLS handshake.
    /// Called once for each certificate in the chain to determine whether verification should continue.
    /// </summary>
    /// <param name="APreverify_ok">
    /// Indicates whether OpenSSL considers the current certificate valid at this stage:
    /// 1 = passed verification so far; 0 = failed verification.
    /// </param>
    /// <param name="ACertificate">
    /// The current certificate being verified, represented as a <c>TTaurusTLSX509</c> instance.
    /// </param>
    /// <param name="ADepth">
    /// The position of the certificate in the chain (0 = peer certificate, higher numbers = issuer certificates).
    /// </param>
    /// <param name="AError">
    /// The OpenSSL error code associated with this certificate if verification failed.
    /// </param>
    /// <param name="AMsg">
    /// The OpenSSL error message string corresponding to <c>AError</c>.
    /// </param>
    /// <param name="ADescr">
    /// A human-readable description of the verification error or status.
    /// </param>
    /// <param name="VContinue">
    /// Set this to <c>False</c> to stop verification immediately and fail the handshake.
    /// Leave as <c>True</c> to continue verification.
    /// </param>
    procedure VerifyCallback(const APreverify_ok: TIdC_INT;
      ACertificate: TTaurusTLSX509; const ADepth: Integer;
      const AError: TIdC_LONG; const AMsg, ADescr: String;
      var VContinue: Boolean);
    /// <summary>
    /// Called when the SecurityLevel callback is invoked.
    /// </summary>
    /// <param name="AsslSocket">
    /// The SSL socket where the event occurred.
    /// </param>
    /// <param name="ACtx">
    /// The SSL_CTX object where the event occurred.
    /// </param>
    /// <param name="op">
    /// The operation expressed as an integer. This is one of the SSL_SECOP_*
    /// values.
    /// </param>
    /// <param name="bits">
    /// Number of security bits the cipher has.
    /// </param>
    /// <param name="ACipherNid">
    /// The Numberic Identifier (NID) of the cipher.
    /// </param>
    /// <param name="VAccepted">
    /// Return true if you will accept the connection attempt.
    /// </param>
    procedure SecurityLevelCB(const AsslSocket: PSSL; ACtx: PSSL_CTX;
      const op, bits: TIdC_INT; const ACipherNid: TIdC_INT;
      out VAccepted: Boolean);
    /// <summary>
    /// Called to obtain this instance as a TTaurusTLSIOHandlerSocket.
    /// </summary>
    /// <returns>
    /// The object instance as a TTaurusTLSIOHandlerSocket or nil if this not
    /// a TTaurusTLSIOHandlerSocket.
    /// </returns>
    function GetIOHandlerSelf: TTaurusTLSIOHandlerSocket;
  end;

  /// <summary>
  /// TaurusTLS component that enables TLS in a TIdTCPClientCustom descendant.
  /// </summary>
  TTaurusTLSIOHandlerSocket = class(TIdSSLIOHandlerSocketBase,
    ITaurusTLSCallbackHelper)
    private
      //This needs to be private, not strict private
      //so we can set it in the clone method for FTP data
      //channel SNI.
      fHostname : String;
      FDataChannelHost: string;
      // OpenSSL Autoloading/Autoinitialization flag
      // Added in TaurusTLS 1.1
      // Allows to simplify backward compatibility with 1.0
      fAutoLoad: Boolean;
      fInitializing: Boolean;
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    //20260116 xjikka:
    //  OnContextLoaderCustom allows custom TLS context initialization/loading
    //  (e.g. loading certificates/keys from TBytes, TStream, or other custom sources).
    //  Set ASkipDefaultLoader := True to prevent the default loader from running.
    //
    //  If TTaurusTLSIOHandlerSocket.OnContextLoaderCustom is assigned, it is propagated to
    //  TTaurusTLSContext.OnContextLoaderCustom in TTaurusTLSIOHandlerSocket.Init
    //  after the TTaurusTLSContext instance is created.
    fOnContextLoaderCustom: TTaurusContextLoaderEvent;
    fClientCert: TTaurusTLSX509File;  //PALOFF "Created and freed objects"
    fSSLContext: TTaurusTLSContext;  //PALOFF "Created and freed objects"
    fSSLOptions: TTaurusTLSOptions;  //PALOFF "Created and freed objects"
    fSSLSocket: TTaurusTLSSocket;  //PALOFF "Created and freed objects"
    // fPeerCert: TTaurusTLSX509;
    FOnDebugMessage: TOnDebugMessageEvent;
    FOnStatusInfo: TOnStatusEvent;
    fOnGetPassword: TOnGetPasswordEvent;
    fOnSecurityLevel: TOnSecurityLevelEvent;
    fOnVerifyError: TOnVerifyErrorEvent;
    // fSSLLayerClosed: Boolean;
    fOnBeforeConnect: TOnIOHandlerNotify;
    FOnSSLNegotiated: TOnIOHandlerNotify;
    fOnVerifyCallback: TOnVerifyCallbackEvent;

    // function GetPeerCert: TTaurusTLSX509;
    // procedure CreateSSLContext(axMode: TTaurusTLSSSLMode);
    //
    procedure SetSocketTimeout(ATimeOut: Integer); // PALOFF WARN11-Value parameters that are set
    procedure SetPassThrough(const Value: Boolean); override;
    function RecvEnc(var VBuffer: TIdBytes): Integer; override;
    function SendEnc(const ABuffer: TIdBytes; const AOffset, ALength: Integer)
      : Integer; override;
    procedure Init;
    function TryAutoLoad: boolean; // PALOFF REDU14-Methods only called once from other method of the same class
      {$IFDEF USE_INLINE} inline; {$ENDIF}
    procedure OpenEncodedConnection;
    // some overrides from base classes
    procedure InitComponent; override;
    procedure ConnectClient; override;
    function CheckForError(ALastResult: Integer): Integer; override;
    procedure RaiseError(AError: Integer); override;

    { ITaurusTLSCallbackHelper }
    procedure DoOnDebugMessage(const AWrite: Boolean; AVersion: TTaurusMsgCBVer;
      AContentType: TIdC_INT; const buf: TIdBytes; SSL: PSSL);
    function GetPassword(const AIsWrite: Boolean; out VOk: Boolean): string;
    procedure StatusInfo(const AsslSocket: PSSL; AWhere, Aret: TIdC_INT);
    function VerifyError(ACertificate: TTaurusTLSX509;
      const AError: TIdC_LONG): Boolean;
    procedure VerifyCallback(const APreverify_ok: TIdC_INT;
      ACertificate: TTaurusTLSX509; const ADepth: Integer;
      const AError: TIdC_LONG; const AMsg, ADescr: String;
      var VContinue: Boolean);
    procedure SecurityLevelCB(const AsslSocket: PSSL; ACtx: PSSL_CTX;
      const op, bits: TIdC_INT; const ACipherNid: TIdC_INT;
      out VAccepted: Boolean);
    function GetIOHandlerSelf: TTaurusTLSIOHandlerSocket;
  public

    /// <summary>
    /// Frees resources and destroys the current instance.
    /// </summary>
    destructor Destroy; override;
    /// <summary>
    /// Called by Indy (Internet Direct) to make an IOHandler for TIdFTP
    /// data channel connection. The new IOHandler inherits the control
    /// connection's certificate policy and expected identity. The address
    /// supplied by the FTP PASV/EPSV command is the transport endpoint.
    /// </summary>
    /// <returns>
    /// The TTaurusTLSIOHandlerSocket that was created.
    /// </returns>
    /// <remarks>
    /// You should not call this directly.
    /// </remarks>
    function Clone: TIdSSLIOHandlerSocketBase; override;
    /// <summary>
    /// Called by Indy (Internet Direct) or this component and starts the TLS
    /// negotiation.
    /// </summary>
    /// <remarks>
    /// You should not call this directly.
    /// </remarks>
    procedure StartSSL; override;
    /// <summary>
    /// Called by Indy (Internet Direct) after a connection is accepted. This
    /// initiates the TLS handshake sequemce if Passthrough is False by
    /// calling the StartSSL method.
    /// </summary>
    /// <remarks>
    /// You should not call this directly.
    /// </remarks>
    procedure AfterAccept; override;
    /// <summary>
    /// Called by Indy (Internet Direct) and closes the Connection.
    /// </summary>
    /// <remarks>
    /// You should not call this directly.
    /// </remarks>
    procedure Close; override;  //PALOFF
    /// <summary>
    /// Called by Indy (Internet Direct) and establishes the cconnection.
    /// </summary>
    /// <remarks>
    /// You should not call this directly.
    /// </remarks>
    procedure Open; override;
    /// <summary>
    /// Called by Indy. If the Passthrough property is False, the TLS
    /// connection is checked for pending decrypted data before calling the
    /// inherited Readable method.
    /// </summary>
    /// <param name="AMSec">
    /// The number of millaseconds to wait.
    /// </param>
    /// <returns>
    /// True if there was decrypted data or the inherited Readable method
    /// returned true.
    /// </returns>
    /// <remarks>
    /// You should not call this method directly.
    /// </remarks>
    function Readable(AMSec: Integer = IdTimeoutDefault): Boolean; override;
    /// <summary>
    /// The current TLS socket, or <c>nil</c> if none is allocated.
    /// </summary>
    /// <remarks>
    /// The IOHandler owns this object. Setting <c>PassThrough</c> to
    /// <c>True</c> or closing the connection can free it. A later TLS
    /// negotiation can create a new object. Do not keep a reference
    /// across these operations.
    ///
    /// Access from another thread requires synchronization. Protect both
    /// reading this property and using the returned object with the same
    /// lock used for IOHandler operations, including changes to
    /// <c>PassThrough</c> and calls to <c>Close</c>.
    /// </remarks>
    property SSLSocket: TTaurusTLSSocket read fSSLSocket write fSSLSocket;

    /// <summary>
    /// Occurs before TLS negotiation begins.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    property OnBeforeConnect: TOnIOHandlerNotify read fOnBeforeConnect
      write fOnBeforeConnect;
    /// <summary>
    /// The SSL Context for the TTaurusTLSIOHandlerSocket.
    /// </summary>
    /// <remarks>
    /// The SSL Context is for internal use only. You should not be using it
    /// directly.
    /// </remarks>
    property SSLContext: TTaurusTLSContext read fSSLContext write fSSLContext;
    /// <summary>
    /// Occurs when a TLS packet is read or sent.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="AWrite">
    /// True if packet was written. False if packet was read.
    /// </param>
    /// <param name="AVersion">
    /// TLS version of packet.
    /// </param>
    /// <param name="AContentType">
    /// Integer value may be one of the SSL3_RT_ and TLS1_RT_ content-type
    /// constants
    /// </param>
    /// <param name="buf">
    /// The contents of the packet.
    /// </param>
    /// <param name="SSL">
    /// The SSL object where the event occurred.
    /// </param>
    property OnDebugMessage: TOnDebugMessageEvent read FOnDebugMessage
      write FOnDebugMessage;
  published
    /// <summary>
    ///   Automatically loads shared OpenSSL libraries or initializes statically
    ///   linked OpenSSL when the IOHandler is initialized.
    /// </summary>
    /// <remarks>
    ///   Defaults to False, requiring explicit initialization through the <see
    ///   cref="TaurusTLSLoader|IOpenSSLLoader">IOpenSSLloader</see> interface.
    ///   When True, initialization calls the loader if it is not ready. Loading
    ///   and TLS context initialization errors propagate even when the
    ///   connection starts in plaintext mode. This property does not select TLS
    ///   mode or unload OpenSSL when the IOHandler is destroyed.
    /// </remarks>
    property AutoLoad: Boolean read fAutoLoad write fAutoLoad default False;
    /// <summary>
    /// Client certificate to send to the TLS Server.
    /// </summary>
    property ClientCert: TTaurusTLSX509File read fClientCert;
    /// <summary>
    /// Occurs when TLS negotiation is concluded.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    property OnSSLNegotiated: TOnIOHandlerNotify read FOnSSLNegotiated
      write FOnSSLNegotiated;
    /// <summary>
    /// Properties that effect TLS.
    /// </summary>
    property SSLOptions: TTaurusTLSOptions read fSSLOptions write fSSLOptions;
    /// <summary>
    /// Occurs when there is a status message.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="AsslSocket">
    /// The PSSL value associated with the event.
    /// </param>
    /// <param name="AWhere">
    /// A set of bitmasks that indicate where the event was called
    /// </param>
    /// <param name="Aret">
    /// A value indicating a particular message
    /// </param>
    /// <param name="AType">
    /// The AWhere value represented as a string
    /// </param>
    /// <param name="AMsg">
    /// The Aret value represented as a string
    /// </param>
    property OnStatusInfo: TOnStatusEvent read FOnStatusInfo
      write FOnStatusInfo;
    /// <summary>
    /// Occurs when a password is required.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="VPassword">
    /// Return value indicating the password.
    /// </param>
    /// <param name="AIsWrite">
    /// True if the password is written/encrypted and typically the password
    /// is prompted for twice to prevent entry error.
    /// </param>
    /// <param name="VOk">
    /// Set this value to true if a password was retreived or false if password
    /// retreival failed (for example, the user clicked a cancel button).
    /// </param>
    property OnGetPassword: TOnGetPasswordEvent read fOnGetPassword
      write fOnGetPassword;
    /// <summary>
    /// Occurs when a connection attempt is made to a server and allows you to
    /// accept or reject a server based on your own criteria.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="AsslSocket">
    /// The SSL socket where the event occurred.
    /// </param>
    /// <param name="ACtx">
    /// The SSL_CTX object where the event occurred.
    /// </param>
    /// <param name="op">
    /// The operation expressed as an integer. This is one of the SSL_SECOP_*
    /// values.
    /// </param>
    /// <param name="bits">
    /// Number of security bits the cipher has.
    /// </param>
    /// <param name="ACipherNid">
    /// The Numeric Identifier (NID) of the cipher.
    /// </param>
    /// <param name="ACipher">
    /// The name of the cipher.
    /// </param>
    /// <param name="VAccepted">
    /// Return true if you will accept the connection attempt.
    /// </param>
    property OnSecurityLevel: TOnSecurityLevelEvent read fOnSecurityLevel
      write fOnSecurityLevel;
    /// <summary>
    /// Occurs for each client certificate-verification error during the TLS handshake.
    /// </summary>
    /// <remarks>
    /// This event runs on the thread performing the TLS handshake. Different
    /// connections can call the same handler concurrently. TaurusTLS does not
    /// serialize these calls. The application must synchronize access to
    /// shared resources used by the handler.
    /// </remarks>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="ACertificate">
    /// The chain certificate being checked when the error occurred.
    /// </param>
    /// <param name="AError">
    /// The validation error code.
    /// </param>
    /// <param name="AMsg">
    /// The message string OpenSSL returned describing the failure breifly.
    /// </param>
    /// <param name="ADescr">
    /// A description of the failure in a long form for display to user in
    /// something such as a message-box.
    /// </param>
    /// <param name="VOk">
    /// Starts at False for each reported error. Set it to True to accept
    /// this error and continue checking the certificate chain.
    /// </param>
    property OnVerifyError: TOnVerifyErrorEvent read fOnVerifyError
      write fOnVerifyError;
    /// <summary>
    /// Occurs when a certificate in the TLS chain is being verified during the handshake.
    /// Use this event to inspect the intermediate result and current certificate
    /// and decide whether verification should continue.
    /// </summary>
    /// <remarks>
    /// This event runs on the thread performing the TLS handshake. Different
    /// connections can call the same handler concurrently. TaurusTLS does not
    /// serialize these calls. The application must synchronize access to
    /// shared resources used by the handler.
    /// </remarks>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="APreverify_ok">
    /// Indicates whether the certificate at the current depth passed internal OpenSSL verification so far.
    /// 1 = passed, 0 = failed.
    /// </param>
    /// <param name="ACertificate">
    /// The current certificate being verified, wrapped in a TTaurusTLSX509 helper for easier inspection.
    /// </param>
    /// <param name="ADepth">
    /// The position of the certificate in the chain, where 0 is the peer/leaf certificate.
    /// </param>
    /// <param name="AError">
    /// The OpenSSL error code associated with this certificate, if any.
    /// </param>
    /// <param name="AMsg">
    /// The OpenSSL error string corresponding to AError.
    /// </param>
    /// <param name="ADescr">
    /// A descriptive message suitable for logging or display.
    /// </param>
    /// <param name="VContinue">
    /// Set to False to immediately terminate verification with failure.
    /// Set to True to allow verification to proceed.
    /// </param>
    property OnVerifyCallback: TOnVerifyCallbackEvent read fOnVerifyCallback
      write fOnVerifyCallback;
    /// <summary>
    ///   This event is triggered when the context is initialized and permits you
    ///   to customize the initialization behavior.
    /// </summary>
    /// <param name="ASender">
    ///   The object that triggers the event. Normally this is <c>TTaurusTLSContext.Parent</c>,
    ///   which is typically this instance of <c>TTaurusTLSIOHandlerSocket</c>.
    /// </param>
    /// <param name="AContext">
    ///   The Context object that was created.
    /// </param>
    /// <param name="ASkipDefaultLoader">
    ///   Set to <c>True</c> to prevent execution of the default context loader.
    ///   Use this when you fully handle context initialization in this event.
    /// </param>
    property OnContextLoaderCustom: TTaurusContextLoaderEvent read  fOnContextLoaderCustom
      write fOnContextLoaderCustom;
  end;

  /// <summary>
  /// TaurusTLS component that enables TLS in a TIdCustomTCPServer descendant
  /// </summary>
  TTaurusTLSServerIOHandler = class(TIdServerIOHandlerSSLBase,
    ITaurusTLSCallbackHelper)
  private
    fAutoLoad: Boolean;
    fInitializing: Boolean;
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} protected
    //20260116 xjikka:
    //  OnContextLoaderCustom allows custom TLS context initialization/loading
    //  (e.g. loading certificates/keys from TBytes, TStream, or other custom sources).
    //  Set ASkipDefaultLoader := True to prevent the default loader from running.
    //
    //  If TTaurusTLSServerIOHandler.OnContextLoaderCustom is assigned, it is propagated to
    //  TTaurusTLSContext.OnContextLoaderCustom in TTaurusTLSServerIOHandler.Init
    //  and TTaurusTLSIOHandlerSocket.Init after the TTaurusTLSContext instance is created.
    fOnContextLoaderCustom: TTaurusContextLoaderEvent;
    fCertificates: TTaurusTLSX509Files;  //PALOFF "Created and freed objects"
    fDefaultCert: TTaurusTLSX509File; //PALOFF "Created and freed objects"
    fSSLOptions: TTaurusTLSOptions;   //PALOFF "Created and freed objects"
    fSSLContext: TTaurusTLSContext;   //PALOFF "Created and freed objects"
    FOnSSLNegotiated: TOnIOHandlerNotify;
    FOnStatusInfo: TOnStatusEvent;
    fOnSecurityLevel: TOnSecurityLevelEvent;
    fOnGetPassword: TOnGetPasswordEvent;
    FOnDebugMessage: TOnDebugMessageEvent;
    fOnVerifyError: TOnVerifyErrorEvent;
    fOnVerifyCallback: TOnVerifyCallbackEvent;
    //
    // procedure CreateSSLContext(axMode: TTaurusTLSSSLMode);
    // procedure CreateSSLContext;
    //
    procedure InitComponent; override;
    procedure SetCertificates(const AValue: TTaurusTLSX509Files);
    function TryAutoLoad: Boolean; // PALOFF REDU14-Methods only called once from other method of the same class
      {$IFDEF USE_INLINE} inline; {$ENDIF}
    { ITaurusTLSCallbackHelper }
    procedure DoOnDebugMessage(const AWrite: Boolean; AVersion: TTaurusMsgCBVer;
      AContentType: TIdC_INT; const buf: TIdBytes; SSL: PSSL);
    function GetPassword(const AIsWrite: Boolean; out VOk: Boolean): string;
    procedure StatusInfo(const AsslSocket: PSSL; AWhere, Aret: TIdC_INT);
    function VerifyError(ACertificate: TTaurusTLSX509;
      const AError: TIdC_LONG): Boolean;
    procedure VerifyCallback(const APreverify_ok: TIdC_INT;
      ACertificate: TTaurusTLSX509; const ADepth: Integer;
      const AError: TIdC_LONG; const AMsg, ADescr: String;
      var VContinue: Boolean);
    procedure SecurityLevelCB(const AsslSocket: PSSL; ACtx: PSSL_CTX;
      const op, bits: TIdC_INT; const ACipherNid: TIdC_INT;
      out VAccepted: Boolean);
    function GetIOHandlerSelf: TTaurusTLSIOHandlerSocket;
    function MakeDataChannelIOHandler: TTaurusTLSIOHandlerSocket;
  public

    /// <summary>
    /// Called by Indy (Internet Direct) and makes a TTaurusTLSContext for
    /// this TTaurusTLSServerIOHandler.
    /// </summary>
    /// <remarks>
    /// You should not call this method directly.
    /// </remarks>
    procedure Init; override;
    /// <summary>
    /// Called by Indy (Internet Direct) and destroys the TTaurusTLSContext
    /// for the TTaurusTLSServerIOHandler.
    /// </summary>
    procedure Shutdown; override;
{$I TaurusTLSUnusedParamOff.inc}
    // AListenerThread is a thread and not a yarn. Its the listener thread.
    /// <summary>
    /// Called by Indy (Internet Direct) when the server accepts a connection.
    /// </summary>
    /// <param name="ASocket">
    /// The server Biding that accepted the connection.
    /// </param>
    /// <param name="AListenerThread">
    /// The listening thread.
    /// </param>
    /// <param name="AYarn">
    /// The associated yarn.
    /// </param>
    /// <returns>
    /// The new IOHandler for the connection.
    /// </returns>
    /// <remarks>
    /// You should not call this method directly.
    /// </remarks>
    function Accept(ASocket: TIdSocketHandle; AListenerThread: TIdThread;
      AYarn: TIdYarn): TIdIOHandler; override;
{$I TaurusTLSUnusedParamOn.inc}
    // function Accept(ASocket: TIdSocketHandle; AThread: TIdThread) : TIdIOHandler;  override;
    /// <summary>
    /// Frees resources and destroys the current instance.
    /// </summary>
    destructor Destroy; override;
    /// <summary>
    /// Called by Indy (Internet Direct) to make a TTaurusTLSIOHandlerSocket
    /// with Passsthrough set to True.
    /// </summary>
    /// <returns>
    /// The TTaurusTLSIOHandlerSocket that was created.
    /// </returns>
    /// <remarks>
    /// You should not call this method directly.
    /// </remarks>
    function MakeClientIOHandler: TIdSSLIOHandlerSocketBase; override;
    /// <summary>
    /// Called by Indy (Internet Direct) to make a TTaurusTLSIOHandlerSocket
    /// for the TIdFTPServer's PORT connection.
    /// </summary>
    /// <returns>
    /// The TTaurusTLSIOHandlerSocket that was created.
    /// </returns>
    /// <remarks>
    /// You should not call this method directly.
    /// </remarks>
    function MakeFTPSvrPort: TIdSSLIOHandlerSocketBase; override;
    /// <summary>
    /// Called by Indy (Internet Direct) to make a TTaurusTLSIOHandlerSocket
    /// for the TIdFTPServer's PASV connection.
    /// </summary>
    /// <returns>
    /// The TTaurusTLSIOHandlerSocket that was created.
    /// </returns>
    /// <remarks>
    /// You should not call this method directly.
    /// </remarks>
    function MakeFTPSvrPasv: TIdSSLIOHandlerSocketBase; override;

    /// <summary>
    /// The SSL Context for the TTaurusTLSServerIOHandler.
    /// </summary>
    property SSLContext: TTaurusTLSContext read fSSLContext;
    /// <summary>
    /// Occurs when a TLS packet is read or sent.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="AWrite">
    /// True if packet was written. False if packet was read.
    /// </param>
    /// <param name="AVersion">
    /// TLS version of packet.
    /// </param>
    /// <param name="AContentType">
    /// Integer value may be one of the SSL3_RT_ and TLS1_RT_ content-type
    /// constants
    /// </param>
    /// <param name="buf">
    /// The contents of the packet.
    /// </param>
    /// <param name="SSL">
    /// The SSL object where the event occurred.
    /// </param>
    property OnDebugMessage: TOnDebugMessageEvent read FOnDebugMessage
      write FOnDebugMessage;
  published
    /// <summary>
    ///   Default Server Certificate to send to the client if a SNI (Server Name
    ///   Indicator) is not specified or if the <see
    ///   cref="TaurusTLS|TTaurusTLSServerIOHandler.Certificates" /> property
    ///   is empty.
    /// </summary>
    property DefaultCert: TTaurusTLSX509File read fDefaultCert;
    /// <summary>
    ///   Automatically loads shared OpenSSL libraries or initializes statically
    ///   linked OpenSSL when the IOHandler is initialized.
    /// </summary>
    /// <remarks>
    ///   Defaults to False, requiring explicit initialization through the <see
    ///   cref="TaurusTLSLoader|IOpenSSLLoader">IOpenSSLloader</see> interface.
    ///   When True, initialization calls the loader if it is not ready. Loading
    ///   and TLS context initialization errors propagate even when the
    ///   connection starts in plaintext mode. This property does not select TLS
    ///   mode or unload OpenSSL when the IOHandler is destroyed.
    /// </remarks>
    property AutoLoad: Boolean read fAutoLoad write fAutoLoad default False;
    /// <summary>
    ///   Certificates for domains that the TLS Client may request from the
    ///   server through a SNI (Server Name Indicator).  Leave empty if you do
    ///   not wish to support SNI for virtual hosting.
    /// </summary>
    property Certificates: TTaurusTLSX509Files read fCertificates
      write SetCertificates;
    /// <summary>
    /// Properties that effect TLS.
    /// </summary>
    property SSLOptions: TTaurusTLSOptions read fSSLOptions write fSSLOptions;
    /// <summary>
    /// Occurs when TLS negotiation is concluded.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    property OnSSLNegotiated: TOnIOHandlerNotify read FOnSSLNegotiated
      write FOnSSLNegotiated;
    /// <summary>
    /// Occurs when there is a status message.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="AsslSocket">
    /// The PSSL value associated with the event.
    /// </param>
    /// <param name="AWhere">
    /// A set of bitmasks that indicate where the event was called
    /// </param>
    /// <param name="Aret">
    /// A value indicating a particular message
    /// </param>
    /// <param name="AType">
    /// The AWhere value represented as a string
    /// </param>
    /// <param name="AMsg">
    /// The Aret value represented as a string
    /// </param>
    property OnStatusInfo: TOnStatusEvent read FOnStatusInfo
      write FOnStatusInfo;
    /// <summary>
    /// Occurs when a password is required.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="VPassword">
    /// Return value indicating the password.
    /// </param>
    /// <param name="AIsWrite">
    /// True if the password is written/encrypted and typically the password
    /// is prompted for twice to prevent entry error.
    /// </param>
    /// <param name="VOk">
    /// Set this value to true if a password was retreived or false if password
    /// retreival failed (for example, the user clicked a cancel button).
    /// </param>
    property OnGetPassword: TOnGetPasswordEvent read fOnGetPassword
      write fOnGetPassword;
    /// <summary>
    /// Occurs when a connection attempt is made and allows you to accept or
    /// reject connection attempts based upon your own criteria.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="AsslSocket">
    /// The SSL socket where the event occurred.
    /// </param>
    /// <param name="ACtx">
    /// The SSL_CTX object where the event occurred.
    /// </param>
    /// <param name="op">
    /// The operation expressed as an integer. This is one of the SSL_SECOP_*
    /// values.
    /// </param>
    /// <param name="bits">
    /// Number of security bits the cipher has.
    /// </param>
    /// <param name="ACipherNid">
    /// The Numeric Identifier (NID) of the cipher.
    /// </param>
    /// <param name="ACipher">
    /// The name of the cipher.
    /// </param>
    /// <param name="VAccepted">
    /// Return true if you will accept the connection attempt.
    /// </param>
    property OnSecurityLevel: TOnSecurityLevelEvent read fOnSecurityLevel
      write fOnSecurityLevel;
    /// <summary>
    /// Occurs when a certificate is presented for validation.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="ACertificate">
    /// The certificate to be validated as a <see cref="TTaurusTLSX509" />
    /// </param>
    /// <param name="AError">
    /// The validation error if the certificate failed validation.
    /// </param>
    /// <param name="AMsg">
    /// The message string OpenSSL returned describing the failure breifly.
    /// </param>
    /// <param name="ADescr">
    /// A description of the failure in a long form for display to user in
    /// something such as a message-box.
    /// </param>
    /// <param name="VOk">
    /// Set to True if you wish the certificate to pass validation or False if
    /// you want it to fail validation.
    /// </param>
    property OnVerifyError: TOnVerifyErrorEvent read fOnVerifyError
      write fOnVerifyError;
    /// <summary>
    /// Occurs when a certificate in the TLS chain is being verified during the handshake.
    /// Use this event to inspect the intermediate result and current certificate
    /// and decide whether verification should continue.
    /// </summary>
    /// <param name="ASender">
    /// The object that triggers the event.
    /// </param>
    /// <param name="APreverify_ok">
    /// Indicates whether the certificate at the current depth passed internal OpenSSL verification so far.
    /// 1 = passed, 0 = failed.
    /// </param>
    /// <param name="ACertificate">
    /// The current certificate being verified, wrapped in a TTaurusTLSX509 helper for easier inspection.
    /// </param>
    /// <param name="ADepth">
    /// The position of the certificate in the chain, where 0 is the peer/leaf certificate.
    /// </param>
    /// <param name="AError">
    /// The OpenSSL error code associated with this certificate, if any.
    /// </param>
    /// <param name="AMsg">
    /// The OpenSSL error string corresponding to AError.
    /// </param>
    /// <param name="ADescr">
    /// A descriptive message suitable for logging or display.
    /// </param>
    /// <param name="VContinue">
    /// Set to False to immediately terminate verification with failure.
    /// Set to True to allow verification to proceed.
    /// </param>
    property OnVerifyCallback: TOnVerifyCallbackEvent read fOnVerifyCallback
      write fOnVerifyCallback;
    /// <summary>
    ///   This event is triggered when the context is initialized and permits you
    ///   to customize the initialization behavior.
    /// </summary>
    /// <param name="ASender">
    ///   The object that triggers the event. Normally this is <c>TTaurusTLSContext.Parent</c>,
    ///   which is typically this instance of <c>TTaurusTLSServerIOHandler</c>.
    /// </param>
    /// <param name="AContext">
    ///   The Context object that was created.
    /// </param>
    /// <param name="ASkipDefaultLoader">
    ///   Set to <c>True</c> to prevent execution of the default context loader.
    ///   Use this when you fully handle context initialization in this event.
    /// </param>
    property OnContextLoaderCustom: TTaurusContextLoaderEvent read  fOnContextLoaderCustom
      write fOnContextLoaderCustom;
  end;

  /// <summary>
  /// TLS Cipher information.
  /// </summary>
  TTaurusTLSCipher = class(TObject)
{$IFDEF USE_STRICT_PRIVATE_PROTECTED} strict{$ENDIF} private
    fSSLSocket: TTaurusTLSSocket;
    fSSLCipher: PSSL_CIPHER;
    function GetCipher: PSSL_CIPHER;
    function GetDescription: String;
    function GetName: String;
    function GetStandardName : String;
    function GetBits: Integer;
    function GetAEAD : Boolean;
    function GetVersion: String;
    function GetKeyExchangeMethod : String;
    function GetAuthenticationMethod : String;
    function GetMACDigest : String;
  public
    /// <summary>
    /// Creates a new instance of TTaurusTLSCipher.
    /// </summary>
    /// <param name="AOwner">
    /// The TTaurusTLSSocket that owns the new instance.
    /// </param>
    constructor Create(AOwner: TTaurusTLSSocket);
    /// <summary>
    /// Frees resources and destroys the current instance.
    /// </summary>
    destructor Destroy; override;
    // These can't be published without a compiler warning.
    // published
    /// <summary>
    /// Description of the cipher.
    /// </summary>
    property Description: String read GetDescription;
    /// <summary>
    /// OpenSSL name of the cipher.
    /// </summary>
    property Name: String read GetName;
    /// <summary>
    ///   RFC name of the cipher
    /// </summary>
    property StandardName : String read GetStandardName;
    /// <summary>
    /// Number of bits in the cipher.
    /// </summary>
    property bits: Integer read GetBits;
    /// <summary>
    /// Version of the cipher.
    /// </summary>
    property Version: String read GetVersion;
    /// <summary>
    ///   The cipher is an AEAD (Authenticated Encryption with Associated Data) cipher.
    /// </summary>
    property AEAD : Boolean read GetAEAD;
    /// <summary>
    ///   Cipher Key Exchange method.
    /// </summary>
    property KeyExchangeMethod : String read GetKeyExchangeMethod;

    /// <summary>
    ///   Authentication method for the cipher.
    /// </summary>
    property AuthenticationMethod : String read GetAuthenticationMethod;

    /// <summary>
    ///   MAC Digest algorithm used for the CipherSuite.
    /// </summary>
    /// <remarks>
    ///   This may be empty for AEAD Ciphers.
    /// </remarks>
    property MACDigest : String read GetMACDigest;
  end;

  /// <summary>
  /// Raised if the Mode property is sslmUnassigned when the GetSSLMethod is
  /// called.
  /// </summary>
  ETaurusTLSModeNotSet = class(ETaurusTLSError);
  /// <summary>
  /// Raised if the Session in TTaurusTLSSocket.GetSSLProtocolVersion is nil.
  /// </summary>
  ETaurusTLSSessionCanNotBeNil = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>SSL_SESSION_get_protocol_version</c> returned in invalid
  /// value.
  /// </summary>
  /// <seealso
  /// href="https://docs.openssl.org/3.0/man3/SSL_SESSION_get_protocol_version/">
  /// SSL_SESSION_get_protocol_version
  /// </seealso>
  ETaurusTLSInvalidSessionValue = class(ETaurusTLSError);

  /// <summary>
  /// Raised if <c>SSL_new</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_new/">
  /// SSL_new
  /// </seealso>
  ETaurusTLSCreatingSessionError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>SSL_CTX_new_ex</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_CTX_new/">
  /// SSL_CTX_new_ex
  /// </seealso>
  ETaurusTLSCreatingContextError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if the Root Certificate files failed to load.
  /// </summary>
  ETaurusTLSLoadingRootCertError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if the Certificate failed to load.
  /// </summary>
  ETaurusTLSLoadingCertError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if the private key failed to load.
  /// </summary>
  ETaurusTLSLoadingKeyError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if DH parameters file failed to load.
  /// </summary>
  ETaurusTLSLoadingDHParamsError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>SSL_CTX_set_cipher_list</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_cipher_list/">
  /// SSL_CTX_set_cipher_list
  /// </seealso>
  ETaurusTLSSettingCipherError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>SSL_CTX_set_ciphersuites</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_ciphersuites/">
  /// SSL_CTX_set_ciphersuites
  /// </seealso>
  ETaurusTLSSettingCipherSuitesError = class(ETaurusTLSError);

  /// <summary>
  /// Raised if <c>SSL_set_fd</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_set_fd/">
  /// SSL_set_fd
  /// </seealso>
  ETaurusTLSFDSetError = class(ETaurusTLSAPISSLError);
  /// <summary>
  /// Raised if <c>SSL_set_app_data</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/BIO_get_ex_new_index/">
  /// SSL_set_app_data
  /// </seealso>
  ETaurusTLSDataBindingError = class(ETaurusTLSAPISSLError);
  /// <summary>
  /// Raised if <c>SSL_CTX_set_session_id_context</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.1/man3/SSL_CTX_set_session_id_context/">
  /// SSL_set_app_data
  /// </seealso>

  ETaurusTLSSetSessionIdContext = class(ETaurusTLSAPISSLError);
  /// <summary>
  /// Raised if <c>SSL_accept</c> fails.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_accept/">
  /// SSL_accept
  /// </seealso>
  ETaurusTLSAcceptError = class(ETaurusTLSAPISSLError);
  /// <summary>
  /// Raised if the <c>SSL_Connect</c> fails.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man3/SSL_connect/">
  /// SSL_connect
  /// </seealso>
  ETaurusTLSConnectError = class(ETaurusTLSAPISSLError);
  /// <summary>
  /// Raised if certificate validation failed and the message breifly
  /// describes the failure.
  /// </summary>
  ETaurusTLSCertValidationError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>SSL_set_tlsext_host_name</c> failed.
  /// </summary>
  /// <seealso
  /// href="https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_servername_callback/#description">
  /// SSL_set_tlsext_host_name
  /// </seealso>
  ETaurusTLSSettingTLSHostNameError = class(ETaurusTLSAPISSLError);
  /// <summary>
  /// Raised if <c>SSL_CTX_set_min_proto_version</c> failed.
  /// </summary>
  /// <seealso
  /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_min_proto_version/">
  /// SSL_CTX_set_max_proto_version
  /// </seealso>
  ETaurusTLSSettingMinProtocolError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>SSL_CTX_set_max_proto_version</c> failed.
  /// </summary>
  /// <seealso
  /// href="https://docs.openssl.org/3.0/man3/SSL_CTX_set_min_proto_version/">
  /// SSL_CTX_set_min_proto_version
  /// </seealso>
  ETaurusTLSSettingMaxProtocolError = class(ETaurusTLSError);
  /// <summary>
  /// Raised if <c>X509_STORE_add_cert</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/master/man3/X509_STORE_add_cert/">
  /// X509_STORE_add_cert
  /// </seealso>
  ETaurusTLSCertNotAddedToStore = class(ETaurusTLSAPICryptoError);
  /// <summary>
  /// Raised if <c>SSL_copy_session_id</c> failed.
  /// </summary>
  /// <seealso href="https://docs.openssl.org/3.0/man7/ssl/">
  /// SSL_copy_session_id
  /// </seealso>
  ETaurusTLSSSLCopySessionId = class(ETaurusTLSError);
  /// <summary>
  ///  Base exception class for ETaurusTLSSSL_CTX_set_tlsext_servername_callback
  ///  and ETaurusTLSSSL_CTX_set_tlsext_servername_arg.
  ///  </summary>
  ETaurusTLSSSL_CTX_set_tlsext_servername = class(ETaurusTLSError);
  /// <summary>
  ///  Raised if <c>SSL_CTX_set_tlsext_servername_callback</c> failed.
  ///  </summary>
  ///  <seealso href="https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_servername_callback/">
  ///  SSL_CTX_set_tlsext_servername_callback
  ///  </seealso>
  ETaurusTLSSSL_CTX_set_tlsext_servername_callback = class(
    ETaurusTLSSSL_CTX_set_tlsext_servername);
  /// <summary>
  ///  Raised if <c>SSL_CTX_set_tlsext_servername_arg</c> failed.
  ///  </summary>
  ///  <seealso href="https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_servername_callback/">
  ///  SSL_CTX_set_tlsext_servername_arg
  ///  </seealso>
  ETaurusTLSSSL_CTX_set_tlsext_servername_arg = class(
    ETaurusTLSSSL_CTX_set_tlsext_servername);
  {$IFNDEF USE_WINDOWS_CERT_STORE}
  /// <summary>
  ///   Raised if SSL_CTX_set_default_verify_paths failed.
  /// </summary>
  /// <remarks>
  ///   This exception only appears if the define, USE_WINDOWS_CERT_STORE is not
  ///   set.
  /// </remarks>
  /// <seealso
  /// href="https://docs.openssl.org/3.2/man3/SSL_CTX_load_verify_locations/#description">
  ///   SSL_CTX_set_default_verify_paths
  /// </seealso>
  ETaurusTLSSetDefaultVerifyPathsError = class(ETaurusTLSError);
  {$ENDIF}
/// <summary>Initializes OpenSSL and registered TaurusTLS resources through the shared loader.</summary>
/// <remarks>Works in both linking models. Repeated successful calls do not acquire references. Deprecated; use IOpenSSLLoader.Load.</remarks>
function LoadOpenSSLLibrary: Boolean; {$IFDEF USE_INLINE}inline; {$ENDIF}
  {$IF DEFINED(HAS_DEPRECATED) OR DEFINED(FPC)}deprecated
    {$IF DEFINED(VCL_2005_OR_ABOVE) OR DEFINED(FPC)}'Use GetOpenSSLLoader.Load'{$IFEND};{$IFEND}
/// <summary>Runs shared cleanup and releases dynamic libraries; static routines remain linked.</summary>
/// <remarks>The application must finish active crypto operations before unloading. Deprecated; use IOpenSSLLoader.Unload.</remarks>
procedure UnLoadOpenSSLLibrary; {$IFDEF USE_INLINE}inline; {$ENDIF}
  {$IF DEFINED(HAS_DEPRECATED) OR DEFINED(FPC)}deprecated
    {$IF DEFINED(VCL_2005_OR_ABOVE) OR DEFINED(FPC)}'Use GetOpenSSLLoader.Unload'{$IFEND};{$IFEND}

/// <summary>Returns the loaded version text, or empty while the loader is not ready.</summary>
/// <remarks>Deprecated; use IOpenSSLLoader.Version.</remarks>
function OpenSSLVersion: string; {$IFDEF USE_INLINE}inline; {$ENDIF}
  {$IF DEFINED(HAS_DEPRECATED) OR DEFINED(FPC)}deprecated
    {$IF DEFINED(VCL_2005_OR_ABOVE) OR DEFINED(FPC)}'Use GetOpenSSLLoader.Version'{$IFEND};{$IFEND}
/// <summary>Returns the directory containing the effective ConfigFile, or empty while not ready.</summary>
/// <remarks>This is the selected/discovered configuration directory, not the compiled OPENSSLDIR. Deprecated; use IOpenSSLLoader.ConfigDirectory.</remarks>
function OpenSSLDir: string; {$IFDEF USE_INLINE}inline; {$ENDIF}
  {$IF DEFINED(HAS_DEPRECATED) OR DEFINED(FPC)}deprecated
    {$IF DEFINED(VCL_2005_OR_ABOVE) OR DEFINED(FPC)}'Use GetOpenSSLLoader.ConfigDirectory'{$IFEND};{$IFEND}
/// <summary>Returns the compiled default module directory, or empty while not ready or unavailable.</summary>
/// <remarks>Deprecated; use IOpenSSLLoader.ModulesDirectory.</remarks>
function OpenSSLModulesDir: string; {$IFDEF USE_INLINE}inline; {$ENDIF}
  {$IF DEFINED(HAS_DEPRECATED) OR DEFINED(FPC)}deprecated
    {$IF DEFINED(VCL_2005_OR_ABOVE) OR DEFINED(FPC)}'Use GetOpenSSLLoader.ModulesDirectory'{$IFEND};{$IFEND}
/// <summary>Returns the OpenSSL 3 engine directory; empty on OpenSSL 4 or while not ready.</summary>
/// <remarks>Deprecated; use IOpenSSLLoader.EnginesDirectory.</remarks>
function OpenSSLEnginesDir: string; {$IFDEF USE_INLINE}inline; {$ENDIF}
  {$IF DEFINED(HAS_DEPRECATED) OR DEFINED(FPC)}deprecated
    {$IF DEFINED(VCL_2005_OR_ABOVE) OR DEFINED(FPC)}'Use GetOpenSSLLoader.EnginesDirectory'{$IFEND};{$IFEND}

implementation

uses
{$IFDEF HAS_UNIT_Generics_Collections}
  {$IFNDEF FPC}
  Generics.Collections,
  {$ENDIF}
{$ENDIF}
{$IFDEF USE_FPC_POSIX}
  UnixType,
  Sockets,
{$ENDIF}
{$IFDEF USE_VCL_POSIX}
  Posix.SysSocket,
  Posix.SysTime,
  Posix.Time,
  Posix.Unistd,
{$ENDIF}
  SyncObjs,
  IdExceptionCore,
  IdFIPS,
  IdResourceStrings,
  IdResourceStringsProtocols,
  TaurusTLS_ResourceStrings,
  IdStack,
  IdCustomTransparentProxy,
{$IFDEF WINDOWS}
  IdIDN,
{$ENDIF}
  IdURI,
  TaurusTLSHeaders_asn1,
  TaurusTLSHeaders_bn,
  TaurusTLSHeaders_x509_vfy,
  TaurusTLSHeaders_x509v3,
  TaurusTLSHeaders_pkcs12,
  TaurusTLSHeaders_sslerr,
  TaurusTLSHeaders_err,
  TaurusTLSHeaders_evp,
  TaurusTLSHeaders_bio,
  TaurusTLSHeaders_pem,
  TaurusTLSHeaders_stack,
  TaurusTLSHeaders_crypto,
  TaurusTLSHeaders_objects,
  TaurusTLSHeaders_obj_mac,
  TaurusTLSHeaders_x509,
  TaurusTLS_Files;

type
  /// <summary>Owns TaurusTLS callback locks for the lifetime of this class.</summary>
  TTaurusTLSRuntime = class
  private
    class var FInfoLock: TIdCriticalSection;
    class var FLevelLock: TIdCriticalSection;
    class var FPasswordLock: TIdCriticalSection;
    class var FVerifyLock: TIdCriticalSection;
    class var FMsgLock: TIdCriticalSection;
    class var FSNILock: TIdCriticalSection;
    class procedure ReleaseResources; static;
  public
    class constructor Create;
    class destructor Destroy;
  end;

procedure GetStateVars(const SSLSocket: PSSL; const AWhere, Aret: TIdC_INT;
  out VTypeStr, VMsg: String);
{$IFDEF USE_INLINE}inline; {$ENDIF}
{$IFNDEF USE_INLINE_VAR}
var
  LState, LAlert: String;
{$ENDIF}
begin
{$IFDEF USE_INLINE_VAR}
  var
    LState, LAlert: String;
{$ENDIF}
  VTypeStr := '';
  VMsg := '';
  LState := AnsiStringToString(SSL_state_string_long(SSLSocket));
  LAlert := AnsiStringToString(SSL_alert_type_string_long(Aret));

  case AWhere of
    SSL_CB_ALERT:
      begin
        VTypeStr := IndyFormat(RSOSSLAlert, [SSL_alert_type_string_long(Aret)]);
        VMsg := LAlert;
      end;
    SSL_CB_READ_ALERT:
      begin
        VTypeStr := IndyFormat(RSOSSLReadAlert,
          [SSL_alert_type_string_long(Aret)]);
        VMsg := LAlert;
      end;
    SSL_CB_WRITE_ALERT:
      begin
        VTypeStr := IndyFormat(RSOSSLWriteAlert, [LAlert]);
        VMsg := AnsiStringToString(SSL_alert_desc_string_long(Aret));
      end;
    SSL_CB_ACCEPT_LOOP:
      begin
        VTypeStr := RSOSSLAcceptLoop;
        VMsg := LState;
      end;
    SSL_CB_ACCEPT_EXIT:
      begin
        if Aret < 0 then
        begin
          VTypeStr := RSOSSLAcceptError;
        end
        else
        begin
          if Aret = 0 then
          begin
            VTypeStr := RSOSSLAcceptFailed;
          end
          else
          begin
            VTypeStr := RSOSSLAcceptExit;
          end;
        end;
        VMsg := LState;
      end;
    SSL_CB_CONNECT_LOOP:
      begin
        VTypeStr := RSOSSLConnectLoop;
        VMsg := LState;
      end;
    SSL_CB_CONNECT_EXIT:
      begin
        if Aret < 0 then
        begin
          VTypeStr := RSOSSLConnectError;
        end
        else
        begin
          if Aret = 0 then
          begin
            VTypeStr := RSOSSLConnectFailed
          end
          else
          begin
            VTypeStr := RSOSSLConnectExit;
          end;
        end;
        VMsg := LState;
      end;
    SSL_CB_HANDSHAKE_START:
      begin
        VTypeStr := RSOSSLHandshakeStart;
        VMsg := LState;
      end;
    SSL_CB_HANDSHAKE_DONE:
      begin
        VTypeStr := RSOSSLHandshakeDone;
        VMsg := LState;
      end;
  end;
end;

{$I TaurusTLSUnusedParamOff.inc}

function g_VerifyCallback(const preverify_ok: TIdC_INT;
  x509_ctx: PX509_STORE_CTX): TIdC_INT cdecl;
var
  LErr: Integer;  //PALOFF
  LSsl: PSSL;
  LSock: TTaurusTLSSocket;
  LContinue: Boolean;   //PALOFF
  LX509_Cert: PX509;
  LCertificate: TTaurusTLSX509;  //PALOFF
  LCertErr: TIdC_LONG;
{$IFNDEF USE_INLINE_VAR}
  LHelper: ITaurusTLSCallbackHelper;
{$ENDIF}
begin
  Result := 1;
  LContinue := True;
  // Preserve last error just in case TaurusTLS is using it and we do something that
  // clobers it.  CYA.
  LErr := GStack.WSGetLastError;
  try
    LSsl := X509_STORE_CTX_get_ex_data(x509_ctx,
      SSL_get_ex_data_X509_STORE_CTX_idx());
    if LSsl <> nil then
    begin
      // Surpress PAL Warning about bad pointer typecast
      {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
      LSock := TTaurusTLSSocket(SSL_get_app_data(LSsl));   //PALOFF
      {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
      if LSock <> nil then
      begin
        TTaurusTLSRuntime.FVerifyLock.Enter;
        try
{$IFDEF USE_INLINE_VAR}
          var
            LHelper: ITaurusTLSCallbackHelper;
{$ENDIF}
          if Supports(LSock.Parent, ITaurusTLSCallbackHelper,
            IInterface(LHelper)) then
          begin
            LX509_Cert := X509_STORE_CTX_get_current_cert(x509_ctx);
            LCertErr := X509_STORE_CTX_get_error(x509_ctx);  //PALOFF - Mismatch parameter value
            LCertificate := TTaurusTLSX509.Create(LX509_Cert, False);
            try
              LHelper.VerifyCallback(preverify_ok, LCertificate,
                X509_STORE_CTX_get_error_depth(x509_ctx), LCertErr,
                AnsiStringToString(X509_verify_cert_error_string(LCertErr)),
                CertErrorToLongDescr(LCertErr), LContinue);
            finally
              FreeAndNil(LCertificate);
            end;
            if not LContinue then
              Result := 0;
          end;
        finally
          TTaurusTLSRuntime.FVerifyLock.Leave;
        end;
      end;
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;

function g_PeerVerifyCallback(const preverify_ok: TIdC_INT;
  x509_ctx: PX509_STORE_CTX): TIdC_INT; cdecl;
var
  LErr: Integer;
  LSSL: PSSL;
  LSocket: TTaurusTLSSocket;
begin
  Result := 0;
  LErr := GStack.WSGetLastError;
  try
    LSSL := X509_STORE_CTX_get_ex_data(x509_ctx,
      SSL_get_ex_data_X509_STORE_CTX_idx());
    if LSSL = nil then
      Exit;
    {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
    LSocket := TTaurusTLSSocket(SSL_get_app_data(LSSL));
    {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
    if LSocket = nil then
      Exit;
    try
      Result := LSocket.VerifyPeerCertificate(preverify_ok, x509_ctx);
    except
      // Propagate the original exception after OpenSSL returns to Pascal.
      LSocket.FVerifyException := TObject(AcquireExceptionObject);
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;

function g_SecurityLevelCallback(const s: PSSL; const ctx: PSSL_CTX;
  op: TIdC_INT; bits: TIdC_INT; nid: TIdC_INT; other: Pointer; ex: Pointer)  //FI:O804 //surpress method parameter is declared but never used.
  : TIdC_INT; cdecl;
var
  LErr: Integer;     //PALOFF
  LHelper: ITaurusTLSCallbackHelper;
  LRes: Boolean;

begin
  // Preserve last error just in case TaurusTLS is using it and we do something that
  // clobers it.  CYA.
  LErr := GStack.WSGetLastError;
  try
    TTaurusTLSRuntime.FLevelLock.Enter;
    try
      {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
      if Supports(TTaurusTLSContext(ex).Parent, ITaurusTLSCallbackHelper,
        IInterface(LHelper)) then
      {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
      begin
        LHelper.SecurityLevelCB(s, ctx, op, bits, nid, LRes);
      end
      else
      begin
        LRes := True;
      end;
      if LRes then
      begin
        Result := 1;
      end
      else
      begin
        Result := 0;
      end;
    finally
      TTaurusTLSRuntime.FLevelLock.Leave;
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;
{$I TaurusTLSUnusedParamOn.inc}

{surpress "Value parameters that are set"}
function g_PasswordCallback(buf: PIdAnsiChar; size: TIdC_INT; rwflag:
    TIdC_INT; userdata: Pointer): TIdC_INT; cdecl;
{$IFDEF USE_MARSHALLED_PTRS}
type
  TBytesPtr = ^TBytes;
{$ENDIF}
var
{$IFDEF STRING_IS_UNICODE}
{$IFNDEF USE_INLINE_VAR}
  LBPassword: TIdBytes;
{$ENDIF}
{$ELSE}
  LPassword: String;
{$ENDIF}
  LErr: Integer; //PALOFF
  LOk: Boolean;
  LHelper: ITaurusTLSCallbackHelper;
  LBuf: PIdAnsiChar;   //PALOFF
begin
  //set a local PIdAnsichar to the buf value so we can modify what it points to
  //without triggering a warning that has to be surpressed.
   LBuf:=buf;
  // Preserve last error just in case TaurusTLS is using it and we do something that
  // clobers it.  CYA.
  LErr := GStack.WSGetLastError;
  try
    TTaurusTLSRuntime.FPasswordLock.Enter;
    try
      {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
      {$IFDEF FPC}{$PUSH}{$WARN 6058 OFF}{$ENDIF}
      FillChar(LBuf^, size, 0);
      {$IFDEF FPC}{$POP}{$ENDIF}
      {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
{$IFDEF USE_INLINE_VAR}
      var
        LBPassword: TIdBytes;
{$ENDIF}
      {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
      if Supports(TTaurusTLSContext(userdata).Parent, ITaurusTLSCallbackHelper,
        IInterface(LHelper)) then
      {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
      begin
{$IFDEF STRING_IS_UNICODE}
        LBPassword := IndyTextEncoding_OSDefault.GetBytes
          (LHelper.GetPassword(rwflag > 0, LOk));
        LHelper := nil;
        if Length(LBPassword) > 0 then
        begin
{$IFDEF USE_MARSHALLED_PTRS}
          TMarshal.Copy(TBytesPtr(@LBPassword)^, 0, TPtrWrapper.Create(buf),
            IndyMin(Length(LBPassword), size));  //PALOFF
{$ELSE}
          {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
          Move(LBPassword[0], LBuf^, IndyMin(Length(LBPassword), size));
          {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
{$ENDIF}
        end;
        Result := Length(LBPassword);
{$ELSE}
{$IFDEF USE_INLINE_VAR}
        var
          LPassword: String;
{$ENDIF}
        LPassword := LHelper.GetPassword(rwflag > 0, LOk);
        LHelper := nil;
        StrPLCopy(LBuf, LPassword, size);
        Result := Length(LPassword);
{$ENDIF}
      end
      else
      begin
        LOk := False;
        Result := 0;
      end;
      LBuf[size - 1] := #0; // RLebeau: truncate the password if needed
      if not LOk then
      begin
        // indicate failure
        Result := -1;
      end;
    finally
      TTaurusTLSRuntime.FPasswordLock.Leave;
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;

procedure g_InfoCallback(const SSLSocket: PSSL; where, ret: TIdC_INT); cdecl;
var
  LErr: Integer;  //PALOFF
  LHelper: ITaurusTLSCallbackHelper;
begin
  {
    You have to save the value of WSGetLastError as some Operating System API
    function calls will reset that value and we can't know what a programmer will
    do in this event.  We need the value of WSGetLastError so we can report
    an underlying socket error when the OpenSSL function returns.

    Keep LErr even if it is referenced once.
    JPM.
  }
  LErr := GStack.WSGetLastError;
  try
    TTaurusTLSRuntime.FInfoLock.Enter;
    try
      {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
      if Supports(TTaurusTLSSocket(SSL_get_app_data(SSLSocket)).Parent,  //PALOFF
        ITaurusTLSCallbackHelper, LHelper) then
      {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
      begin
        LHelper.StatusInfo(SSLSocket, where, ret);
        LHelper := nil;
      end;
    finally
      TTaurusTLSRuntime.FInfoLock.Leave;
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;

procedure g_MsgCallback(write_p, Version, content_type: TIdC_INT;
  const buf: pointer; len: TIdC_SIZET; SSL: PSSL; arg: Pointer) cdecl;
var
  LErr: Integer;   //PALOFF
  LHelper: ITaurusTLSCallbackHelper;
{$IFNDEF USE_INLINE_VAR}
  LBytes: TIdBytes;
{$ENDIF}
  LVer: TTaurusMsgCBVer;
begin
{$IFDEF fpc}
  LBytes := nil;
{$ENDIF}
  {
    You have to save the value of WSGetLastError as some Operating System API
    function calls will reset that value and we can't know what a programmer will
    do in this event.  We need the value of WSGetLastError so we can report
    an underlying socket error when the OpenSSL function returns.

    Keep LErr even if it is referenced once.
    JPM.
  }
  LErr := GStack.WSGetLastError;
  try
    TTaurusTLSRuntime.FMsgLock.Enter;
    try
      {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
      // TTaurusTLSContext.InitContext passes Self as the message callback
      // argument. OpenSSL forwards that TTaurusTLSContext instance as arg.
      // Casting arg to TTaurusTLSSocket only worked when the offsets of
      // Parent in the two classes happened to match.
      if Supports(TTaurusTLSContext(arg).Parent, ITaurusTLSCallbackHelper,
        IInterface(LHelper)) then
      {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
      begin
{$IFDEF USE_INLINE_VAR}
        var
          LBytes: TIdBytes;
{$ENDIF}
        if buf <> nil then
          {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
          LBytes := TaurusTLSRawToBytes(buf^, len)
          {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        else
          lBytes := [];
        case Version of
          SSL3_VERSION:
            LVer := verSSL3Header;
          TLS1_VERSION:
            LVer := verTLS1;
          TLS1_1_VERSION:
            LVer := verTLS1_1;
          TLS1_2_VERSION:
            LVer := verTLS1_2;
          TLS1_3_VERSION:
            LVer := verTLS1_3;
          DTLS1_VERSION:
            LVer := verDTLS1;
          DTLS1_2_VERSION:
            LVer := verDTLS1_2;
          DTLS1_BAD_VER:
            LVer := verDTLSBadVer;
          OSSL_QUIC1_VERSION:
            LVer := verQUIC;
        else
          LVer := verDTLSBadVer;
        end;
        LHelper.DoOnDebugMessage(write_p > 0, LVer, content_type, LBytes, SSL);
        LHelper := nil;
      end;
    finally
      TTaurusTLSRuntime.FMsgLock.Leave;
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;

function g_tlsext_SNI_callback(SSL: PSSL; var alert: TIdC_INT; arg: Pointer) //FI:O804 //surpress method parameter is declared but never used.
  : TIdC_INT; cdecl;
var
  LErr: Integer;   //PALOFF
  i: Integer;
  LSSLIO: TTaurusTLSServerIOHandler;  //PALOFF - Local identifiers that possibly are set more than once without referencing in-between
  LX509: PX509;
  LPHost : PIdAnsiChar;  //PALOFF - Local identifiers that possibly are set more than once without referencing in-between

begin
  LErr := GStack.WSGetLastError;
  try
    // Default reply, do not acknowlege SNI and continue as if we didn't
    // receive a SNI.
    Result := SSL_TLSEXT_ERR_NOACK;
    TTaurusTLSRuntime.FSNILock.Enter;
    try
      if SSL <> nil then
      begin
        if arg <> nil then
        begin
          {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
          LSSLIO := TTaurusTLSServerIOHandler(arg);
          {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}

          LPHost := SSL_get_servername(SSL, TLSEXT_NAMETYPE_host_name);
          if Assigned(LPHost) then
          begin
            // indicate a fatal alert for hostname not found.
            Result := SSL_TLSEXT_ERR_ALERT_FATAL;
            for i := 0 to LSSLIO.Certificates.Count - 1 do
            begin
              LX509 := LSSLIO.Certificates[i].x509;
              if X509_check_host(LX509, LPHost, 0, X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, nil) = 1 then
              begin
                // switch certificate we send to the client and indicate success.
                if SSL_set_SSL_CTX(SSL, LSSLIO.Certificates[i].ctx) <> nil then
                begin
                  Result := SSL_TLSEXT_ERR_OK;
                end;
                break;
              end;
            end;
            // try with the default cert if none was found.
            if Result <> SSL_TLSEXT_ERR_OK then
            begin
              LX509 := SSL_CTX_get0_certificate(LSSLIO.SSLContext.Context);
              if LX509 <> nil then
              begin
                if X509_check_host(LX509, LPHost, 0, X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, nil) = 1 then
                begin
                  //no need to switch the certificates but good idea
                  //to indicate a host match.
                  Result := SSL_TLSEXT_ERR_OK;
                end;
              end;
            end;
          end;
        end;
      end;
    finally
      TTaurusTLSRuntime.FSNILock.Leave;
    end;
  finally
    GStack.WSSetLastError(LErr);
  end;
end;

function TranslateInternalVerifyToSSL(Mode: TTaurusTLSVerifyModeSet): Integer;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := SSL_VERIFY_NONE;
  if sslvrfPeer in Mode then
  begin
    Result := Result or SSL_VERIFY_PEER;
    if sslvrfPostHandshake in Mode then
    begin
      Result := Result or SSL_VERIFY_POST_HANDSHAKE;
    end;
    if sslvrfFailIfNoPeerCert in Mode then
    begin
      Result := Result or SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    end;
    if sslvrfClientOnce in Mode then
    begin
      Result := Result or SSL_VERIFY_CLIENT_ONCE;
    end;
  end;

end;

class constructor TTaurusTLSRuntime.Create;
begin
  try
    FInfoLock := TIdCriticalSection.Create;
    FLevelLock := TIdCriticalSection.Create;
    FPasswordLock := TIdCriticalSection.Create;
    FVerifyLock := TIdCriticalSection.Create;
    FMsgLock := TIdCriticalSection.Create;
    FSNILock := TIdCriticalSection.Create;
  except
    // A failed class constructor must release any locks already created.
    ReleaseResources;
    raise;
  end;
end;

class procedure TTaurusTLSRuntime.ReleaseResources;
begin
  FreeAndNil(FSNILock);
  FreeAndNil(FMsgLock);
  FreeAndNil(FVerifyLock);
  FreeAndNil(FPasswordLock);
  FreeAndNil(FLevelLock);
  FreeAndNil(FInfoLock);
end;

class destructor TTaurusTLSRuntime.Destroy;
begin
  ReleaseResources;
end;

function LoadOpenSSLLibrary: Boolean;
begin
  Result := GetOpenSSLLoader.Load;
end;

procedure UnLoadOpenSSLLibrary;
begin
  GetOpenSSLLoader.Unload;
end;

function OpenSSLVersion: string;
begin
  Result := GetOpenSSLLoader.Version;
end;

function OpenSSLEnginesDir: string;
begin
  Result := GetOpenSSLLoader.EnginesDirectory;
end;

function OpenSSLModulesDir: string;
begin
  Result := GetOpenSSLLoader.ModulesDirectory;
end;

function OpenSSLDir: string;
begin
  Result := GetOpenSSLLoader.ConfigDirectory;
end;

{ TTaurusTLSX509File }

procedure TTaurusTLSX509File.AssignTo(Destination: TPersistent);
var
  LDest: TTaurusTLSX509File;
begin
  if Destination is TTaurusTLSX509File then
  begin
    LDest := Destination as TTaurusTLSX509File;
    LDest.PrivateKey := FPrivateKey;
    LDest.PublicKey := FPublicKey;
    LDest.RootKey := FRootKey;
    LDest.DHParamsFile := fDHParamsFile;
  end
  else
  begin
    inherited;
  end;
end;

constructor TTaurusTLSX509File.Create(Collection: TCollection);
begin
  inherited;
  fContext := nil;
end;

destructor TTaurusTLSX509File.Destroy;
begin
  FreeAndNil(fContext);
  inherited;
end;

function TTaurusTLSX509File.GetX509: PX509;
var
  LCtx: PSSL_CTX;
begin
  LCtx := ctx;
  if Assigned(LCtx) then
  begin
    Result := SSL_CTX_get0_certificate(LCtx);
  end
  else
  begin
    Result := nil;
  end;
end;

function TTaurusTLSX509File.GetCtx: PSSL_CTX;
begin
  Result := nil;
  if Assigned(fContext) then
  begin
    Result := fContext.Context;
  end;
end;

{ TTaurusTLSX509Files }

function TTaurusTLSX509Files.AddX509File: TTaurusTLSX509File;
begin
  Result := TTaurusTLSX509File(inherited Add);
end;

constructor TTaurusTLSX509Files.Create(AOwner: TPersistent);
begin
  inherited Create(AOwner, TTaurusTLSX509File);
end;

function TTaurusTLSX509Files.GetX509FilesItem(Index: Integer): TTaurusTLSX509File;
begin
  Result := TTaurusTLSX509File(inherited GetItem(Index));
end;

procedure TTaurusTLSX509Files.SetX509FilesItem(Index: Integer;
  const Value: TTaurusTLSX509File);
begin
  inherited SetItem(Index, Value);
end;

/// ///////////////////////////////////////////////////
// TTaurusTLSOptions
/// ////////////////////////////////////////////////////

constructor TTaurusTLSOptions.Create;
begin
  inherited Create;
  fMinTLSVersion := DEF_MIN_TLSVERSION;
  fUseSystemRootCACertificateStore := True;
  FSecurityLevel := DEF_SECURITY_LEVEL;
  fVerifyDepth := DEFAULT_VERIFY_DEPTH;
  fVerifyHostname := DEF_VERIFY_HOSTNAME;
  fUseBidirectionalShutdown := DEF_USE_BIDIRECTIONAL_SHUTDOWN;
  fCipherServerPreference := DEF_CIPHER_SERVER_PREFERENCE;
end;

procedure TTaurusTLSOptions.SetMinTLSVersion(const AValue
  : TTaurusTLSSSLVersion);
begin
  fMinTLSVersion := AValue;
end;

procedure TTaurusTLSOptions.SetSecurityLevel(const AValue
  : TTaurusTLSSecurityLevel);
begin
  FSecurityLevel := AValue;
end;

procedure TTaurusTLSOptions.AssignTo(Destination: TPersistent);
var
  LDest: TTaurusTLSOptions;
begin
  if Destination is TTaurusTLSOptions then
  begin
    LDest := TTaurusTLSOptions(Destination);
    LDest.SecurityLevel := SecurityLevel;
    LDest.MinTLSVersion := MinTLSVersion;
    LDest.Mode := Mode;
    LDest.VerifyMode := VerifyMode;
    LDest.VerifyDepth := VerifyDepth;
    LDest.VerifyHostname := VerifyHostname;
    LDest.UseBidirectionalShutdown := UseBidirectionalShutdown;
    LDest.fUseSystemRootCACertificateStore := fUseSystemRootCACertificateStore;
    LDest.VerifyDirs := VerifyDirs;
    LDest.CipherList := CipherList;
    LDest.CipherSuites := CipherSuites;
    LDest.CipherServerPreference := CipherServerPreference;
  end
  else
  begin
    inherited AssignTo(Destination);
  end;
end;

{ TTaurusTLSSocket }

{$IFDEF SIGPIPE_MASK}
{ BUGFIX: Fixes issue #217 and #240 }
class procedure TTaurusTLSSocket.MaskSigPipe;
begin
  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  pthread_sigmask(SIG_BLOCK, @FSigSet, nil);
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
end;

{ BUGFIX: Fixes issue #217 and #240 }
class constructor TTaurusTLSSocket.Create;
begin
  // We initialize the FSigSet once to eliminate the variable setup in each thread.
{$IFDEF DCC}
  sigemptyset(FSigSet);
  sigaddset(FSigSet, SIGPIPE);
{$ELSE}
  FpsigEmptySet(FSigSet);
  FpSigAddSet(FSigSet, SIGPIPE);
{$ENDIF}
end;
{$ENDIF}

constructor TTaurusTLSSocket.Create(AParent: TObject);
begin
  inherited Create;
  FParent := AParent;
end;

procedure TTaurusTLSSocket.ShutdownTLS(ABidirectional: Boolean);
begin
  if not (hfComplete in FHandshakeFlags) then
    Exit;
  // A transition to plaintext also releases this socket. Shut down only once.
  Exclude(FHandshakeFlags, hfComplete);
  if SSL_shutdown(fSSL) = 0 then
    if ABidirectional then
      SSL_shutdown(fSSL);  //PALOFF - Functions called as procedures
end;

destructor TTaurusTLSSocket.Destroy;
begin
  FVerifyException.Free;
  if fSession <> nil then
    SSL_SESSION_free(fSession);
  if fSSL <> nil then
  begin
    // TODO: should this be moved to TTaurusTLSContext instead?  Is this here
    // just to make sure the SSL shutdown does not log any messages?
    {
      if (fSSLContext <> nil) and (fSSLContext.StatusInfoOn) and
      (fSSLContext.fContext <> nil) then begin
      SSL_CTX_set_info_callback(fSSLContext.fContext, nil);
      end;
    }
    // SSL_set_shutdown(fSSL, SSL_SENT_SHUTDOWN);
    // A failed negotiation can leave an SSL object without an established
    // TLS connection. Free it without attempting a graceful shutdown.
    ShutdownTLS((fSSLContext <> nil) and fSSLContext.UseBidirectionalShutdown);
    SSL_free(fSSL);
    fSSL := nil;
  end;
  FreeAndNil(fSSLCipher);
  FreeAndNil(fPeerCert);
  inherited Destroy;
end;

function TTaurusTLSSocket.GetSSLError(retCode: Integer): Integer;
begin
  // COMMENT!!!
  // I found out that SSL layer should not interpret errors, cause they will pop up
  // on the socket layer. Only thing that the SSL layer should consider is key
  // or protocol renegotiation. This is done by loop in read and write
  Result := SSL_get_error(fSSL, retCode);
end;

procedure TTaurusTLSSocket.Accept(const pHandle: TIdStackSocketHandle);

// Accept and Connect have a lot of duplicated code
var
  LRetCode: Integer;
  // LParentIO: TTaurusTLSIOHandlerSocket;
  // LHelper: ITaurusTLSCallbackHelper;
begin
  Assert(fSSL = nil);
  Assert(fSSLContext <> nil);
{$IFDEF SIGPIPE_MASK}
{ BUGFIX: Fixes issue #217 and #240 }
  MaskSigPipe;
{$ENDIF}
  fSSL := SSL_new(fSSLContext.Context);
  if fSSL = nil then
  begin
    raise ETaurusTLSCreatingSessionError.Create(RSSSLCreatingSessionError);
  end;
  {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
  LRetCode := SSL_set_app_data(fSSL, Self);
  {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
  if LRetCode <= 0 then
  begin
    ETaurusTLSDataBindingError.RaiseException(fSSL, LRetCode,
      RSSSLDataBindingError_2);
  end;
  // ignore warning about 64-bit value being passed to a 32bit parameter.
  // See: https://docs.openssl.org/3.0/man3/SSL_set_fd/#return-values
  LRetCode := SSL_set_fd(fSSL, pHandle);
  if LRetCode <= 0 then
  begin
    ETaurusTLSFDSetError.RaiseException(fSSL, LRetCode, RSSSLFDSetError);
  end;
  // RLebeau: if this socket's IOHandler was cloned, no need to reuse the
  // original IOHandler's active session ID, since this is a server socket
  // that generates its own sessions...
  //
  // RLebeau: is this actually true?  Should we be reusing the original
  // IOHandler's active session ID regardless of whether this is a client
  // or server socket? What about FTP in non-passive mode, for example?
  {
    if (LParentIO <> nil) and (LParentIO.fSSLSocket <> nil) and
    (LParentIO.fSSLSocket <> Self) then
    begin
    SSL_copy_session_id(fSSL, LParentIO.fSSLSocket.fSSL);
    end;
  }
  { BUGFIX #217: Wrap the handshake in a repeat...until loop to handle
    SSL_ERROR_WANT_READ/WRITE return codes. This is essential for non-blocking
    IO and robust connection establishment. }
  repeat
    LRetCode := SSL_accept(fSSL);
    if LRetCode <= 0 then
    begin
      case GetSSLError(LRetCode) of
        SSL_ERROR_WANT_READ,
        SSL_ERROR_WANT_WRITE,
        SSL_ERROR_WANT_X509_LOOKUP:
          begin
            { Handshake in progress, wait and retry }
            Continue;
          end;
      else
        ETaurusTLSAcceptError.RaiseException(fSSL, LRetCode, RSSSLAcceptError);
      end;
    end;
  until LRetCode = 1;

  Include(FHandshakeFlags, hfComplete);
  fSession := SSL_get1_session(fSSL);
end;

function TTaurusTLSSocket.VerifyPeerCertificate(APreverifyOK: TIdC_INT;
  AStore: PX509_STORE_CTX): TIdC_INT;
var
  LError: TIdC_LONG;
  LContinue: Boolean;
  LCertificate: TTaurusTLSX509;
  LNativeCertificate: PX509;
  LHelper: ITaurusTLSCallbackHelper;
  LPolicy: TTaurusTLSIOHandlerSocket;
begin
  Result := 0;
  LPolicy := nil;
  if Supports(Parent, ITaurusTLSCallbackHelper, IInterface(LHelper)) then
    LPolicy := LHelper.GetIOHandlerSelf;
  if LPolicy = nil then
  begin
    FRejectedVerifyError := X509_V_ERR_APPLICATION_VERIFICATION;
    X509_STORE_CTX_set_error(AStore, FRejectedVerifyError);
    Exit;
  end;
  LError := X509_STORE_CTX_get_error(AStore);
  LNativeCertificate := X509_STORE_CTX_get_current_cert(AStore);
  if LNativeCertificate = nil then
  begin
    FRejectedVerifyError := X509_V_ERR_APPLICATION_VERIFICATION;
    Exit;
  end;
  LCertificate := TTaurusTLSX509.Create(LNativeCertificate, False);
  try
    LContinue := True;
    if Assigned(LPolicy.OnVerifyCallback) then
      LHelper.VerifyCallback(APreverifyOK, LCertificate,
        X509_STORE_CTX_get_error_depth(AStore), LError,
        AnsiStringToString(X509_verify_cert_error_string(LError)),
        CertErrorToLongDescr(LError), LContinue);
    if not LContinue then
    begin
      if APreverifyOK <> 0 then
        LError := X509_V_ERR_APPLICATION_VERIFICATION;
      FRejectedVerifyError := LError;
      X509_STORE_CTX_set_error(AStore, LError);
      Exit;
    end;
    if APreverifyOK = 0 then
    begin
      if not LHelper.VerifyError(LCertificate, LError) then
      begin
        FRejectedVerifyError := LError;
        Exit;
      end;
      Include(FHandshakeFlags, hfVerificationErrorAccepted);
    end;
    Result := 1;
  finally
    LCertificate.Free;
  end;
end;

function TTaurusTLSSocket.CanReuseSession(ASource: TTaurusTLSSocket;
  APolicy: TTaurusTLSIOHandlerSocket; AVerifyPeer: Boolean;
  const AIdentity: string): Boolean;
begin
  Result := False;
  if (ASource = nil) or (ASource = Self) or
    not (hfComplete in ASource.FHandshakeFlags) or
    (AIdentity <> ASource.FSessionHost) or
    (hfVerificationErrorAccepted in ASource.FHandshakeFlags) then
    Exit;
  if not AVerifyPeer then
  begin
    Result := True;
    Exit;
  end;
  // A resumed handshake may not present a chain. Only reuse a clean result
  // for the same identity and trust inputs. A callback may require fresh evidence.
  Result := (hfCertificateVerified in ASource.FHandshakeFlags) and
    (not fVerifyHostname or (hfHostnameChecked in ASource.FHandshakeFlags)) and
    not Assigned(APolicy.OnVerifyCallback) and
    not Assigned(fSSLContext.OnContextLoaderCustom) and
    not Assigned(ASource.fSSLContext.OnContextLoaderCustom) and
    (fSSLContext.VerifyDepth = ASource.fSSLContext.VerifyDepth) and
    (fSSLContext.RootPublicKey = ASource.fSSLContext.RootPublicKey) and
    (fSSLContext.VerifyDirs = ASource.fSSLContext.VerifyDirs) and
    (fSSLContext.SecurityLevel = ASource.fSSLContext.SecurityLevel) and
    (fSSLContext.UseSystemRootCACertificateStore =
      ASource.fSSLContext.UseSystemRootCACertificateStore);
end;

procedure TTaurusTLSSocket.Connect(const pHandle: TIdStackSocketHandle);
var
  LRetCode: Integer;
  LParentIO: TTaurusTLSIOHandlerSocket;
  LHelper: ITaurusTLSCallbackHelper;
  LVerifyPeer: Boolean;
  LSessionSource: TTaurusTLSSocket;
  LSession: PSSL_SESSION;
  LVerifyException: TObject;
  LIdentity: string;
  LChar: Char;
  LHostname: TBytes;

begin
  Assert(fSSL = nil);
  Assert(fSSLContext <> nil);
{$IFDEF SIGPIPE_MASK}
{ BUGFIX: Fixes issue #217 and #240 }
  MaskSigPipe;
{$ENDIF}
  if Supports(FParent, ITaurusTLSCallbackHelper, IInterface(LHelper)) then
  begin
    LParentIO := LHelper.GetIOHandlerSelf;
  end
  else
  begin
    LParentIO := nil;
  end;
  fSSL := SSL_new(fSSLContext.Context);
  if fSSL = nil then
  begin
    raise ETaurusTLSCreatingSessionError.Create(RSSSLCreatingSessionError);
  end;
  {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
  LRetCode := SSL_set_app_data(fSSL, Self);
  {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
  if LRetCode <= 0 then
  begin
    ETaurusTLSDataBindingError.RaiseException(fSSL, LRetCode,
      RSSSLDataBindingError_2);
  end;
  // ignore 64 value passed to 32bit parameter.
  // see: https://docs.openssl.org/3.0/man3/SSL_set_fd/#return-values
  LRetCode := SSL_set_fd(fSSL, pHandle);
  if LRetCode <= 0 then
  begin
    ETaurusTLSFDSetError.RaiseException(fSSL, LRetCode, RSSSLFDSetError);
  end;
  LVerifyPeer := fVerifyHostname or (sslvrfPeer in fSSLContext.VerifyMode);
  if LVerifyPeer then
  begin
    if LParentIO = nil then
      ETaurusTLSCertValidationError.RaiseWithMessage(RSOSSLClientVerificationHandlerRequired);
    if fVerifyHostname and (fHostName = '') then
      ETaurusTLSCertValidationError.RaiseWithMessage(RSOSSLExpectedHostRequired);
    SSL_set_verify(fSSL, SSL_VERIFY_PEER, g_PeerVerifyCallback);
    SSL_set_verify_depth(fSSL, fSSLContext.VerifyDepth);
  end;

  // Prepare the identity before considering session reuse. These ASCII
  // characters are also the identity passed to OpenSSL for this connection.
  if Pos(#0, fHostName) <> 0 then
    ETaurusTLSCertValidationError.RaiseWithMessage(RSOSSLInvalidExpectedHost);
  LIdentity := fHostName;
  {$IFDEF WINDOWS}
  if (LIdentity <> '') and Assigned(IdnToAscii) and not IsValidIP(LIdentity) then
    LIdentity := IDNToPunnyCode(
      {$IFDEF STRING_IS_UNICODE}
      LIdentity
      {$ELSE}
      TIdUnicodeString(LIdentity)
      {$ENDIF}
    );
  {$ENDIF}
  if (fHostName <> '') and (LIdentity = '') then
    ETaurusTLSCertValidationError.RaiseWithMessage(RSOSSLInvalidExpectedHost);
  for LChar in LIdentity do
    if (Ord(LChar) < 33) or (Ord(LChar) > 126) then
      ETaurusTLSCertValidationError.RaiseWithMessage(RSOSSLInvalidExpectedHost);
  LHostname := BytesOf(LIdentity + #0);

  if LParentIO <> nil then
  begin
    LSessionSource := LParentIO.SSLSocket;
    if CanReuseSession(LSessionSource, LParentIO, LVerifyPeer, LIdentity) then
    begin
      LSession := SSL_get_session(LSessionSource.SSL);
      if (LSession <> nil) and (SSL_set_session(fSSL, LSession) <> 1) then
        ETaurusTLSSSLCopySessionId.RaiseWithMessage(RSOSSLCopySessionIdError);
    end;
  end;
  // RFC 3546 states:
  // Literal IPv4 and IPv6 addresses are not permitted in "HostName".
  if (LIdentity <> '') and (not IsValidIP(LIdentity)) then
  begin
    { Delphi appears to need the extra AnsiString coerction. Otherwise, only the
      first character to the hostname is passed }
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    LRetCode := SSL_set_tlsext_host_name(fSSL, @LHostname[0]); //PALOFF
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if LRetCode <= 0 then
    begin
      ETaurusTLSSettingTLSHostNameError.RaiseException(fSSL, LRetCode,
        RSSSLSettingTLSHostNameError_2);
    end;
  end;

  if fVerifyHostname then
  begin
    if fHostName <> '' then
    begin
      SSL_set_hostflags(fSSL, 0);
      {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
      LRetCode := SSL_set1_host(fSSL, @LHostname[0]); //PALOFF
      {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
      if LRetCode <= 0 then
      begin
        ETaurusTLSSettingTLSHostNameError.RaiseException(fSSL, LRetCode,
          RSSSLSettingTLSHostNameError_2);
      end;
    end;
  end;

  repeat
    LRetCode := SSL_connect(fSSL);
    if FVerifyException <> nil then
    begin
      LVerifyException := FVerifyException;
      FVerifyException := nil;
      ERR_clear_error;
      raise LVerifyException;
    end;
    if FRejectedVerifyError <> X509_V_OK then
    begin
      ERR_clear_error;
      ETaurusTLSCertValidationError.RaiseWithMessage(
        AnsiStringToString(X509_verify_cert_error_string(FRejectedVerifyError)));
    end;
    if LRetCode <= 0 then
    begin
      case GetSSLError(LRetCode) of
        SSL_ERROR_WANT_READ,
        SSL_ERROR_WANT_WRITE,
        SSL_ERROR_WANT_X509_LOOKUP:
          Continue;
      else
        ETaurusTLSConnectError.RaiseException(fSSL, LRetCode, RSSSLConnectError);
      end;
    end;
  until LRetCode = 1;

  if LVerifyPeer then
  begin
    if SSL_get0_peer_certificate(fSSL) = nil then
      ETaurusTLSCertValidationError.RaiseWithMessage(RSOSSLPeerCertificateRequired);
    if not (hfVerificationErrorAccepted in FHandshakeFlags) and
      (SSL_get_verify_result(fSSL) = X509_V_OK) then
      Include(FHandshakeFlags, hfCertificateVerified);
  end;
  FSessionHost := LIdentity;
  if fVerifyHostname then
    Include(FHandshakeFlags, hfHostnameChecked);
  Include(FHandshakeFlags, hfComplete);
  fSession := SSL_get1_session(fSSL);
end;

function TTaurusTLSSocket.Readable: TTaurusTLSReadStatus;
//From Tony WHyman - IndySecOpenSSL
var
  buf : byte;   //PALOFF - Variables that are set, but never referenced
  Lr: integer;

begin
  Result := sslNoData;
  if not Assigned(fSSL)
    then Exit;

  {Confirm that there is application data to be read from the OpenSSL decoded
   buffer, or in the wire buffer }
  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  Lr := SSL_peek(fSSL, @buf, 1);
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
  if Lr > 0 then
    Result := sslDataAvailable
  else
  begin
    case SSL_get_error(fSSL,Lr) of
      SSL_ERROR_SSL, SSL_ERROR_SYSCALL:
          // Use bitwise AND to correctly handle completed bidirectional shutdowns
          if (SSL_get_shutdown(fSSL) and SSL_RECEIVED_SHUTDOWN) <> 0 then
            Result := sslEOF
          else
            Result := sslUnrecoverableError;

      SSL_ERROR_WANT_READ, SSL_ERROR_ZERO_RETURN:
          // Use bitwise AND to correctly handle completed bidirectional shutdowns
          if (SSL_get_shutdown(fSSL) and SSL_RECEIVED_SHUTDOWN) <> 0 then
            Result := sslEOF;

      {anything else return the function default - sslNoData (yet)}
    end;
  end;
end;

function TTaurusTLSSocket.Recv(var VBuffer: TIdBytes): TIdC_SIZET;
var
  Lret, LErr: Integer;

begin
  // This condition should not happen ever.
  if Length(VBuffer) = 0 then
    Exit(0);

  // Clear OpenSSL error queue to prevent stale check
  ERR_clear_error;
  // OpenSSL 1.1.1+ use SSL_MODE_AUTO_RETRY by default.
  // We do not need use loop. OpenSSL does it for us.
  {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
  Lret := SSL_read_ex(fSSL, @VBuffer[0], Length(VBuffer), Result);
  {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
  if Lret <= 0 then
  begin
    LErr := GetSSLError(Lret);
    if lErr = SSL_ERROR_ZERO_RETURN then
      Result:=0
    else
      // Indy use negative return value as error code
      Result:=TIdC_SIZET(Lret); // PALOFF STWA6-Possible bad typecast
  end;
end;

{
function TTaurusTLSSocket.Recv(var VBuffer: TIdBytes): TIdC_SIZET;
var
  Lret, LErr: Integer;
  LRead: TIdC_SIZET;  //PALOFF - Local identifiers that are set more than once without referencing in-between
begin
  Result := 0;
  repeat
    //The line below isn't needed but I want to avoid PAL warning about
    //unset variables.
    LRead := 0;
    Lret := SSL_read_ex(fSSL, VBuffer[0], Length(VBuffer), LRead);
    if Lret > 0 then
    begin
      Result := LRead;
      break;
    end;
    LErr := GetSSLError(Lret);
    if (LErr = SSL_ERROR_WANT_READ) or (LErr = SSL_ERROR_WANT_WRITE) then
    begin
      Continue;
    end;
    // From: Remy Lebeau
    // The error condition is first returned to the base IOHandler, which
    // handles disconnects and timeouts, then passed back down to the
    // SSLIOHandler (virtual CheckForError() method) to raise a TLS or
    // system exception.
    if LErr <> SSL_ERROR_ZERO_RETURN then
    begin
      Result := LRet;   //PALOFF
    end;
    break;
  until False; //PALOFF - Condition evaluates to constant value
end;
}

function TTaurusTLSSocket.Send(const ABuffer: TIdBytes;
  const AOffset, ALength: TIdC_SIZET): TIdC_SIZET;
var
  Lret, LErr: Integer;
  LOffset, LLength, LWritten: TIdC_SIZET; //PALOFF - Local identifiers that are set more than once without referencing in-between
begin
  Result := 0;
  LOffset := AOffset;
  LLength := ALength;
  repeat
    //The line below isn't needed but I want to avoid PAL warning about
    //unset variables.
    LWritten := 0;
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    Lret := SSL_write_ex(fSSL, @ABuffer[LOffset], LLength, LWritten);
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    if Lret > 0 then
    begin
      Result := Result + LWritten;
      LOffset := LOffset + LWritten;
      LLength := LLength - LWritten;
      if LLength < 1 then
      begin
        break;
      end;
      Continue;
    end;
    LErr := GetSSLError(Lret);
    if (LErr = SSL_ERROR_WANT_READ) or (LErr = SSL_ERROR_WANT_WRITE) then
    begin
      Continue;
    end;
    // From: Remy Lebeau
    // The error condition is first returned to the base IOHandler, which
    // handles disconnects and timeouts, then passed back down to the
    // SSLIOHandler (virtual CheckForError() method) to raise a TLS or
    // system exception.
    if LErr <> SSL_ERROR_ZERO_RETURN then
    begin
      Result := LRet;   //PALOFF
    end;
    break;
  until False; //PALOFF - Condition evaluates to constant value
end;

procedure TTaurusTLSSocket.SetVerifyHostName(const Value: Boolean);
begin
  fVerifyHostname := Value;
end;

function TTaurusTLSSocket.GetSSLProtocolVersion: TTaurusTLSSSLVersion;
begin
  if fSession = nil then
    raise ETaurusTLSSessionCanNotBeNil.Create(RSOSSSessionCanNotBeNul)
  else
    case SSL_SESSION_get_protocol_version(fSession) of
      SSL3_VERSION:
        Result := SSLv3;
      TLS1_VERSION:
        Result := TLSv1;
      TLS1_1_VERSION:
        Result := TLSv1_1;
      TLS1_2_VERSION:
        Result := TLSv1_2;
      TLS1_3_VERSION:
        Result := TLSv1_3;
    else
      Raise ETaurusTLSInvalidSessionValue.Create(RSOSSInvalidSessionValue);
    end;
end;

function TTaurusTLSSocket.GetSSLProtocolVersionStr: string;
begin
  case SSLProtocolVersion of
    SSLv23:
      Result := 'SSLv2 or SSLv3';
    SSLv2:
      Result := 'SSLv2';
    SSLv3:
      Result := 'SSLv3';
    TLSv1:
      Result := 'TLS';
    TLSv1_1:
      Result := 'TLSv1.1';
    TLSv1_2:
      Result := 'TLSv1.2';
    TLSv1_3:
      Result := 'TLSv1.3';
  end;
end;

function TTaurusTLSSocket.GetVerifyHostname: Boolean;
begin
  Result := fVerifyHostname;
end;

function TTaurusTLSSocket.GetPeerCert: TTaurusTLSX509;
var
  LX509: PX509;
begin
  if fPeerCert = nil then
  begin
    LX509 := SSL_get_peer_certificate(fSSL);
    if LX509 <> nil then
    begin
      fPeerCert := TTaurusTLSX509.Create(LX509, False);
    end;
  end;
  Result := fPeerCert;
end;

function TTaurusTLSSocket.GetCipher: TTaurusTLSCipher;
begin
  if (fSSLCipher = nil) and (fSSL <> nil) then
  begin
    fSSLCipher := TTaurusTLSCipher.Create(Self);
  end;
  Result := fSSLCipher;
end;

function TTaurusTLSSocket.GetHasPendingAppData: boolean;
begin
  Result:=Assigned(fSSL) and (SSL_has_pending(fSSL) > 0);
end;

function TTaurusTLSSocket.GetSessionIDAsString: String;
var
  LData: TTaurusTLSByteArray;
  i: Integer;
  LDataPtr: PByte;
  pSession: PSSL_SESSION;
begin
  Result := ''; { Do not Localize }

  LData._Length := 0;
  LData.Data := nil;
{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
  if Assigned(SSL_get_session) and Assigned(SSL_SESSION_get_id) then
{$ENDIF}
  begin
    if fSSL <> nil then
    begin
      pSession := SSL_get_session(fSSL);
      if pSession <> nil then
      begin
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        LData.Data := SSL_SESSION_get_id(pSession, @LData._Length);
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
      end;
    end;
  end;
  if LData._Length > 0 then
  begin
    for i := 0 to Integer(LData._Length) - 1 do
    begin
      // RLebeau: not all Delphi versions support indexed access using PByte
      LDataPtr := LData.Data;
      Inc(LDataPtr, i);  //PALOFF - Mismatch parameter value
      {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
      Result := Result + IndyFormat('%.2x', [LDataPtr^]); { do not localize }
      {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
    end;
  end;
end;

{ TTaurusTLSServerIOHandler }

procedure TTaurusTLSServerIOHandler.InitComponent;
begin
  inherited InitComponent;
  fSSLOptions := TTaurusTLSOptions.Create(Self);
  fSSLOptions.Parent := Self;
  fDefaultCert := TTaurusTLSX509File.Create(nil);
  fCertificates := TTaurusTLSX509Files.Create(Self);
  fOnContextLoaderCustom := nil;
end;

destructor TTaurusTLSServerIOHandler.Destroy;
begin
  // Standalone handlers may be freed without Indy's Shutdown call. The default
  // context is owned here; certificate items own only their individual contexts.
  FreeAndNil(fSSLContext);
  FreeAndNil(fCertificates);
  FreeAndNil(fDefaultCert);
  FreeAndNil(fSSLOptions);
  inherited Destroy;
end;

procedure TTaurusTLSServerIOHandler.DoOnDebugMessage(const AWrite: Boolean;
  AVersion: TTaurusMsgCBVer; AContentType: TIdC_INT; const buf: TIdBytes;
  SSL: PSSL);
begin
  if Assigned(FOnDebugMessage) then
  begin
    FOnDebugMessage(Self, AWrite, AVersion, AContentType, buf, SSL);
  end;
end;

{$IFOPT B+}{$B-}{$DEFINE FORCE_OPT_B_MINUS}{$ENDIF}
function TTaurusTLSServerIOHandler.TryAutoLoad: Boolean;
var
  {$IFDEF DCC}[unsafe]{$ENDIF}
  LLoader: IOpenSSLLoader;

begin
  LLoader := GetOpenSSLLoader;
  Result:=LLoader.IsLoaded or (fAutoLoad and LLoader.Load);
end;
{$IFDEF FORCE_OPT_B_MINUS}{$B+}{$UNDEF FORCE_OPT_B_MINUS}{$ENDIF}

procedure TTaurusTLSServerIOHandler.Init; //FI:C103 surpress too many variables warnings.
// see also TTaurusTLSIOHandlerSocket.Init
var
  i: Integer;
  LDefaultContext: TTaurusTLSContext; // PALOFF MEMO8-Created and freed objects
  // Each certificate item owns its context after the entire set is ready.
  LCandidates: array of TTaurusTLSContext;
  LCertificates: array of TTaurusTLSX509File;
  LContext: TTaurusTLSContext;  //PALOFF - Unbalanced Create/Free, Created and freed objects
  LCertificate: TTaurusTLSX509File;
  LVerifyDepth : Integer;
  LMode :  TTaurusTLSSSLMode;
  LVerifyMode : TTaurusTLSVerifyModeSet;
  LVersion : TTaurusTLSSSLVersion;
  LUseSystemRootCACertificateStore,
  LVerifyHostname : Boolean;
  LCipherList : String;
  LCipherSuites : String;
  LSecurityLevel : TTaurusTLSSecurityLevel;
begin
  if fInitializing then
    raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
  fInitializing := True;
  LDefaultContext := nil;
  try
    if Assigned(fSSLContext) then
    begin
      if not GetOpenSSLLoader.IsLoaded then
        raise ETaurusTLSLibraryNotLoaded.Create;
      if fSSLContext.Context = nil then
        raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
      Exit;
    end;
    if not TryAutoLoad then
    begin
      if AutoLoad then
        raise ETaurusTLSCouldNotLoadSSLLibrary.Create(RSOSSLCouldNotLoadSSLLibrary);
      raise ETaurusTLSLibraryNotLoaded.Create;
    end;
    SetLength(LCandidates, Certificates.Count);
    SetLength(LCertificates, Certificates.Count);
    for i := 0 to Certificates.Count - 1 do
      LCertificates[i] := Certificates[i];
    LDefaultContext := TTaurusTLSContext.Create;
    LDefaultContext.Parent := Self;
    LDefaultContext.RootPublicKey := DefaultCert.RootKey;
    LDefaultContext.PublicKey := DefaultCert.PublicKey;
    LDefaultContext.PrivateKey := DefaultCert.PrivateKey;
    LDefaultContext.DHParamsFile := DefaultCert.DHParamsFile;
    LVerifyDepth := SSLOptions.VerifyDepth;
    LVersion := SSLOptions.MinTLSVersion;
    LMode :=  SSLOptions.Mode;
    LVerifyMode :=  SSLOptions.VerifyMode;
    LUseSystemRootCACertificateStore := SSLOptions.UseSystemRootCACertificateStore;
    LVerifyHostname := SSLOptions.VerifyHostname;
    LCipherList := SSLOptions.CipherList;
    LCipherSuites := SSLOptions.CipherSuites;
    LSecurityLevel := SSLOptions.SecurityLevel;
    LDefaultContext.VerifyDepth := LVerifyDepth;
    LDefaultContext.VerifyMode := LVerifyMode;
    // LDefaultContext.fVerifyFile := SSLOptions.fVerifyFile;
    LDefaultContext.UseSystemRootCACertificateStore :=
      LUseSystemRootCACertificateStore;
    LDefaultContext.VerifyDirs := SSLOptions.VerifyDirs;
    LDefaultContext.VerifyHostname := LVerifyHostname;
    LDefaultContext.UseBidirectionalShutdown := SSLOptions.UseBidirectionalShutdown;
    LDefaultContext.CipherList := LCipherList;
    LDefaultContext.CipherSuites := LCipherSuites;
    LDefaultContext.CipherServerPreference := SSLOptions.CipherServerPreference;
    LDefaultContext.VerifyOn := Assigned(fOnVerifyCallback);
    LDefaultContext.StatusInfoOn := Assigned(FOnStatusInfo);
    LDefaultContext.SecurityLevelCBOn := Assigned(fOnSecurityLevel);
    LDefaultContext.MessageCBOn := Assigned(FOnDebugMessage);
  
    LDefaultContext.MinTLSVersion := LVersion;
  
    LDefaultContext.Mode := LMode;
    LDefaultContext.SecurityLevel := LSecurityLevel;
    LDefaultContext.OnContextLoaderCustom:=self.OnContextLoaderCustom;
    LDefaultContext.InitContext(sslCtxServer);
    // This must be after the Context is initialized so it does not AV.
    // It avs if the Context property is nil.
    if Certificates.Count > 0 then
    begin
      if SSL_CTX_set_tlsext_servername_callback(LDefaultContext.Context,
        g_tlsext_SNI_callback) = 0 then
      begin
        raise ETaurusTLSSSL_CTX_set_tlsext_servername_callback.Create(RSSSL_CTX_set_tlsext_servername_callback);
      end;
      {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
      if SSL_CTX_set_tlsext_servername_arg(LDefaultContext.Context, Self) = 0 then
      {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
      begin
         raise ETaurusTLSSSL_CTX_set_tlsext_servername_arg.Create(RSSSL_CTX_set_tlsext_servername_arg);
      end;
      for i := 0 to High(LCandidates) do
      begin
        LCertificate := LCertificates[i];
        LContext := TTaurusTLSContext.Create;
        LCandidates[i] := LContext;
        LContext.Parent := Self;
        LContext.PrivateKey := LCertificate.PrivateKey;
        LContext.PublicKey := LCertificate.PublicKey;
        LContext.RootPublicKey := LCertificate.RootKey;
        LContext.DHParamsFile := LCertificate.DHParamsFile;
        LContext.VerifyDepth := LVerifyDepth;
        LContext.VerifyMode := LVerifyMode;
        LContext.UseSystemRootCACertificateStore :=
          LUseSystemRootCACertificateStore;
        LContext.VerifyHostname := LVerifyHostname;
        LContext.UseBidirectionalShutdown := SSLOptions.UseBidirectionalShutdown;
        LContext.CipherList := LCipherList;
        LContext.CipherSuites := LCipherSuites;
        LContext.CipherServerPreference := SSLOptions.CipherServerPreference;
        LContext.VerifyOn := Assigned(fOnVerifyCallback);
        LContext.StatusInfoOn := Assigned(FOnStatusInfo);
        LContext.SecurityLevelCBOn := Assigned(fOnSecurityLevel);
        LContext.MessageCBOn := Assigned(FOnDebugMessage);
        LContext.MinTLSVersion := LVersion;
        LContext.Mode := LMode;
        LContext.SecurityLevel := LSecurityLevel;
        LContext.OnContextLoaderCustom:=OnContextLoaderCustom;
        LContext.InitContext(sslCtxServer);
      end;
    end;
    // A custom loader must not change the certificate collection during Init.
    if Certificates.Count <> Length(LCertificates) then
      raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
    for i := 0 to High(LCertificates) do
      if Certificates[i] <> LCertificates[i] then
        raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
    // No allocation or callbacks during ownership transfer.
    for i := 0 to High(LCandidates) do
    begin
      LCertificates[i].Context := LCandidates[i];
      LCandidates[i] := nil;
    end;
    fSSLContext := LDefaultContext;
    LDefaultContext := nil;
  finally
    for i := 0 to High(LCandidates) do
      LCandidates[i].Free;
    LDefaultContext.Free;
    fInitializing := False;
  end;
end;

{$I TaurusTLSUnusedParamOff.inc}

function TTaurusTLSServerIOHandler.Accept(ASocket: TIdSocketHandle;
  // This is a thread and not a yarn. Its the listener thread.
  AListenerThread: TIdThread; AYarn: TIdYarn): TIdIOHandler;
var
  LIO: TTaurusTLSIOHandlerSocket;  //PALOFF
begin
  // using a custom scheduler, AYarn may be nil, so don't assert
  Assert(ASocket <> nil);
  if not GetOpenSSLLoader.IsLoaded then
    raise ETaurusTLSLibraryNotLoaded.Create;
  if not Assigned(fSSLContext) then
    raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
  if fSSLContext.Context = nil then
    raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
  Assert(AListenerThread <> nil);

  Result := nil;
  LIO := TTaurusTLSIOHandlerSocket.Create(nil);
  try
    LIO.AutoLoad := AutoLoad;
    LIO.PassThrough := True;
    LIO.Open;
    while not AListenerThread.Stopped do
    begin
      if ASocket.Select(250) then
      begin
        if (not AListenerThread.Stopped) and LIO.Binding.Accept(ASocket.Handle)
        then
        begin
          LIO.SSLOptions.Assign(fSSLOptions);
          LIO.IsPeer := True;
          LIO.SSLSocket := TTaurusTLSSocket.Create(Self);
          LIO.SSLSocket.VerifyHostname := SSLOptions.VerifyHostname;
          LIO.SSLContext := fSSLContext;
          // Reuse the server's prepared context; AfterAccept does not rebuild it.
          LIO.AfterAccept;

          Result := LIO;
          LIO := nil;
          break;
        end;
      end;
    end;
  finally
    FreeAndNil(LIO);
  end;
end;
{$I TaurusTLSUnusedParamOn.inc}

function TTaurusTLSServerIOHandler.MakeDataChannelIOHandler
  : TTaurusTLSIOHandlerSocket;

begin
  Result := TTaurusTLSIOHandlerSocket.Create(nil);
  try
    Result.AutoLoad := AutoLoad;
    Result.PassThrough := True;
    Result.OnGetPassword := fOnGetPassword;
    Result.OnDebugMessage := FOnDebugMessage;
    Result.OnStatusInfo := FOnStatusInfo;
    Result.OnSSLNegotiated := FOnSSLNegotiated;
    Result.OnSecurityLevel := fOnSecurityLevel;
    Result.IsPeer := True; // RLebeau 1/24/2019: is this still needed now?
    Result.SSLOptions.Assign(SSLOptions);
  except
    Result.Free;
    raise;
  end;

end;

function TTaurusTLSServerIOHandler.MakeFTPSvrPasv: TIdSSLIOHandlerSocketBase;
var
  LIO: TTaurusTLSIOHandlerSocket;
begin
  LIO := MakeDataChannelIOHandler;
  if Assigned(LIO) then
  begin
    LIO.SSLOptions.Mode := sslmServer;
    LIO.SSLContext := SSLContext;
  end;
  Result := LIO;
end;

function TTaurusTLSServerIOHandler.MakeFTPSvrPort: TIdSSLIOHandlerSocketBase;
var
  LIO: TTaurusTLSIOHandlerSocket;
begin
  LIO := MakeDataChannelIOHandler;
  if Assigned(LIO) then
  begin
    LIO.SSLOptions.Mode := sslmClient; { doesn't really matter }
    LIO.SSLContext := SSLContext;
  end;
  Result := LIO;
end;

procedure TTaurusTLSServerIOHandler.Shutdown;
var
  I: Integer;
  LContext: TTaurusTLSContext; // PALOFF MEMO8-Created and freed objects
begin
  // Indy has retired accepted connections before calling Shutdown.
  if Assigned(fCertificates) then
    for I := 0 to fCertificates.Count - 1 do
    begin
      LContext := fCertificates[I].Context;
      fCertificates[I].Context := nil;
      LContext.Free;
    end;
  FreeAndNil(fSSLContext);
  inherited Shutdown;
end;

{ ITaurusTLSCallbackHelper }

function TTaurusTLSServerIOHandler.GetPassword(const AIsWrite: Boolean;
  out VOk: Boolean): string;
begin
  Result := '';
  VOk := False;
  if Assigned(fOnGetPassword) then
  begin
    fOnGetPassword(Self, Result, AIsWrite, VOk);
  end;
end;

procedure TTaurusTLSServerIOHandler.StatusInfo(const AsslSocket: PSSL;
  AWhere, Aret: TIdC_INT);
{$IFNDEF USE_INLINE_VAR}
var
  LType, LMsg: string;
{$ENDIF}
begin
  if Assigned(FOnStatusInfo) then
  begin
{$IFDEF USE_INLINE_VAR}
    var
      LType, LMsg: string;
{$ENDIF}
    GetStateVars(AsslSocket, AWhere, Aret, LType, LMsg);
    FOnStatusInfo(Self, AsslSocket, AWhere, Aret, LType, LMsg);
  end;
end;

procedure TTaurusTLSServerIOHandler.VerifyCallback(const APreverify_ok
  : TIdC_INT; ACertificate: TTaurusTLSX509; const ADepth: Integer;
  const AError: TIdC_LONG; const AMsg, ADescr: String; var VContinue: Boolean);
begin
  if Assigned(fOnVerifyCallback) then
  begin
    fOnVerifyCallback(Self, APreverify_ok, ACertificate, ADepth, AError, AMsg,
      ADescr, VContinue);
  end;
end;

function TTaurusTLSServerIOHandler.VerifyError(ACertificate: TTaurusTLSX509;
  const AError: TIdC_LONG): Boolean;
begin
  Result := False;
  if Assigned(fOnVerifyError) then
  begin
    fOnVerifyError(Self, ACertificate, AError,
      AnsiStringToString(X509_verify_cert_error_string(AError)),
      CertErrorToLongDescr(AError), Result);
  end;
end;

procedure TTaurusTLSServerIOHandler.SecurityLevelCB(const AsslSocket: PSSL;
  ACtx: PSSL_CTX; const op, bits: TIdC_INT; const ACipherNid: TIdC_INT;
  out VAccepted: Boolean);
begin
  VAccepted := False;
  if Assigned(fOnSecurityLevel) then
  begin
    fOnSecurityLevel(Self, AsslSocket, ACtx, op, bits, ACipherNid,
      AnsiStringToString(OBJ_nid2ln(ACipherNid)), VAccepted);
  end;

end;

procedure TTaurusTLSServerIOHandler.SetCertificates(const AValue
  : TTaurusTLSX509Files);
begin
  fCertificates.Assign(AValue);
end;

function TTaurusTLSServerIOHandler.GetIOHandlerSelf: TTaurusTLSIOHandlerSocket;
begin
  Result := nil;
end;

/// ////////////////////////////////////////////////////
// TTaurusTLSIOHandlerSocket
/// ////////////////////////////////////////////////////

function TTaurusTLSServerIOHandler.MakeClientIOHandler
  : TIdSSLIOHandlerSocketBase;
var
  LIO: TTaurusTLSIOHandlerSocket;   //PALOFF
begin
  LIO := TTaurusTLSIOHandlerSocket.Create(nil);
  try
    LIO.AutoLoad := AutoLoad;
    LIO.PassThrough := True;
    // LIO.SSLOptions.Free;
    // LIO.SSLOptions := SSLOptions;
    // LIO.SSLContext := SSLContext;
    LIO.SSLOptions.Assign(SSLOptions);
    // LIO.SSLContext := SSLContext;
    LIO.SSLContext := nil;
    // SSLContext.Clone; // BGO: clone does not work, it must be either NIL, or SSLContext
    LIO.OnGetPassword := fOnGetPassword;
  except
    LIO.Free;
    raise;
  end;
  Result := LIO;
end;

{ TTaurusTLSIOHandlerSocket }

procedure TTaurusTLSIOHandlerSocket.InitComponent;
begin
  inherited InitComponent;
  IsPeer := False;
  fSSLOptions := TTaurusTLSOptions.Create(Self);
  fSSLOptions.Parent := Self;
  fClientCert := TTaurusTLSX509File.Create(nil);
  // fSSLLayerClosed := true;
  fSSLContext := nil;
  fHostname := '';
  fOnContextLoaderCustom := nil;
end;

destructor TTaurusTLSIOHandlerSocket.Destroy;
begin
  FreeAndNil(fClientCert);
  FreeAndNil(fSSLSocket);
  // we do not destroy these if their Parent is not Self
  // because these do not belong to us when we are in a server.
  if (fSSLContext <> nil) and (fSSLContext.Parent = Self) then
  begin
    FreeAndNil(fSSLContext);
  end;
  if (fSSLOptions <> nil) and (fSSLOptions.Parent = Self) then
  begin
    FreeAndNil(fSSLOptions);
  end;
  inherited Destroy;
end;

procedure TTaurusTLSIOHandlerSocket.ConnectClient;
var
  LPassThrough: Boolean;            //PALOFF
begin
  // RLebeau: initialize TaurusTLS before connecting the socket...
  Init;
  // RLebeau 1/11/07: In case a proxy is being used, pass through
  // any data from the base class unencrypted when setting up that
  // connection.  We should do this anyway since SSL hasn't been
  // negotiated yet!
  // Save LPassThrough instead of "fixing" the "Local variable is referenced
  // only once" warning.
  LPassThrough := fPassThrough;
  fPassThrough := True;
  try
    inherited ConnectClient;
  finally
    fPassThrough := LPassThrough;
  end;
  if Assigned(fOnBeforeConnect) then
  begin
    fOnBeforeConnect(Self);
  end;
  // CreateSSLContext(sslmClient);
  // CreateSSLContext(SSLOptions.fMode);
  StartSSL;
end;

procedure TTaurusTLSIOHandlerSocket.StartSSL;
begin
  if not PassThrough then
  begin
    OpenEncodedConnection;
  end;
end;

procedure TTaurusTLSIOHandlerSocket.Close;
begin
  FreeAndNil(fSSLSocket);
  if fSSLContext <> nil then
  begin
    if fSSLContext.Parent = Self then
    begin
      FreeAndNil(fSSLContext);
    end
    else
    begin
      fSSLContext := nil;
    end;
  end;
  fHostname := '';
  inherited Close;
end;

procedure TTaurusTLSIOHandlerSocket.Open;
begin
  FOpened := False;
  inherited Open;
end;

function TTaurusTLSIOHandlerSocket.Readable
  (AMSec: Integer = IdTimeoutDefault): Boolean;
//From Tony WHyman - IndySecOpenSSL
var
  LSock: TTaurusTLSSocket;

begin
  Result:=False;

  if not (PassThrough or Assigned(fSSLSocket)) then
    Exit; // Nothing to read

  repeat
    { BUGFIX #217: Use a local variable to prevent a race condition where fSSLSocket
      could be destroyed or set to nil by another thread (e.g. during a Close)
      while this loop is evaluating it. }

    { BUGFIX #251: inherited Readable method should be called only in PassThrough mode.
      TTaurusTLSSocket.Readable always check if the data available for processing. }
    LSock := fSSLSocket;

    if (not PassThrough) and Assigned(LSock) and LSock.HasPendingAppData then
      Exit(True); // SSL Socket buffer has application data ready. Exiting.

    Result := inherited Readable(AMsec);

    if not Result then
      Exit
    else
    begin
      LSock := fSSLSocket;
      if (not PassThrough) and Assigned(LSock) then
        Result:=LSock.Readable in [sslDataAvailable, sslUnRecoverableError, sslEOF];
    end
  until Result;
end;

procedure TTaurusTLSIOHandlerSocket.SetPassThrough(const Value: Boolean);
begin
  if fPassThrough <> Value then
  begin
    if not Value then
    begin
      if BindingAllocated then
      begin
        OpenEncodedConnection;
      end;
    end
    else
    begin
      // FTP CCC/REIN keeps TCP open. Finish both halves of TLS shutdown
      // and release the session so the next upgrade starts with a fresh SSL.
      if (fSSLSocket <> nil) and (fSSLSocket.SSL <> nil) then
      begin
        fSSLSocket.ShutdownTLS(True);
        FreeAndNil(fSSLSocket);
      end;
      SetSocketTimeout(0);
 { TODO : To remove commented out legacy code }
(*
{$IFDEF WIN32_OR_WIN64}
      // begin bug fix
      if BindingAllocated and IndyCheckWindowsVersion(6) then
      begin
        // disables Vista+ SSL_Read and SSL_Write timeout fix
        Binding.SetSockOpt(Id_SOL_SOCKET, Id_SO_RCVTIMEO, 0);
        Binding.SetSockOpt(Id_SOL_SOCKET, Id_SO_SNDTIMEO, 0);
      end;
      // end bug fix
{$ENDIF}
*)
    end;
    fPassThrough := Value;
  end;
end;

function TTaurusTLSIOHandlerSocket.RecvEnc(var VBuffer: TIdBytes): Integer;
begin
  if fSSLSocket = nil then
    raise EIdClosedSocket.Create(RSStatusDisconnected);
  Result := fSSLSocket.Recv(VBuffer);
end;

procedure TTaurusTLSIOHandlerSocket.SecurityLevelCB(const AsslSocket: PSSL;
  ACtx: PSSL_CTX; const op, bits: TIdC_INT; const ACipherNid: TIdC_INT;
  out VAccepted: Boolean);
begin
  VAccepted := False;
  if Assigned(fOnSecurityLevel) then
  begin
    fOnSecurityLevel(Self, AsslSocket, ACtx, op, bits, ACipherNid,
      AnsiStringToString(OBJ_nid2ln(ACipherNid)), VAccepted);
  end;
end;

function TTaurusTLSIOHandlerSocket.SendEnc(const ABuffer: TIdBytes;
  const AOffset, ALength: Integer): Integer;
begin
  if fSSLSocket = nil then
    raise EIdClosedSocket.Create(RSStatusDisconnected);
  // This can not be altered because it inherits from Indy.
  Result := fSSLSocket.Send(ABuffer, AOffset, ALength); //PALOFF
end;

function TTaurusTLSIOHandlerSocket.TryAutoLoad: boolean;
var
  {$IFDEF DCC}[unsafe]{$ENDIF}
  LLoader: IOpenSSLLoader;
begin
  LLoader := GetOpenSSLLoader;
  if LLoader.IsLoaded then
    Result := True
  else if fAutoLoad then
    Result := LLoader.Load
  else
    Result := False;
end;

procedure TTaurusTLSIOHandlerSocket.AfterAccept;
begin
  try
    inherited AfterAccept;
    // RLebeau: initialize TaurusTLS after accepting a client socket...
    Init;
    StartSSL;
  except
    Close;
    raise;
  end;
end;

procedure TTaurusTLSIOHandlerSocket.Init;
var
  LContext: TTaurusTLSContext; // PALOFF MEMO8-Created and freed objects
begin
  if fInitializing then
    raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
  fInitializing := True;
  try
    if Assigned(fSSLContext) then
    begin
      if not GetOpenSSLLoader.IsLoaded then
        raise ETaurusTLSLibraryNotLoaded.Create;
      if fSSLContext.Context = nil then
        raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
      Exit;
    end;
    if not TryAutoLoad then
    begin
      if AutoLoad then
        raise ETaurusTLSCouldNotLoadSSLLibrary.Create(RSOSSLCouldNotLoadSSLLibrary);
      raise ETaurusTLSLibraryNotLoaded.Create;
    end;
    // Publish only after the native context and all custom loading succeed.
    LContext := TTaurusTLSContext.Create;
    try
      LContext.Parent := Self;
      LContext.PublicKey := ClientCert.PublicKey;
      LContext.PrivateKey := ClientCert.PrivateKey;
      LContext.RootPublicKey := ClientCert.RootKey;
      LContext.DHParamsFile := ClientCert.DHParamsFile;
      LContext.VerifyDepth := SSLOptions.VerifyDepth;
      LContext.VerifyMode := SSLOptions.VerifyMode;
      LContext.VerifyHostname := SSLOptions.VerifyHostname;
      LContext.UseBidirectionalShutdown := SSLOptions.UseBidirectionalShutdown;
      // LContext.fVerifyFile := SSLOptions.fVerifyFile;
      LContext.UseSystemRootCACertificateStore :=
        SSLOptions.UseSystemRootCACertificateStore;
      LContext.VerifyDirs := SSLOptions.VerifyDirs;
      LContext.CipherList := SSLOptions.CipherList;
      LContext.CipherSuites := SSLOptions.CipherSuites;
      LContext.CipherServerPreference := SSLOptions.CipherServerPreference;
      LContext.VerifyOn := Assigned(fOnVerifyCallback);
      LContext.StatusInfoOn := Assigned(FOnStatusInfo);
      LContext.SecurityLevelCBOn := Assigned(fOnSecurityLevel);
      LContext.MessageCBOn := Assigned(FOnDebugMessage);
  
      // LContext.PasswordRoutineOn := Assigned(fOnGetPassword);
      LContext.MinTLSVersion := SSLOptions.MinTLSVersion;
      LContext.Mode := SSLOptions.Mode;
      LContext.SecurityLevel := SSLOptions.SecurityLevel;
      LContext.OnContextLoaderCustom:=self.OnContextLoaderCustom;
      LContext.InitContext(sslCtxClient);
      fSSLContext := LContext;
      LContext := nil;
    finally
      LContext.Free;
    end;
  finally
    fInitializing := False;
  end;
end;

procedure TTaurusTLSIOHandlerSocket.DoOnDebugMessage(const AWrite: Boolean;
  AVersion: TTaurusMsgCBVer; AContentType: TIdC_INT; const buf: TIdBytes;
  SSL: PSSL);
begin
  if Assigned(FOnDebugMessage) then
  begin
    FOnDebugMessage(Self, AWrite, AVersion, AContentType, buf, SSL);
  end;
end;
// }


procedure TTaurusTLSIOHandlerSocket.SetSocketTimeout(ATimeout: Integer);
{$IFDEF USE_VCL_POSIX}
var
  LTv: timeval;
{$ENDIF}
{$IFDEF USE_FPC_POSIX}
var
  LTv: UnixType.TTimeVal;
{$ENDIF}

begin
  if not BindingAllocated then
    Exit;

  if ATimeout <= 0 then
  begin
    ATimeout := 30000;  // 30 seconds
  end;
  // reuse existing code for Windows
{$IFDEF WIN32_OR_WIN64}
  // begin bug fix
  if IndyCheckWindowsVersion(6) then
  begin
    // Note: Fix needed to allow SSL_Read and SSL_Write to timeout under
    // Vista+ when connection is dropped
    Binding.SetSockOpt(Id_SOL_SOCKET, Id_SO_RCVTIMEO, ATimeout);
    Binding.SetSockOpt(Id_SOL_SOCKET, Id_SO_SNDTIMEO, ATimeout);
  end;
  // end bug fix
{$ENDIF}
{$IFDEF USE_VCL_POSIX}
  // TIdSocketHandle and GStack support the only integer parameter.
  // Use direct POSIX setsockopt routine calls instead.
  LTv.tv_sec := ATimeout div 1000;
  LTv.tv_usec := (ATimeout mod 1000) * 1000;
  if setsockopt(Binding.Handle, SOL_SOCKET, SO_RCVTIMEO, LTv, SizeOf(LTv)) >= 0 then
    setsockopt(Binding.Handle, SOL_SOCKET, SO_SNDTIMEO, LTv, SizeOf(LTv));
{$ENDIF}
{$IFDEF USE_FPC_POSIX}
  // TIdSocketHandle and GStack support the only integer parameter.
  // Use direct POSIX setsockopt routine calls instead.
  LTv.tv_sec := ATimeout div 1000;
  LTv.tv_usec := (ATimeout mod 1000) * 1000;
  if fpsetsockopt(Binding.Handle, SOL_SOCKET, SO_RCVTIMEO, @LTv, SizeOf(LTv)) >= 0 then
    fpsetsockopt(Binding.Handle, SOL_SOCKET, SO_SNDTIMEO, @LTv, SizeOf(LTv));
{$ENDIF}
end;

procedure TTaurusTLSIOHandlerSocket.OpenEncodedConnection;
var
(*
{$IFDEF WIN32_OR_WIN64}
  LTimeout: Integer;
{$ENDIF}
*)
  LMode: TTaurusTLSSSLMode;
  LURI: TIdURI;  //PALOFF - Created and freed objects
begin
  // Once TLS is requested, neither callbacks nor error recovery may use plaintext.
  fPassThrough := False;
  try
    // Readahead from the plaintext protocol must never become trusted TLS input.
    if not InputBufferIsEmpty then
      raise ETaurusTLSError.Create(RSOSSLUnreadPlaintext);
    if not GetOpenSSLLoader.IsLoaded then
      raise ETaurusTLSLibraryNotLoaded.Create;
    if not Assigned(fSSLContext) then
      raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
    if fSSLContext.Context = nil then
      raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
    Assert(Binding <> nil);
    if not Assigned(fSSLSocket) then
      fSSLSocket := TTaurusTLSSocket.Create(Self);
    fSSLSocket.VerifyHostname := fSSLContext.VerifyHostname;
    Assert(fSSLSocket.SSLContext = nil);
    fSSLSocket.SSLContext := fSSLContext;
    SetSocketTimeout(FReadTimeOut);
    // RLebeau 7/2/2015: do not rely on IsPeer to decide whether to call Connect()
    // or Accept(). SSLContext.Mode controls whether a client or server method is
    // used to handle the connection, so that same value should be used here as well.
    // A user encountered a scenario where he needed to connect a TIdTCPClient to a
    // TCP server on a hardware device, but run the client's SSLIOHandler as an SSL
    // server because the device was initiating the SSL handshake as an SSL client.
    // IsPeer was not designed to handle that scenario.  Setting IsPeer to True
    // allowed Accept() to be called here, but at the cost of causing memory leaks
    // in TTaurusTLSIOHandlerSocket.Destroy() and TTaurusTLSIOHandlerSocket.Close()
    // in client components!  IsPeer is intended to be set to True only in server
    // components...
    LMode := fSSLContext.Mode;
    if not(LMode in [sslmClient, sslmServer]) then
    begin
      // Mode must be sslmBoth (or else TTaurusTLSContext.GetSSLMethod() would have
      // raised an exception), so just fall back to previous behavior for now,
      // until we can figure out a better way to handle this scenario...
      if IsPeer then
      begin
        LMode := sslmServer;
      end
      else
      begin
        LMode := sslmClient;
      end;
    end;
    if LMode = sslmClient then
    begin
      if FDataChannelHost <> '' then
        fHostname := FDataChannelHost;
      if fHostname = '' then
      begin
        if URIToCheck <> '' then
        begin
          LURI := TIdURI.Create(URIToCheck);
          try
            fHostname := LURI.Host;
          finally
            LURI.Free;
          end;
        end;
  
        if fHostname = '' then
          fHostname := Host;
      end;
      fSSLSocket.HostName := fHostName;
      fSSLSocket.Connect(Binding.Handle);
    end
    else
    begin
      fSSLSocket.HostName := '';
      fSSLSocket.Accept(Binding.Handle);
    end;
    if Assigned(FOnSSLNegotiated) then
    begin
      FOnSSLNegotiated(Self);
    end;
    fPassThrough := False;
  except
    // Indy normally preserves unread input after Close. Discard it at this
    // security boundary and keep the original negotiation/callback exception.
    InputBuffer.Clear;
    try
      Close;
    except
      // Native cleanup callbacks may raise. Still release the Indy transport,
      // preserving the original exception that caused the upgrade to fail.
      try
        inherited Close;
      except  // PALOFF WARN34-Empty except-block
      end;
    end;
    raise;
  end;
end;

// TODO: add an AOwner parameter
function TTaurusTLSIOHandlerSocket.Clone: TIdSSLIOHandlerSocketBase;
var
  LIO: TTaurusTLSIOHandlerSocket; //PALOFF - Unbalanced Create/Free,  Created and freed objects
begin
  LIO := TTaurusTLSIOHandlerSocket.Create(nil);
  try
    LIO.AutoLoad := AutoLoad;
    LIO.FDataChannelHost := fHostname;
    LIO.SSLOptions.Assign(SSLOptions);
    LIO.OnStatusInfo := FOnStatusInfo;
    LIO.OnDebugMessage := FOnDebugMessage;
    LIO.OnGetPassword := fOnGetPassword;
    LIO.OnSSLNegotiated := OnSSLNegotiated;
    // Use the control connection's TLS identity for the data endpoint.
    LIO.ClientCert.RootKey := ClientCert.RootKey;
    LIO.OnContextLoaderCustom := OnContextLoaderCustom;
    LIO.OnVerifyCallback := OnVerifyCallback;
    LIO.OnVerifyError := OnVerifyError;
    LIO.fSSLSocket := TTaurusTLSSocket.Create(Self);
  except
    LIO.Free;
    raise;
  end;
  Result := LIO;
end;

function TTaurusTLSIOHandlerSocket.CheckForError(ALastResult: Integer): Integer;
// var
// err: Integer;
begin
  if PassThrough then
  begin
    Result := inherited CheckForError(ALastResult);
  end
  else
  begin
    Result := fSSLSocket.GetSSLError(ALastResult);
    if Result = SSL_ERROR_NONE then
    begin
      Result := 0;
      Exit;
    end;
    if Result = SSL_ERROR_SYSCALL then
    begin
      Result := inherited CheckForError(Integer(Id_SOCKET_ERROR));
      Exit;
    end;
    ETaurusTLSAPISSLError.RaiseExceptionCode(Result, ALastResult);
  end;
end;

procedure TTaurusTLSIOHandlerSocket.RaiseError(AError: Integer);
begin
  if PassThrough or (AError = Id_WSAESHUTDOWN) or (AError = Id_WSAECONNABORTED)
    or (AError = Id_WSAECONNRESET) then
  begin
    inherited RaiseError(AError);
  end
  else
  begin
    ETaurusTLSAPISSLError.RaiseException(fSSLSocket.SSL, AError);
  end;
end;

{ ITaurusTLSCallbackHelper }

function TTaurusTLSIOHandlerSocket.GetPassword(const AIsWrite: Boolean;
  out VOk: Boolean): string;
begin
  Result := '';
  VOk := False;
  if Assigned(fOnGetPassword) then
  begin
    fOnGetPassword(Self, Result, AIsWrite, VOk);
  end;
end;

procedure TTaurusTLSIOHandlerSocket.StatusInfo(const AsslSocket: PSSL;
  AWhere, Aret: TIdC_INT);
{$IFNDEF USE_INLINE_VAR}
var
  LType, LMsg: string;
begin
{$ELSE}
begin
{$ENDIF}
  if Assigned(FOnStatusInfo) then
  begin
{$IFDEF USE_INLINE_VAR}
    var
      LType, LMsg: string;
{$ENDIF}
    GetStateVars(AsslSocket, AWhere, Aret, LType, LMsg);
    FOnStatusInfo(Self, AsslSocket, AWhere, Aret, LType, LMsg);
  end;
end;

procedure TTaurusTLSIOHandlerSocket.VerifyCallback(const APreverify_ok
  : TIdC_INT; ACertificate: TTaurusTLSX509; const ADepth: Integer;
  const AError: TIdC_LONG; const AMsg, ADescr: String; var VContinue: Boolean);
begin
  if Assigned(fOnVerifyCallback) then
  begin
    fOnVerifyCallback(Self, APreverify_ok, ACertificate, ADepth, AError, AMsg,
      ADescr, VContinue);
  end;
end;

function TTaurusTLSIOHandlerSocket.VerifyError(ACertificate: TTaurusTLSX509;
  const AError: TIdC_LONG): Boolean;
begin
  Result := False;
  if Assigned(fOnVerifyError) then
  begin
    fOnVerifyError(Self, ACertificate, AError,
      AnsiStringToString(X509_verify_cert_error_string(AError)),
      CertErrorToLongDescr(AError), Result);
  end;
end;

function TTaurusTLSIOHandlerSocket.GetIOHandlerSelf: TTaurusTLSIOHandlerSocket;
begin
  Result := Self;
end;

{ TTaurusTLSContext }

constructor TTaurusTLSContext.Create;
begin
  inherited Create;
  fVerifyMode := [];
  fMode := sslmUnassigned;
  fSessionId := 1;
  fUseSystemRootCACertificateStore := True;
  OnContextLoaderCustom:=nil;
end;

destructor TTaurusTLSContext.Destroy;
begin
  DestroyContext;
  inherited Destroy;
end;

{$IFDEF USE_WINDOWS_CERT_STORE}

const
  wincryptdll = 'crypt32.dll'; //FI:O803 - constant declared but never used
  RootStore = 'ROOT';
  CAStore = 'CA';

type
  HCERTSTORE = THandle;
{$IFDEF WIN64}
  HCRYPTPROV_LEGACY = PIdC_UINT64;
{$ELSE}
  HCRYPTPROV_LEGACY = PIdC_UINT32;
{$ENDIF}
  PCERT_INFO = Pointer; { don't need to know this structure }
  PCCERT_CONTEXT = ^CERT_CONTEXT;

  CERT_CONTEXT = record
    dwCertEncodingType: DWORD;
    pbCertEncoded: PByte;
    cbCertEncoded: DWORD;
    CertInfo: PCERT_INFO;
    certstore: HCERTSTORE;
  end;

{$IFDEF STRING_IS_ANSI}
{$EXTERNALSYM CertOpenSystemStoreA}

function CertOpenSystemStoreA(hProv: HCRYPTPROV_LEGACY;
  szSubsystemProtocol: PIdAnsiChar): HCERTSTORE; stdcall; external wincryptdll;
{$ELSE}
{$EXTERNALSYM CertOpenSystemStoreW}
function CertOpenSystemStoreW(hProv: HCRYPTPROV_LEGACY;
  szSubsystemProtocol: PCHar): HCERTSTORE; stdcall; external wincryptdll;
{$ENDIF}
{$EXTERNALSYM CertCloseStore}
function CertCloseStore(certstore: HCERTSTORE; dwFlags: DWORD): Boolean;
  stdcall; external wincryptdll;

{$EXTERNALSYM CertEnumCertificatesInStore}
function CertEnumCertificatesInStore(certstore: HCERTSTORE;
  pPrevCertContext: PCCERT_CONTEXT): PCCERT_CONTEXT; stdcall;
  external wincryptdll;

{ Copy Windows CA Certs to out cert store }

const
  SystemStores: array of string = [RootStore, CAStore];

procedure TTaurusTLSContext.LoadWindowsCertStore;
var
  LWinCertStore: HCERTSTORE;
  LX509Cert: PX509;
  Lcert_context: PCCERT_CONTEXT;
  LError: Integer;
  LSSLCertStore: PX509_STORE;
  i: Integer;
begin
  Lcert_context := nil;
  for i := Low(SystemStores) to High(SystemStores) do
  begin
{$IFDEF STRING_IS_ANSI}
    LWinCertStore := CertOpenSystemStoreA(nil, PIdAnsiChar(SystemStores[i]));
{$ELSE}
    LWinCertStore := CertOpenSystemStoreW(nil, PCHar(SystemStores[i]));
{$ENDIF}
    if LWinCertStore = 0 then
      Exit;

    LSSLCertStore := SSL_CTX_get_cert_store(fContext);
    try
      Lcert_context := CertEnumCertificatesInStore(LWinCertStore,
        Lcert_context);
      while Lcert_context <> nil do
      begin
        {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
        LX509Cert := d2i_X509(nil, @Lcert_context^.pbCertEncoded,
          Lcert_context^.cbCertEncoded);
        {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
        if LX509Cert <> nil then
        begin
          LError := X509_STORE_add_cert(LSSLCertStore, LX509Cert);
          // Ignore if cert already in store
          if (LError = 0) and
            (ERR_GET_REASON(ERR_get_error) <> X509_R_CERT_ALREADY_IN_HASH_TABLE)
          then
          begin
            ETaurusTLSCertNotAddedToStore.RaiseExceptionCode(LError,
              ROSCertificateNotAddedToStore);
          end;
          X509_free(LX509Cert);
        end;
        Lcert_context := CertEnumCertificatesInStore(LWinCertStore,
          Lcert_context);
      end;
    finally
      if not CertCloseStore(LWinCertStore, 0) then
      begin
        RaiseLastOSError;
      end;
    end;
  end;
end;
{$ENDIF}

procedure TTaurusTLSContext.DestroyContext;
begin
  if fContext <> nil then
  begin
    SSL_CTX_free(fContext);
    fContext := nil;
  end;
end;

procedure TTaurusTLSContext.InitContext(CtxMode: TTaurusTLSCtxMode);
const
  SSLProtoVersion: array [TTaurusTLSSSLVersion] of TIdC_LONG = (0, 0,
    SSL3_VERSION, { SSLv3 }
    TLS1_VERSION, { TLSv1 }
    TLS1_1_VERSION, { TLSv1_1 }
    TLS1_2_VERSION, { TLSv1_2 }
    TLS1_3_VERSION); { TLSv1_3 }

var
  LError: TIdC_INT;
  // pCAname: PSTACK_X509_NAME;
{$IFDEF USE_MARSHALLED_PTRS}
  M: TMarshaller;
{$ENDIF}
  LRes: Boolean;
  LRetCode : TIdC_INT;
  LFunc:  SSL_verify_cb;
  LSkipDefaultLoader: Boolean;
begin
  // The application owns loading and must prevent Unload while contexts live.
  if not GetOpenSSLLoader.IsLoaded then
    raise ETaurusTLSLoaderError.Create(RSOSSLContextNotReady);
  // Destroy the context first
  DestroyContext;
  if fMode = sslmUnassigned then
  begin
    if CtxMode = sslCtxServer then
    begin
      fMode := sslmServer;
    end
    else
    begin
      fMode := sslmClient;
    end
  end;

  // create new SSL context
  fContext := SSL_CTX_new_ex(nil, nil, GetSSLMethod);
  if fContext = nil then
  begin
    ETaurusTLSCreatingContextError.RaiseWithMessage(RSSSLCreatingContextError);
  end;

  // set SSL Versions we will use
  if HasTLS_method then
  begin
    if SSL_CTX_set_min_proto_version(fContext,
      SSLProtoVersion[fMinTLSVersion]) = 0 then
    begin
      ETaurusTLSSettingMinProtocolError.RaiseWithMessage
        (RSOSSLMinProtocolError);
    end;
    // Maximum version is always TLS 1.3.
    if SSL_CTX_set_max_proto_version(fContext, TLS1_3_VERSION) = 0 then
    begin
      ETaurusTLSSettingMaxProtocolError.RaiseWithMessage
        (RSOSSLMaxProtocolError);
    end;
  end;
  SSL_CTX_set_mode(fContext, SSL_MODE_AUTO_RETRY);  //PALOFF - Functions called as procedures

  // set security level before loading certificates.
  SSL_CTX_set_security_level(fContext, FSecurityLevel);
  if SecurityLevelCBOn then
  begin
    SSL_CTX_set_security_callback(fContext, g_SecurityLevelCallback);
    {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
    SSL_CTX_set0_security_ex_data(fContext, Self);
    {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
  end;

  // assign a password lookup routine
  // if PasswordRoutineOn then begin
  SSL_CTX_set_default_passwd_cb(fContext, g_PasswordCallback);
  {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
  SSL_CTX_set_default_passwd_cb_userdata(fContext, Self);
  {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
  // end;

  // allow custom loader
  LSkipDefaultLoader:=false;
  if assigned(fOnContextLoaderCustom) then
    fOnContextLoaderCustom(Parent, Self, LSkipDefaultLoader);
  // allow skip default loader and SSL_CTX_set_session_id_context
  if not LSkipDefaultLoader then
  begin
    if fUseSystemRootCACertificateStore then
    begin
{$IFDEF USE_WINDOWS_CERT_STORE}
      LoadWindowsCertStore;
{$ELSE}
      if SSL_CTX_set_default_verify_paths(fContext) = 0  then
      begin
         raise ETaurusTLSSetDefaultVerifyPathsError.Create(RSOSSLCTXSetDefaultVerifyPathFailed);
      end;
{$ENDIF}
    end;
    // load key and certificate files
    if (RootPublicKey <> '') or (VerifyDirs <> '') then
    begin { Do not Localize }
      if TaurusTLS_SSL_CTX_load_verify_locations(fContext, RootPublicKey,
        VerifyDirs) <= 0 then
      begin
        ETaurusTLSLoadingRootCertError.RaiseWithMessage
          (RSSSLLoadingRootCertError);
      end;
    end;

    if PublicKey <> '' then
    begin { Do not Localize }

      if PosInStrArray(ExtractFileExt(PublicKey), ['.p12', '.pfx'], False) <> -1
      then
      begin
        LRes := TaurusTLS_SSL_CTX_use_certificate_file_PKCS12(fContext, PublicKey) > 0;
      end
      else
      begin
        // OpenSSL 1.0.2 has a new function, SSL_CTX_use_certificate_chain_file
        // that handles a chain of certificates in a PEM file.  That is prefered.
{$IFNDEF OPENSSL_STATIC_LINK_MODEL}
        LRes := TaurusTLS_SSL_CTX_use_certificate_chain_file(fContext, PublicKey) > 0;
{$ELSE}
        LRes := TaurusTLS_SSL_CTX_use_certificate_chain_file(fContext, PublicKey) > 0;
{$ENDIF}
      end;
      if not LRes then
      begin
        ETaurusTLSLoadingCertError.RaiseWithMessage(RSSSLLoadingCertError);
      end;
    end;

    if PrivateKey <> '' then
    begin { Do not Localize }
      if PosInStrArray(ExtractFileExt(PrivateKey), ['.p12', '.pfx'], False) <> -1
      then
      begin
        LRes := TaurusTLS_SSL_CTX_use_PrivateKey_file_PKCS12(fContext, PrivateKey) > 0;
      end
      else
      begin
        LRes := TaurusTLS_SSL_CTX_use_PrivateKey_file(fContext, PrivateKey,
          SSL_FILETYPE_PEM) > 0;
      end;
      if LRes then
      begin
        LRes := SSL_CTX_check_private_key(fContext) > 0;
      end;
      if not LRes then
      begin
        ETaurusTLSLoadingKeyError.RaiseWithMessage(RSSSLLoadingKeyError);
      end;
    end;
    if DHParamsFile <> '' then
    begin { Do not Localize }
      if TaurusTLS_SSL_CTX_use_DHparams_file(fContext, fsDHParamsFile,
        SSL_FILETYPE_PEM) <= 0 then
      begin
        ETaurusTLSLoadingDHParamsError.RaiseWithMessage
          (RSSSLLoadingDHParamsError);
      end;
    end;
  end;

  if StatusInfoOn then
  begin
    SSL_CTX_set_info_callback(fContext, g_InfoCallback);
  end;

  if MessageCBOn then
  begin
    SSL_CTX_set_msg_callback(fContext, g_MsgCallback);
    {$IFDEF DCC}{$WARN UNSAFE_CAST OFF}{$ENDIF}
    SSL_CTX_set_msg_callback_arg(fContext, Self);
    {$IFDEF DCC}{$WARN UNSAFE_CAST DEFAULT}{$ENDIF}
  end;
  // if_SSL_CTX_set_tmp_rsa_callback(hSSLContext, @RSACallback);
  if fCipherList <> '' then
  begin { Do not Localize }
    LError := SSL_CTX_set_cipher_list(fContext,
{$IFDEF USE_MARSHALLED_PTRS}
      M.AsAnsi(fCipherList).ToPointer
{$ELSE}
      PAnsiChar(
{$IFDEF STRING_IS_ANSI}
      fCipherList
{$ELSE}
      AnsiString(fCipherList) // explicit cast to Ansi   //PALOFF - Possible bad typecast [fCipherList : UnicodeString cast to PAnsiChar]
{$ENDIF}
      )
{$ENDIF}
      );
  end
  else
  begin
    // RLebeau: don't override TaurusTLS's default.  As TaurusTLS evolves, the
    // SSL_DEFAULT_CIPHER_LIST constant defined in the C/C++ SDK may change,
    // while Indy's define of it might take some time to catch up.  We don't
    // want users using an older default with newer DLLs...
    (*
      error := SSL_CTX_set_cipher_list(fContext,
      {$IFDEF USE_MARSHALLED_PTRS}
      M.AsAnsi(SSL_DEFAULT_CIPHER_LIST).ToPointer
      {$ELSE}
      SSL_DEFAULT_CIPHER_LIST
      {$ENDIF}
      );
    *)
    LError := 1;
  end;
  if LError <= 0 then
  begin
    ETaurusTLSSettingCipherError.RaiseWithMessage(RSSSLSettingCipherError);
  end;
  if fCipherSuites <> '' then
  begin { Do not Localize }
    LError := SSL_CTX_set_ciphersuites(fContext,
{$IFDEF USE_MARSHALLED_PTRS}
      M.AsAnsi(fCipherSuites).ToPointer
{$ELSE}
      PAnsiChar(
{$IFDEF STRING_IS_ANSI}
      fCipherSuites
{$ELSE}
      AnsiString(fCipherSuites) // explicit cast to Ansi   //PALOFF - Possible bad typecast [fCipherSuites : UnicodeString cast to PAnsiChar]
{$ENDIF}
      )
{$ENDIF}
      );
    if LError <= 0 then
    begin
      ETaurusTLSSettingCipherSuitesError.RaiseWithMessage(RSSSLSettingCipherSuitesError);
    end;
  end;
  if fCipherServerPreference then
  begin
    SSL_CTX_set_options(fContext, SSL_OP_CIPHER_SERVER_PREFERENCE);  //PALOFF - Functions called as procedures
  end;
  if fVerifyMode <> [] then
  begin
    // SSL_CTX_set_default_verify_paths(fContext);
    if VerifyOn then
    begin
      LFunc := g_VerifyCallback;
    end
    else
    begin
      LFunc := nil;
    end;

    SSL_CTX_set_verify(fContext,
      TranslateInternalVerifyToSSL(fVerifyMode), LFunc);
    SSL_CTX_set_verify_depth(fContext, fVerifyDepth);
  end;

  // allow skip default loader and SSL_CTX_set_session_id_context
  if not LSkipDefaultLoader then begin
    if CtxMode = sslCtxServer then
    begin
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
      LRetCode := SSL_CTX_set_session_id_context(fContext, PByte(@fSessionId),
        SizeOf(fSessionId));
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
      if LRetCode <= 0 then
      begin
         ETaurusTLSDataBindingError.RaiseExceptionCode( ERR_get_error, LRetCode);
      end;
    end;
    // CA list
    if RootPublicKey <> '' then
    begin { Do not Localize }
      SSL_CTX_set_client_CA_list(fContext,
        TaurusTLS_SSL_load_client_CA_file(RootPublicKey));
    end
  end;

  // TODO: provide an event so users can apply their own settings as needed...
end;

procedure TTaurusTLSContext.SetSecurityLevel(const AValue
  : TTaurusTLSSecurityLevel);
begin
  FSecurityLevel := AValue;
end;

function TTaurusTLSContext.GetVerifyMode: TTaurusTLSVerifyModeSet;
begin
  Result := fVerifyMode;
end;
{
  function TTaurusTLSContext.LoadVerifyLocations(FileName: String; Dirs: String): Boolean;
  begin
  Result := False;

  if (Dirs <> '') or (FileName <> '') then begin
  if TaurusTLS_SSL_CTX_load_verify_locations(fContext, FileName, Dirs) <= 0 then begin
  raise EIdOSSLCouldNotLoadSSLLibrary.Create(RSOSSLCouldNotLoadSSLLibrary);
  end;
  end;

  Result := True;
  end;
}

{$IFNDEF OPENSSL_STATIC_LINK_MODEL}

function SelectTLS1Method(const AMode: TTaurusTLSSSLMode): PSSL_METHOD;
{$IFDEF USE_INLINE} inline; {$ENDIF}
begin
  Result := nil;
  case AMode of
    sslmServer:
      begin
        if Assigned(TLSv1_server_method) then
        begin
          Result := TLSv1_server_method();
        end;
      end;
    sslmClient:
      begin
        if Assigned(TLSv1_client_method) then
        begin
          Result := TLSv1_client_method();
        end;
      end;
  else
    if Assigned(TLSv1_method) then
    begin
      Result := TLSv1_method();
    end;
  end;
end;
{$ENDIF}

function TTaurusTLSContext.GetSSLMethod: PSSL_METHOD;
begin
  Result := nil;
  if fMode = sslmUnassigned then
  begin
    raise ETaurusTLSModeNotSet.Create(RSOSSLModeNotSet);
  end;
  { We are running with OpenSSL 1.1.1 or later. OpenSSL will negotiate the best
    available SSL/TLS version and there is not much that we can do to influence this.
    Hence, we ignore fMethod.

    Quoting from the OpenSSL man page:

    TLS_method(), TLS_server_method(), TLS_client_method()

    These are the general-purpose version-flexible SSL/TLS methods. The actual
    protocol version used will be negotiated to the highest version mutually
    supported by the client and the server. The supported protocols are SSLv3,
    TLSv1, TLSv1.1, TLSv1.2 and TLSv1.3. Applications should use these methods,
    and avoid the version-specific methods described below [e.g. SSLv2_method),
    which are deprecated.
  }
  case fMode of
    sslmClient:
      Result := TLS_client_method();

    sslmServer:
      Result := TLS_server_method();

    sslmBoth, sslmUnassigned:
      Result := TLS_Method();
  end;
end;

/// ///////////////////////////////////////////////////////////

function TTaurusTLSContext.Clone: TTaurusTLSContext;
begin
  Result := TTaurusTLSContext.Create;
  Result.StatusInfoOn := StatusInfoOn;
  // property PasswordRoutineOn: Boolean read fPasswordRoutineOn write fPasswordRoutineOn;
  Result.VerifyOn := VerifyOn;
  Result.MinTLSVersion := MinTLSVersion;
  Result.Mode := Mode;
  Result.RootPublicKey := RootPublicKey;
  Result.SecurityLevel := SecurityLevel;
  Result.PublicKey := PublicKey;
  Result.PrivateKey := PrivateKey;
  Result.VerifyMode := VerifyMode;
  Result.VerifyDepth := VerifyDepth;
  Result.VerifyHostname := VerifyHostname;
end;


/// ////////////////////////////////////////////////////////////
// TTaurusTLSCipher
/// ////////////////////////////////////////////////////////////
constructor TTaurusTLSCipher.Create(AOwner: TTaurusTLSSocket);
begin
  inherited Create;
  fSSLSocket := AOwner;
  fSSLCipher := nil;
end;

destructor TTaurusTLSCipher.Destroy;
begin
  inherited Destroy;
end;

function TTaurusTLSCipher.GetDescription;
var
  buf: array [0 .. 1024] of TIdAnsiChar;
  LSSL_Cipher : PSSL_CIPHER;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    {$IFDEF DCC}{$WARN UNSAFE_CODE OFF}{$ENDIF}
    Result := AnsiStringToString(SSL_CIPHER_description(LSSL_Cipher, @buf[0],
      SizeOf(buf) - 1));
    {$IFDEF DCC}{$WARN UNSAFE_CODE DEFAULT}{$ENDIF}
  end;
end;

function TTaurusTLSCipher.GetKeyExchangeMethod: String;
var
   LSSL_Cipher : PSSL_CIPHER;
   LNid : TIdC_INT;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    LNid := SSL_CIPHER_get_kx_nid(LSSL_Cipher);
    if LNid <> NID_undef  then
    begin
      Result :=  AnsiStringToString(OBJ_nid2ln(LNid));
    end;
  end;
end;

function TTaurusTLSCipher.GetMACDigest: String;
var
   LSSL_Cipher : PSSL_CIPHER;
   LNid : TIdC_INT;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    LNid :=  SSL_CIPHER_get_digest_nid(LSSL_Cipher);
    if LNid <> NID_undef  then
    begin
       Result :=  AnsiStringToString(OBJ_nid2ln(LNid));
    end;
  end;

end;

function TTaurusTLSCipher.GetName: String;
var
   LSSL_Cipher : PSSL_CIPHER;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
     Result := AnsiStringToString(SSL_CIPHER_get_name(LSSL_Cipher));
  end;
end;

function TTaurusTLSCipher.GetStandardName: String;
var
   LSSL_Cipher : PSSL_CIPHER;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
     Result := AnsiStringToString(SSL_CIPHER_standard_name(LSSL_Cipher));
  end;
end;

function TTaurusTLSCipher.GetCipher: PSSL_CIPHER;
begin
  if not Assigned(fSSLCipher) then
  begin
    fSSLCipher := SSL_get_current_cipher(fSSLSocket.SSL);
  end;
  Result := fSSLCipher;
end;

function TTaurusTLSCipher.GetAEAD: Boolean;
var
   LSSL_Cipher : PSSL_CIPHER;
begin
  Result := False;
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    Result := SSL_CIPHER_is_aead(LSSL_Cipher) = 1;
  end;
end;

function TTaurusTLSCipher.GetAuthenticationMethod: String;
var
   LSSL_Cipher : PSSL_CIPHER;
   LNid :  TIdC_INT;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    LNid :=  SSL_CIPHER_get_auth_nid(LSSL_Cipher);
    if LNid <> NID_undef  then
    begin
      Result :=  AnsiStringToString(OBJ_nid2ln(LNid));
    end;
  end;
end;

function TTaurusTLSCipher.GetBits: TIdC_INT;
var
   LSSL_Cipher : PSSL_CIPHER;
begin
  Result := 0;
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    //Do things this way to avoid PAL warnings about Reuslt being undefined,
    //empty blocs, and functions called as procs.
    if SSL_CIPHER_get_bits(LSSL_Cipher, Result) = 0 then
    begin
      Result := 0;
    end;
  end;
end;

function TTaurusTLSCipher.GetVersion: String;
var
   LSSL_Cipher : PSSL_CIPHER;
begin
  Result := '';
  LSSL_Cipher := GetCipher;
  if Assigned(LSSL_Cipher) then
  begin
    Result := AnsiStringToString(SSL_CIPHER_get_version(LSSL_Cipher));
  end;
end;

{$I TaurusTLSSymbolDeprecatedOff.inc}

initialization

{$I TaurusTLSSymbolDeprecatedOff.inc}
RegisterSSL('TaurusTLS', 'TaurusTLS Developers', { do not localize }
  'Copyright ' + Char(169) + ' 2025'#10#13 + { do not localize }
  'TaurusTLS Developers. All rights reserved.', { do not localize }
  'OpenSSL 3.x and 4.x Delphi and C++Builder interface',
  { do not localize }
  'https://github.com/JPeterMugaas/TaurusTLS'#10#13 + { do not localize }
  'Original Authors - J. Peter Mugaas and Tony Whyman', { do not localize }
  TTaurusTLSIOHandlerSocket, TTaurusTLSServerIOHandler);
{$I TaurusTLSSymbolDeprecatedOn.inc}
TTaurusTLSIOHandlerSocket.RegisterIOHandler;

finalization

// TODO: TTaurusTLSIOHandlerSocket.UnregisterIOHandler;
try
  GetOpenSSLLoader.Unload;
except // PALOFF WARN34-Empty except-block
  // The loader attempts all cleanup stages before propagating an error.
  // Do not interrupt the remaining unit finalizers during application shutdown.
end;

end.

