# Client certificate verification — Detailed design

## Problem statement

Client certificate verification can accept or reject the same certificate depending on which option enables verification and which event handlers are assigned. Applications need consistent trust decisions across direct TLS, STARTTLS, and protected FTPS data connections. A caller that deliberately accepts one verification error also needs the remaining checks to run.

## Root cause

The previous client flow made decisions in two places. With peer verification enabled, OpenSSL could reject during the handshake. Assigning `OnVerifyCallback` could let a failed step continue because its `VContinue` parameter started as `True`. With hostname verification enabled, TaurusTLS could then make a second decision after the handshake. The `OnVerifyError` event received `VOk=True` as its initial decision. Turning hostname verification off skipped the post-handshake decision even when peer verification was enabled.

The post-handshake path relied on a single error reported by OpenSSL. If OpenSSL stopped checking at that error, accepting it afterward could allow the connection before the remaining checks had run. In a full handshake, the post-handshake decision also came after the point at which a configured client certificate could already have been sent.

## Selected approach

Configure verification per SSL connection before the client handshake. OpenSSL checks the certificate, and TaurusTLS applies one decision for each verification step. `OnVerifyCallback` can stop the handshake. If verification reports an error, the handshake stops unless `OnVerifyError` explicitly accepts that error. For the other approaches and their advantages and disadvantages, see the **Technical approach** section of the companion High-Level Design.

### Configuration matrix

Each of the last four columns describes one client configuration. **Hostname** means `VerifyHostname`. **Peer** means that `VerifyMode` includes `sslvrfPeer`. Read down a single column to see which checks run and how the events affect the outcome. The first row lists the required checks. The remaining rows show what happens during those checks.

This matrix describes a full handshake with the standard TaurusTLS setup. Other TLS errors can still stop the handshake. For resumed sessions, see **FTPS and session reuse**.

| Verification step | `OnVerifyCallback` | `OnVerifyError` | Hostname off, peer off | Hostname off, peer on | Hostname on, peer off | Hostname on, peer on |
| --- | --- | --- | --- | --- | --- | --- |
| Checks required | | | Neither chain nor identity | Chain | Chain and expected DNS name or IP | Chain and expected DNS name or IP |
| Passes | Unassigned or leaves `VContinue=True` | Skipped | Neither event runs | Continue | Continue | Continue |
| Passes or fails | Sets `VContinue=False` | Skipped | Neither event runs | Close and raise a certificate validation error | Close and raise a certificate validation error | Close and raise a certificate validation error |
| Fails | Unassigned or leaves `VContinue=True` | Unassigned | Neither event runs | Close and raise a certificate validation error | Close and raise a certificate validation error | Close and raise a certificate validation error |
| Fails | Unassigned or leaves `VContinue=True` | Leaves `VOk` unchanged or sets it to `False` | Neither event runs | Close and raise a certificate validation error | Close and raise a certificate validation error | Close and raise a certificate validation error |
| Fails | Unassigned or leaves `VContinue=True` | Sets `VOk=True` | Neither event runs | Accept this error and continue checking | Accept this error and continue checking | Accept this error and continue checking |
| Passes or fails | Raises an exception | Skipped | Neither event runs | Close and re-raise the original exception | Close and re-raise the original exception | Close and re-raise the original exception |
| Fails | Unassigned or leaves `VContinue=True` | Raises an exception | Neither event runs | Close and re-raise the original exception | Close and re-raise the original exception | Close and re-raise the original exception |

`OnVerifyCallback` receives `VContinue=True` for each step. `OnVerifyError` receives `VOk=False` for each reported error it handles. Accepting one error leaves later checks in force and makes the resulting session ineligible for reuse. With both options off, assigning the events alone does not enable verification.

A certificate validation error means the TLS attempt ends, the connection closes, and TaurusTLS raises `ETaurusTLSCertValidationError`. This applies whether `OnVerifyCallback` sets `VContinue=False` or `OnVerifyError` does not accept a reported certificate error. If either event raises an exception, the connection also closes and TaurusTLS re-raises that original exception after OpenSSL returns.

### Technical details

#### Ownership and callback target

The `TTaurusTLSIOHandlerSocket` owns and frees its `TTaurusTLSSocket`. The socket's existing `Parent` reference identifies the callback target. For direct TLS and STARTTLS it identifies the current IOHandler. For an FTPS data socket created by `Clone`, it identifies the control IOHandler and gives the socket access to the control session. The cloned data IOHandler still owns the socket.

**Release decision.** Use `Parent` to resolve the verification policy. A protected FTPS data transfer uses the control connection's certificate policy. Indy gives applications access to the clone through `OnDataChannelCreate` before negotiation, but configuring an independent data-channel certificate policy through that event is outside this release's contract.

Resolve the client verification callback target and the check for an assigned `OnVerifyCallback` before reusing a session through `Parent`. If verification is enabled and the required callback target cannot be resolved, reject negotiation.

**TaurusTLS 2.0.** Snapshot the verification configuration and share it with cloned sockets. Revisit callback and session-source references as part of that refactor.

#### STARTTLS transition and failure handling

1. `ConnectClient` initializes or validates the context before the plaintext connection phase. With passthrough enabled it leaves TLS negotiation for the upgrade.
2. On an allocated binding, `SetPassThrough(False)` enters `OpenEncodedConnection`. The method disables passthrough before entering TLS and refuses to negotiate if plaintext is still buffered. It resolves the current IOHandler through the socket's `Parent` and runs the client certificate decision using the already prepared context.
3. `OnSSLNegotiated` is reached only after the TLS negotiation succeeds. A certificate rejection propagates through the existing exception path, which clears the input buffer and closes the transport. The `hfComplete` guard prevents graceful shutdown on a failed handshake. An exception from the success event itself also closes the connection.

`StartTLSHostnameRejectionAndReconnect` exercises rejection and cleanup with `VerifyMode=[]` and `VerifyHostname=True`, then repeats a successful upgrade with the same handler. It runs with TLS 1.2 and TLS 1.3.

#### FTPS and session reuse

The clone preserves the control connection's expected TLS identity separately from the data endpoint's TCP address. Offer the control session only when it meets the existing reuse checks. A session accepted through a certificate exception is ineligible. If the session is ineligible or the server declines resumption, run a full handshake and apply the control handler's certificate policy again. A server that requires reuse may refuse the transfer in this case.

**Follow-up.** Test protected active and passive transfers against a server that requires reuse and a server that permits a full handshake. Confirm which handler receives verification callbacks and verify that a fresh handshake evaluates any certificate error again. Check repeated transfers and control-channel teardown ordering. A data socket recreated after close retains the stored control identity, but its existing construction path does not retain the clone's original control `Parent`. Verify that path separately before claiming support for reuse across reconnects. Keep `CCC` and `REIN` in the regression scope because their transition back to plaintext follows a separate path.

### Runtime changes

#### Socket verification and cleanup

| Element | Change and purpose |
| --- | --- |
| `g_PeerVerifyCallback` | Added a per-SSL OpenSSL callback. It retrieves the socket from SSL app data and calls the socket's verification method. It captures Pascal exceptions so the caller can receive them after the OpenSSL call returns. |
| `TTaurusTLSSocket.VerifyPeerCertificate` | Added the per-step decision. It wraps the current chain certificate for the event, calls `OnVerifyCallback` first, and stops verification if the event sets `VContinue=False`. For a failed step, it then calls `VerifyError` on the verification handler resolved through `Parent`. Returning success for an accepted error lets OpenSSL perform later checks. |
| `FRejectedVerifyError`, `FVerifyException` | Added state to distinguish policy rejection from application callback failure. `Connect` reports the former as `ETaurusTLSCertValidationError` and re-raises the latter after leaving OpenSSL. If the event rejects a successful step, that decision is recorded as an application verification error. |
| `TTaurusTLSSocket.Connect` | Installs the client callback, `SSL_VERIFY_PEER`, and the configured depth on the SSL object if either client verification option requires it. Sets the expected identity with `SSL_set1_host` when requested. Removes the old post-handshake acceptance decision based on one `SSL_get_verify_result` value. The result is still used to establish session eligibility. A verified connection also requires a peer certificate. |
| `hfComplete` in `FHandshakeFlags` and `TTaurusTLSSocket.Destroy` | Distinguish an established connection from a failed negotiation. Cleanup sends graceful TLS shutdown only for an established connection. `Accept` and `Connect` mark completion. |
| `g_MsgCallback` | Corrected the callback argument cast to `TTaurusTLSContext`. Context setup passes the context as that argument. The previous socket cast relied on matching field offsets. |
| Resource strings | Report a missing expected host, server certificate, or verification callback target. |

`VerifyError` passes `VOk=False` to `OnVerifyError` for every failing verification step. The handler may explicitly accept that error by setting `VOk=True`. Accepting an error lets OpenSSL continue checking and makes the session ineligible for reuse. `OnVerifyCallback` runs first and can stop verification before the error event runs. The server's existing client-certificate verification callback remains separate.

#### IOHandler, identity, and session records

| Element | Change and purpose |
| --- | --- |
| `TTaurusTLSIOHandlerSocket.OpenEncodedConnection` | Applies the prepared hostname setting before selecting the TLS client or server path. Client identity resolution uses the inherited FTPS identity, then the host from `URIToCheck`, then `Host`. Removed the transparent proxy address fallback so a tunneled connection can authenticate its TLS destination. |
| `Clone` and `FDataChannelHost` | Preserve the control connection's expected identity across data-handler close and reconnect. The clone copies verification options, the root-key path, custom context setup and verification events. Removed explicit disabling of hostname verification and clearing of `OnVerifyError`. |
| `FSessionHost` and `FHandshakeFlags` | Record the expected identity and handshake evidence for session reuse. The private set records completion, clean certificate verification, whether hostname checking ran, and whether an error was accepted. |
| `TTaurusTLSSocket.CanReuseSession` | Checks whether the connection can reuse the session. The current and recorded prepared ASCII identities must match exactly. The source handshake must be complete with no accepted verification exception. A verified destination also needs a clean source result, compatible hostname verification, and matching CA settings, depth and security level. For a verified destination, a destination inspection callback or either custom context loader disables reuse. |
| `SSL_set_session` | Replaces `SSL_copy_session_id` so the destination offers the control session while retaining its own SSL configuration. |

`Connect` prepares the same ASCII identity for certificate matching, DNS SNI, and the session reuse comparison. It rejects embedded NULs and identities that cannot be represented safely. Windows uses the existing Indy IDN conversion when available. Different prepared spellings, including equivalent IP spellings, require a full handshake. `FDataChannelHost` continues to carry the original expected host input.

CA settings are compared by configured values. Replacing a CA file in place does not change its path. The design currently relies on the original handshake's evidence for any reused session.

### Breaking changes and backward compatibility

Compare with the client behavior before the PR. Before the PR, `OnVerifyCallback` received `VContinue=True` as its initial value. `OnVerifyError` received `VOk=True` and ran only when `VerifyHostname=True` and the handshake reached the post-handshake check.

| Existing application behavior | Before the PR | Proposed result and migration impact |
| --- | --- | --- |
| Hostname and peer verification both disabled | The connection did not enforce either check. | Same policy. Assigning an event still does not enable checks. |
| Peer verification enabled, neither event assigned | OpenSSL rejected untrusted certificates during the handshake. | Untrusted certificates still reject. TaurusTLS can now report the rejection as `ETaurusTLSCertValidationError`. Review callers that catch only the former handshake exception. |
| Hostname verification enabled, peer verification disabled, no error decision | The handshake could finish and the recorded error was accepted by default. | Reject during the handshake. Configure the CA or server certificate your application trusts and use a matching DNS name or IP address, or explicitly accept a specific error. |
| Peer verification enabled, inspection callback lets a failing step proceed | The handshake could proceed. With hostname verification off, TaurusTLS made no further certificate decision after the handshake. With hostname verification on, the error event could reject the connection based on the reported error. | An inspection callback alone cannot accept an error. Move a deliberate, selective exception to the error event. |
| `OnVerifyError` leaves `VOk` unchanged or sets it to `False` only for selected errors | Where the event ran, other reported errors inherited acceptance. | Unchanged `VOk` means rejection. Review handlers that relied on the old accepting default. |
| Error handler explicitly accepts selected errors | Could accept a reported error after negotiation, if the handshake reached the event. | Can explicitly accept those errors during negotiation, including when peer verification is enabled. The event can fire more than once or receive a different chain certificate. Later failures can still reject. |
| `OnVerifyCallback` explicitly stops a step | Aborted where the inspection event was installed. The event was inactive in the empty-mode hostname path. | Still aborts when active. The event also runs in the hostname-only path, so review the conditions under which the application stops verification. |

The proposed compatibility path for a known self-signed peer is to configure the CA or server certificate the application trusts or explicitly accept a specific error. The PR's proposed option to accept all verification errors does not form part of this release design.

### Test matrices

**Existing** names a checked-in test or fixture. **Planned** specifies the additional test needed to demonstrate the expected result. Run successful and rejected handshakes with TLS 1.2 and TLS 1.3 explicitly selected and assert the negotiated version in successful cases. Setting a minimum of TLS 1.2 alone still permits TLS 1.3.

#### Client options and certificate identity

| Case | Expected result | Test |
| --- | --- | --- |
| Hostname on, peer off | Enforce both chain and identity. A valid chain and identity succeed. Expiry or a wrong identity rejects. | Existing: `VerificationModes.HostnameOnly`, `ValidChain`, and `Rejected`. |
| Hostname on, peer on | Apply the same chain and identity policy as hostname-only mode. An assigned inspection callback that leaves the decision unchanged cannot weaken it. | Existing: `VerificationModes.PeerAndHostname` rejects expiry. Existing: `VerifiedPeerIdentity` covers valid and wrong identities with the event assigned and unassigned. |
| Hostname off, peer on | Enforce the chain. A valid chain for another identity succeeds. An untrusted self-signed certificate or expired chain fails unless the error event explicitly accepts the reported error. | Existing: `VerificationModes.PeerOnly` and `VerifiedPeerIdentity.PeerOnlyAllowsValidChainForOtherHost`. `PeerRejectsUntrustedSelfSigned` confirms rejection with neither event assigned. |
| Hostname off, peer off | The client does not require chain or identity verification. Neither event runs. | Existing: `VerificationModes.VerificationDisabled`. |
| Malformed or unconvertible expected identity | Reject before entering the TLS handshake. | Existing: `RejectsEmbeddedNullInExpectedHost`. Planned: exercise Unicode/Punycode aliases, distinct identities, and the platform path without IDN conversion. |
| DNS expected identity | A matching DNS SAN succeeds. A different DNS SAN produces `X509_V_ERR_HOSTNAME_MISMATCH`. | Planned: connect over loopback while supplying a distinct expected DNS name. Cover a matching SAN and a mismatch. |
| IPv4 or IPv6 expected identity, empty SubjectDN | A matching `iPAddress` in a critical SAN satisfies identity verification. An IP encoded as a DNS SAN or a different binary IP produces `X509_V_ERR_IP_ADDRESS_MISMATCH`. | Existing: IPv4 match and mismatch with the current certificates. Planned: empty-subject fixtures for matching IPv4 and IPv6, wrong IP, and IP-as-DNS SAN. |
| Hostname checking requested with no expected identity | Fail before the handshake with the expected-host diagnostic. | Planned: a pre-connected client binding without a host or URI. Assert no negotiation success callback. |
| Peer certificate absent where certificate verification is required | Reject a certificate-less connection. | Planned: use a controlled certificate-less handshake that the configured OpenSSL build supports and assert rejection. |
| Valid identity with an expired chain, untrusted issuer, or chain exceeding `VerifyDepth` | Reject the chain by default. | Existing: expiry and self-signed cases. Planned: separate missing issuer and depth-limit cases using an intermediate CA. |

#### Event decisions and transport cleanup

| Case | Expected result | Test |
| --- | --- | --- |
| `OnVerifyError` is unassigned or leaves `VOk` unchanged | Reject each reported failure by default. | `Rejected`, `PeerRejectsUntrustedSelfSigned`, and `HandlerKeepsDefault` cover rejection across the enabled configurations. |
| Explicit error acceptance | Setting `VOk=True` in `OnVerifyError` accepts the current error. | `HandlerAccepts` exercises hostname-only, peer-only, and combined modes. |
| `OnVerifyCallback` stops verification | Setting `VContinue=False` stops verification even when the error handler would accept that error. | `InspectionStopsBeforeErrorDecision` installs an accepting error handler and checks that it is never called. |
| Application exception | Re-raise the original exception and close the transport. | Retain `VerificationExceptionClosesConnection` for both events. |
| Selective exception followed by another failure | Accepting a hostname mismatch still allows OpenSSL to find that the certificate has expired and reject the handshake. | Existing: `AllowedHostnameErrorStillChecksExpiry`. |
| Direct TLS and STARTTLS | A valid handshake succeeds. Rejection closes the transport and never announces success. STARTTLS clears buffered input on failure and can succeed after reconnect. | Existing: IOHandler handshake, reconnect, upgrade and untrusted cases. Existing: `StartTLSHostnameRejectionAndReconnect` asserts cleanup and successful reconnect with TLS 1.2 and TLS 1.3. |
| Shutdown after handshake success or failure | A completed connection uses the configured shutdown mode. Failed negotiation frees SSL without graceful shutdown. | Planned: observe one-way and bidirectional shutdown, and distinguish the handshake fatal alert from a graceful shutdown alert. |
| Transparent proxy | Verify the TLS destination identity when the proxy and destination names differ. | Planned: tunnel to a loopback TLS peer using a different proxy host name. Test a certificate for each identity. |
| Mutual TLS and TLS server role | The client rejects an invalid server before sending its configured client certificate in a full handshake. The server keeps its existing client-certificate policy. | Planned: observe handshake messages and exercise server rejection of a missing or invalid client certificate. |

#### Protected FTPS data connections

| Case | Expected result | Test |
| --- | --- | --- |
| Clean control session for the same identity and compatible verification settings | Offer the session. A peer that accepts it resumes successfully. | Existing: `CloneSessionPolicy.VerifiedControl`. Planned: active and passive protected transfers with a live FTPS server. |
| Control session accepted through a certificate exception | Exclude the session from reuse. In a fresh handshake, evaluate the error under the control IOHandler's policy and use the control handler as callback sender. | Existing: `CloneSessionPolicy.ControlAcceptedExpiry`. Planned: repeat on a peer that permits a fresh handshake and one that requires reuse. |
| Different expected identity, different trust settings, or a callback that requires a new certificate check | Do not offer the ineligible session. A full handshake evaluates the certificate with the applicable checks. | Planned: test each condition for session reuse separately and assert that the session was not reused. |
| Passive and active transfers, repeated transfers, close and reconnect | Authenticate the control identity even if the data endpoint address differs. Verify successful transfer, callback routing, and the documented reconnect limitation for session lookup. | Planned: run actual FTP commands, close and recreate the data connection, and verify behavior with and without mandatory reuse. |
| FTP `CCC` and `REIN` | If TLS is intentionally removed by the protocol, the control connection can continue in plaintext using the existing transition. | Planned: live FTPS command tests, separate from rejected STARTTLS. |

Run the matrix on Win32, Linux64, and macOS64 where the required fixtures are available. Record build, deployment, and execution separately.

[Runtime implementation](../../../../Source/TaurusTLS.pas) · [Integration tests](../../../../Tests/TaurusTLS.IT.IOHandlers.pas)
