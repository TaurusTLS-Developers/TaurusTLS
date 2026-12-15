# Client certificate verification — High-level design

## Problem

The client certificate decision depends on how verification was enabled and which events are assigned. OpenSSL can abort during the handshake when peer verification is enabled. In other configurations TaurusTLS decides after the handshake. This makes exceptions behave differently across otherwise equivalent client connections. The post-handshake path also lets a client accept a reported error after OpenSSL has stopped checking the certificate chain.

## Proposed policy

Use one decision policy during the client handshake. OpenSSL performs the certificate checks, and TaurusTLS applies the same rules for accepting or rejecting each reported error.

| VerifyHostname | Peer verification enabled | Required checks |
| --- | --- | --- |
| True | No | Chain and expected server identity |
| True | Yes | Chain and expected server identity |
| False | Yes | Chain |
| False | No | Verification is explicitly disabled through these options |

An application may inspect a verification step or stop the handshake. When OpenSSL reports an error, reject it unless `OnVerifyError` explicitly accepts that error. Continue verification after an error is accepted so a later error can still reject the connection. Enforcing the decision during a full handshake also allows rejection before a configured client certificate is sent.

## Technical approach

| Approach | Tradeoff |
| --- | --- |
| Centralize the decision after the handshake | Smaller change to event timing. A full handshake can already have sent the client certificate. Accepting the sole reported error can bypass checks OpenSSL did not reach. |
| Use OpenSSL's per-connection verification callback | Keeps OpenSSL's chain and identity checks and lets TaurusTLS decide each error during verification. Requires migration notes for event timing, call count, and certificate scope. |
| Replace the certificate verification entry point | Gives TaurusTLS control over the entire verification operation. The library would have to preserve OpenSSL's verification setup and still handle individual errors and resumed sessions. |

Use OpenSSL's per-connection verification callback. Configure the SSL object before the client handshake. Enable peer verification if either client option requires it, and supply the expected identity when hostname matching is requested. Resolve certificate policy from the connection's callback target. A protected FTPS data connection uses the control handler's policy.

## Workflow and compatibility

Match the intended TLS endpoint, including when the transport passes through a proxy. Require an expected identity when hostname verification is enabled.

### STARTTLS

The connection starts in plaintext and upgrades on the same transport after the application protocol agrees to switch. The upgrade uses the same certificate policy as direct TLS. Once the switch begins, a rejection closes the transport, discards buffered input, and prevents negotiation-success notification. The application must reconnect to retry. Follow up with an upgrade that exercises the default hostname-verification configuration, checks that success notification is absent, and then reconnects and completes a valid upgrade.

### FTPS

The data connection can use a different TCP address from the control connection, particularly in passive mode. Use the control connection's expected TLS identity for the data channel and apply the control handler's policy. Reuse the control session only when the recorded evidence meets the reuse checks. Otherwise, attempt a fresh handshake. Some servers require session reuse for data transfers, so a fresh handshake can be a compatibility failure even when the certificate is valid.

Follow up with real active and passive transfers, including a server that requires reuse, and confirm the behavior when the control channel used a certificate exception. Control-channel transitions such as `CCC` and `REIN` need separate regression coverage.

### Compatibility
- Keep client-certificate verification on the TLS server side under its existing policy.
- Document the change in default behavior for applications that previously accepted invalid certificates with no `OnVerifyError` handler, by leaving `VOk` unchanged in `OnVerifyError`, or by allowing a failing step to proceed in `OnVerifyCallback`. `OnVerifyError` now runs during negotiation and can fire for multiple errors. An explicit per-error decision or the CA or server certificate configured as trusted lets applications support peers they deliberately trust. Deployment still requires usable CA roots.

## Validation

Add regression tests that exercise the new certificate policy across all four verification configurations. Verify that accepting one certificate error leaves subsequent checks in force and that a session accepted under an exception cannot bypass a stricter policy on a later connection.

Confirm that existing direct TLS, STARTTLS, and FTPS workflows continue to work with valid certificates. Exercise STARTTLS rejection and reconnect, and cover both a successful fresh FTPS handshake and reuse of an eligible control session.
