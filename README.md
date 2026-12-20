# ShywareIdentusHolder

An in-app Identus holder (edge agent) for a tenant's membership credential, so a
person needs no separate wallet app. The iOS twin of `@shyware/sdk/clients/identusHolder`.

```swift
.package(url: "https://github.com/ShywareLLC/sdk-ios-identus", from: "0.1.0")
```

```swift
let holder = try await IdentusHolder.start(
    tenant: "bigglom", deviceSecretHex: device.secretHex,
    mediatorURL: URL(string: "https://quorum.bigglom.com/mediator")!,
    resolverURL: URL(string: "https://quorum.bigglom.com/cloud-agent/dids/")!)
try await holder.acceptOffer(offer.invitationURL)              // from CredentialRecoveryClient
try await holder.answerRequest(request.invitationURL, issuer: issuerDID) // from TenantEnrollmentClient
try await holder.stop()
try IdentusHolder.erase(tenant: "bigglom")                     // in a ShywareWipe.erase step, after revoking
```

The seed is derived from the Didit device credential's secret (HKDF-SHA256,
info `shyware-identus-holder:seed:<tenant>`), identical to the web SDK. Kept
apart from `sdk-ios` because the Identus Swift SDK brings ~27 packages. No UI.
Docs: https://docs.shyware.fyi
