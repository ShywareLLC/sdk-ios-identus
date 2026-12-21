// IdentusHolder.swift -- an in-app Identus holder (edge agent) for a tenant's
// membership credential, so the person needs no separate wallet app. The iOS
// twin of the web SDK's clients/identusHolder.
//
// A separate product (ShywareIdentusHolder) so apps that never use Identus
// never link it: it wraps Hyperledger Identus's Swift edge agent
// (EdgeAgentSDK), which receives DIDComm through the tenant's mediator and
// resolves the issuer's PRISM DID through the tenant's public, read-only
// resolver route.
//
//   acceptOffer(invitationURL)   CredentialRecoveryClient.requestCredential -> offer link
//   answerRequest(invitationURL) TenantEnrollmentClient.requestPresentation -> request link
//
// Keys: the agent's seed and its store are derived from the Didit device
// credential's secret (HKDF, per tenant): no secret of its own to keep. If
// the device credential goes, the person verifies with Didit again and gets
// a new credential; the old one is revoked.
//
// Storage: a Core Data store at storeURL(tenant:) (Application Support/
// shyware_identus_<tenant>.sqlite) and Keychain items under
// keychainService(tenant:). erase(tenant:) removes both; call it from a
// ShywareWipe.erase step after revoking the credential.
//
// No UI.

import Builders
import Castor
import Combine
import CryptoKit
import Domain
import EdgeAgent
import Foundation
import Pluto
import Security

public enum IdentusHolderError: Error, LocalizedError {
    case timeout
    case noCredential
    case notAnOffer
    case notARequest
    case badMediatorInvitation
    case missingModel

    public var errorDescription: String? {
        switch self {
        case .timeout: "Timed out waiting for the agent."
        case .noCredential: "No membership credential on this device."
        case .notAnOffer: "That link isn't a credential offer."
        case .notARequest: "That link isn't a proof request."
        case .badMediatorInvitation: "The mediator's invitation couldn't be read."
        case .missingModel: "The wallet's data model is missing from the app bundle."
        }
    }
}

public final class IdentusHolder: @unchecked Sendable {
    public let tenant: String
    public let agent: DIDCommAgent

    // MARK: Storage locations (for the wipe)

    /// Pluto names its store after the Core Data model's file and keeps it in
    /// Application Support, so the holder loads Pluto's model from a copy named
    /// for the tenant.
    static func storeName(tenant: String) -> String { "shyware_identus_\(tenant)" }

    public static func storeURL(tenant: String) -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("\(storeName(tenant: tenant)).sqlite")
    }

    /// Pluto's Core Data model, copied to `<storeName>.momd` (refreshed on every start).
    static func modelURL(tenant: String) throws -> URL {
        let fm = FileManager.default
        let candidates = ([Bundle.main] + Bundle.allBundles + Bundle.allFrameworks).compactMap(\.resourceURL)
        guard let source = candidates.lazy
            .map({ $0.appendingPathComponent("EdgeAgentSDK_Pluto.bundle/PrismPluto.momd") })
            .first(where: { fm.fileExists(atPath: $0.path) })
        else { throw IdentusHolderError.missingModel }
        let dir = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("shyware_identus_models", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let dest = dir.appendingPathComponent("\(storeName(tenant: tenant)).momd")
        if fm.fileExists(atPath: dest.path) { try fm.removeItem(at: dest) }
        try fm.copyItem(at: source, to: dest)
        return dest
    }

    public static func keychainService(tenant: String) -> String { "com.shyware.identus.\(tenant)" }

    /// Erases the holder's store and Keychain items for `tenant`. Stop the holder first.
    public static func erase(tenant: String) throws {
        let store = storeURL(tenant: tenant)
        let dir = store.deletingLastPathComponent()
        let fm = FileManager.default
        if let files = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            for file in files where file.lastPathComponent.hasPrefix(store.lastPathComponent) { try fm.removeItem(at: file) }
        }
        let status = SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: keychainService(tenant: tenant)] as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        SecItemDelete([kSecClass: kSecClassKey, kSecAttrApplicationTag: Data(keychainService(tenant: tenant).utf8)] as CFDictionary)
    }

    /// The holder's seed (64 bytes), derived from the Didit device secret. Same device + tenant -> same wallet.
    public static func seed(deviceSecretHex: String, tenant: String) throws -> Data {
        guard let secret = Data(hexString: deviceSecretHex), !secret.isEmpty else { throw IdentusHolderError.noCredential }
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: Data(),
                                         info: Data("shyware-identus-holder:seed:\(tenant)".utf8), outputByteCount: 64)
        return key.withUnsafeBytes { Data($0) }
    }

    /// The mediator's DID, from its out-of-band invitation endpoint.
    public static func mediatorDID(mediatorURL: URL, session: URLSession = .shared) async throws -> DID {
        let (data, _) = try await session.data(from: mediatorURL.appendingPathComponent("invitationOOB"))
        let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        var json: [String: Any]?
        if text.hasPrefix("{") {
            json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        } else if let comps = URLComponents(string: text.hasPrefix("?") ? "https://x/\(text)" : text),
                  let oob = comps.queryItems?.first(where: { $0.name == "_oob" })?.value,
                  let decoded = Data(base64URL: oob) {
            json = try JSONSerialization.jsonObject(with: decoded) as? [String: Any]
        }
        guard let from = json?["from"] as? String else { throw IdentusHolderError.badMediatorInvitation }
        return try DID(string: from)
    }

    /// Starts the holder for one tenant.
    /// - Parameters:
    ///   - deviceSecretHex: the Didit device credential's secret (DiditDevice.secretHex)
    ///   - mediatorURL: e.g. https://quorum.bigglom.com/mediator
    ///   - resolverURL: PRISM resolver prefix, e.g. https://quorum.bigglom.com/cloud-agent/dids/
    public static func start(tenant: String, deviceSecretHex: String, mediatorURL: URL, resolverURL: URL) async throws -> IdentusHolder {
        let seedData = try seed(deviceSecretHex: deviceSecretHex, tenant: tenant)
        let apollo = ApolloBuilder().build()
        let castor = CastorImpl(apollo: apollo, resolvers: [TenantPrismResolver(base: resolverURL)])
        try FileManager.default.createDirectory(at: storeURL(tenant: tenant).deletingLastPathComponent(), withIntermediateDirectories: true)
        let pluto = PlutoBuilder(setup: .init(
            coreDataSetup: .init(modelPath: .storeURL(try modelURL(tenant: tenant)), storeType: .persistent),
            keychainService: keychainService(tenant: tenant)
        )).build()
        let pollux = PolluxBuilder(pluto: pluto, castor: castor).build()
        let edgeAgent = EdgeAgent(apollo: apollo, castor: castor, pluto: pluto, pollux: pollux, seed: { Seed(value: seedData) })
        let mercury = MercuryBuilder(castor: castor, secretsStream: secretsStream(apollo: apollo, pluto: pluto)).build()
        let mediator = try await mediatorDID(mediatorURL: mediatorURL)
        let agent = DIDCommAgent(
            edgeAgent: edgeAgent, mercury: mercury,
            mediationHandler: BasicMediatorHandler(mediatorDID: mediator, mercury: mercury, store: BasicMediatorHandler.PlutoMediatorStoreImpl(pluto: pluto))
        )
        try await agent.start()
        agent.startFetchingMessages(timeBetweenRequests: 2)
        return IdentusHolder(tenant: tenant, agent: agent)
    }

    private init(tenant: String, agent: DIDCommAgent) {
        self.tenant = tenant
        self.agent = agent
    }

    public func stop() async throws {
        agent.stopFetchingMessages()
        try await agent.stop()
    }

    /// The credentials this holder keeps.
    public func credentials() async throws -> [Credential] {
        try await agent.edgeAgent.verifiableCredentials().first().await()
    }

    /// Whether this holder keeps a credential from `issuer` (any issuer when nil).
    public func holdsCredential(issuer: String?) async throws -> Bool {
        try await credentials().contains { issuer == nil || $0.issuer == issuer }
    }

    /// Accepts a connectionless credential offer and waits for the credential.
    @discardableResult
    public func acceptOffer(_ invitationURL: String, timeout: Duration = .seconds(120)) async throws -> Credential {
        guard case let .connectionlessIssuance(offer) = try await agent.parseInvitation(str: invitationURL) else { throw IdentusHolderError.notAnOffer }
        let subject = try await agent.createNewPrismDID(keys: [], alias: "\(tenant) member")
        guard let request = try await agent.prepareRequestCredentialWithIssuer(did: subject, offer: offer) else { throw IdentusHolderError.notAnOffer }
        let requestMessage = try request.makeMessage()
        let thid = requestMessage.thid ?? offer.thid
        let issued = Task { try await self.nextMessage(timeout: timeout) { $0.piuri == ProtocolTypes.didcommIssueCredential3_0.rawValue && (thid == nil || $0.thid == thid) } }
        _ = try await agent.sendMessage(message: requestMessage)
        let message = try await issued.value
        return try await agent.processIssuedCredentialMessage(message: try IssueCredential3_0(fromMessage: message))
    }

    /// Answers a connectionless proof request with a stored credential (newest from `issuer`, else newest).
    public func answerRequest(_ invitationURL: String, issuer: String?) async throws {
        guard case let .connectionlessPresentation(request) = try await agent.parseInvitation(str: invitationURL) else { throw IdentusHolderError.notARequest }
        let all = try await credentials()
        let candidates = issuer.map { iss in all.filter { $0.issuer == iss } } ?? all
        guard let credential = candidates.last else { throw IdentusHolderError.noCredential }
        let presentation = try await agent.createPresentationForRequestProof(request: request, credential: credential)
        _ = try await agent.sendMessage(message: try presentation.makeMessage())
    }

    private func nextMessage(timeout: Duration, where match: @escaping (Message) -> Bool) async throws -> Message {
        try await withThrowingTaskGroup(of: Message.self) { group in
            group.addTask {
                for try await message in self.agent.handleReceivedMessagesEvents().values where match(message) { return message }
                throw IdentusHolderError.timeout
            }
            group.addTask {
                try await Task.sleep(for: timeout)
                throw IdentusHolderError.timeout
            }
            let first = try await group.next()!
            group.cancelAll()
            return first
        }
    }
}

/// Resolves short-form PRISM DIDs through the tenant's public resolver route
/// (`GET <base>did:prism:<id>`, the Cloud Agent's keyless `/dids/{did}`).
/// Long-form DIDs fall through to Castor's built-in local resolver.
struct TenantPrismResolver: DIDResolverDomain {
    let method = "prism"
    let base: URL

    func resolve(did: DID) async throws -> DIDDocument {
        let parts = did.string.split(separator: ":")
        guard parts.count == 3 else { throw CastorError.notPossibleToResolveDID(did: did.string, reason: "long form resolves locally") }
        var request = URLRequest(url: URL(string: base.absoluteString + did.string)!)
        request.setValue("application/did+ld+json", forHTTPHeaderField: "Accept")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw CastorError.notPossibleToResolveDID(did: did.string, reason: "resolver HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        return try JSONDecoder().decode(DIDDocument.self, from: data)
    }
}

/// The agent's DIDComm secrets, from the keys Pluto stores (as the SDK's own convenience init does).
private func secretsStream(apollo: Apollo & KeyRestoration, pluto: Pluto) -> AnyPublisher<[Secret], Error> {
    pluto.getAllKeys()
        .first()
        .flatMap { keys in
            Future {
                var secrets: [Secret] = []
                for key in keys {
                    guard let restored = try? await apollo.restorePrivateKey(key),
                          let exportable = restored as? (PrivateKey & ExportableKey),
                          let json = try? JSONEncoder().encode(exportable.jwk),
                          let string = String(data: json, encoding: .utf8)
                    else { continue }
                    secrets.append(.init(id: restored.identifier, type: .jsonWebKey2020, secretMaterial: .jwk(value: string)))
                }
                return secrets
            }
        }
        .eraseToAnyPublisher()
}

private extension Data {
    init?(hexString: String) {
        guard hexString.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }

    init?(base64URL: String) {
        var s = base64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        self.init(base64Encoded: s)
    }
}
