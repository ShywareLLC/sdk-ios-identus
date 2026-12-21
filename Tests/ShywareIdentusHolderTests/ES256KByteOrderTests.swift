import Foundation
import JSONWebAlgorithms
import JSONWebKey
import P256K
import XCTest

/// Identus 8.1.1 sets `ES256KSigner.invertedBytesR_S = true` around every ES256K
/// signature it makes. With the jose-swift / secp256k1.swift versions this package
/// holds, that must yield the standard big-endian R||S the Cloud Agent verifies.
/// (With jose-swift 6.0.6 it came out byte-reversed and the agent refused it.)
final class ES256KByteOrderTests: XCTestCase {
    func testIdentusSigningPathEmitsStandardRS() throws {
        let key = try P256K.Signing.PrivateKey()
        let message = Data("shyware es256k byte order".utf8)
        let jwk = JWK(keyType: .ellipticCurve, curve: .secp256k1, d: key.dataRepresentation)
        ES256KSigner.invertedBytesR_S = true
        defer { ES256KSigner.invertedBytesR_S = false }
        let signature = try XCTUnwrap(SigningAlgorithm.ES256K.cryptoSigner).sign(data: message, key: jwk)
        XCTAssertEqual(signature.count, 64)
        // Standard compact (big-endian R||S) parse, then verify over SHA-256 of the message.
        let parsed = try P256K.Signing.ECDSASignature(compactRepresentation: signature)
        XCTAssertTrue(key.publicKey.isValidSignature(parsed, for: message))
    }
}
