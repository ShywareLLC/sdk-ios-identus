import CoreData
import XCTest
@testable import ShywareIdentusHolder

final class IdentusHolderTests: XCTestCase {
    // Same derivation as the web SDK's holderKeys (HKDF-SHA256, empty salt,
    // info "shyware-identus-holder:seed:<tenant>", 64 bytes), so a person's
    // wallet seed is identical on every platform for one device credential.
    func testSeedMatchesWebDerivation() throws {
        let seed = try IdentusHolder.seed(deviceSecretHex: String(repeating: "11", count: 32), tenant: "bigglom")
        XCTAssertEqual(seed.count, 64)
        XCTAssertEqual(seed.map { String(format: "%02x", $0) }.joined(), "d70b2b93d172f38a4734116da439e2a0b310bfed6761d765bc3ac76a115a80f2aec5b43b501565b7626e9e683b2a3ef15a3a608bbaeec6266ef69a292f8c93fa")
    }

    func testSeedIsPerTenant() throws {
        let a = try IdentusHolder.seed(deviceSecretHex: "ab", tenant: "bigglom")
        let b = try IdentusHolder.seed(deviceSecretHex: "ab", tenant: "other")
        XCTAssertNotEqual(a, b)
    }

    func testStoragePathsAreTenantScoped() {
        XCTAssertTrue(IdentusHolder.storeURL(tenant: "bigglom").path.hasSuffix("Application Support/shyware_identus_bigglom.sqlite"))
        XCTAssertEqual(IdentusHolder.keychainService(tenant: "bigglom"), "com.shyware.identus.bigglom")
    }

    // The crash in Big Glom 2026-12-21: Pluto was handed the store path as its model path.
    func testModelCopyLoadsAsCoreDataModel() throws {
        let url = try IdentusHolder.modelURL(tenant: "uitest")
        XCTAssertEqual(url.lastPathComponent, "shyware_identus_uitest.momd")
        XCTAssertNotNil(NSManagedObjectModel(contentsOf: url))
    }
}
