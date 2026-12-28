import XCTest
@testable import ExitZero

final class HistoryTests: XCTestCase {
    func id(_ c: String) throws -> EventID { try EventID(String(repeating: c, count: 64)) }
    func history(_ chars: [String]) throws -> VerifiedHistoryIDs {
        try VerifiedHistoryIDs(alreadyVerifiedIDs: chars.map { try id($0) })
    }
    func testStrictID() throws {
        XCTAssertThrowsError(try EventID("A"))
        XCTAssertThrowsError(try id("A"))
    }
    func testPrefix() throws {
        XCTAssertEqual(try history(["a"]).relation(to: history(["a","b"])), .aAncestor)
        XCTAssertEqual(try history(["a","b"]).relation(to: history(["a"])), .bAncestor)
    }
    func testFork() throws {
        XCTAssertEqual(try history(["a","b"]).relation(to: history(["a","c"])), .forkQuarantine)
    }
    func testDifferentAndEqual() throws {
        XCTAssertEqual(try history(["a"]).relation(to: history(["b"])), .differentObject)
        XCTAssertEqual(try history(["a"]).relation(to: history(["a"])), .equal)
    }
    func testDuplicateAndEmpty() throws {
        XCTAssertThrowsError(try history([]))
        XCTAssertThrowsError(try history(["a","a"]))
    }
    func testAnchor() throws {
        try history(["a","b"]).checkAnchor(object: id("a"), head: id("b"))
        XCTAssertThrowsError(try history(["a","b"]).checkAnchor(object: id("a"), head: id("c")))
    }
}
