import Foundation

/// Experimental API: IDs must originate from an independently verified event history.
public enum ExitZeroError: Error, Equatable {
    case invalidEventID, invalidHistory, anchorMismatch
}
public struct EventID: Hashable, Sendable {
    public let hex: String
    public init(_ hex: String) throws {
        let bytes = Array(hex.utf8)
        guard bytes.count == 64,
              bytes.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw ExitZeroError.invalidEventID
        }
        self.hex = hex
    }
}
public enum HistoryRelation: Equatable, Sendable {
    case differentObject, equal, aAncestor, bAncestor, forkQuarantine
}
public struct VerifiedHistoryIDs: Sendable {
    public let eventIDs: [EventID]
    /// This initializer checks structure only. It cannot establish cryptographic verification.
    public init(alreadyVerifiedIDs: [EventID]) throws {
        guard !alreadyVerifiedIDs.isEmpty, alreadyVerifiedIDs.count <= 256,
              Set(alreadyVerifiedIDs).count == alreadyVerifiedIDs.count else {
            throw ExitZeroError.invalidHistory
        }
        eventIDs = alreadyVerifiedIDs
    }
    public var objectID: EventID { eventIDs[0] }
    public var head: EventID { eventIDs[eventIDs.count - 1] }
    public func checkAnchor(object: EventID, head: EventID) throws {
        guard objectID == object, self.head == head else { throw ExitZeroError.anchorMismatch }
    }
    public func relation(to other: VerifiedHistoryIDs) -> HistoryRelation {
        guard objectID == other.objectID else { return .differentObject }
        if eventIDs == other.eventIDs { return .equal }
        if other.eventIDs.starts(with: eventIDs) { return .aAncestor }
        if eventIDs.starts(with: other.eventIDs) { return .bAncestor }
        return .forkQuarantine
    }
}
