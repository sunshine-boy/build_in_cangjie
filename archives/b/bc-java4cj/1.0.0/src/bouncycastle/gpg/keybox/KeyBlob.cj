// KeyBlob.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.KeyBlob
// 模块: bouncycastle::gpg::keybox

use std::collection
use std::io

class KeyBlob {

    public func getBlobFlags(): Int64 {
    return blobFlags
    }

    public func getKeyNumber(): Int64 {
    return keyNumber
    }

    public func getKeyInformation(): KeyInformation {
    return keyInformation
    }

    public func getSerialNumber(): Array<Int8> {
    return serialNumber
    }

    public func getNumberOfUserIDs(): Int64 {
    return numberOfUserIDs
    }

    public func getUserIds(): UserID {
    return userIds
    }

    public func getNumberOfSignatures(): Int64 {
    return numberOfSignatures
    }

    public func getExpirationTime(): Int64 {
    return expirationTime
    }

    public func getAssignedOwnerTrust(): Int64 {
    return assignedOwnerTrust
    }

    public func getAllValidity(): Int64 {
    return allValidity
    }

    public func getRecheckAfter(): Int64 {
    return recheckAfter
    }

    public func getNewestTimestamp(): Int64 {
    return newestTimestamp
    }

    public func getBlobCreatedAt(): Int64 {
    return blobCreatedAt
    }

    public func getKeyBytes(): Array<Int8> {
    return keyBytes
    }

    public func getReserveBytes(): Array<Int8> {
    return reserveBytes
    }

    public func getChecksum(): Array<Int8> {
    return checksum
    }

}