// UserID.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.UserID
// 模块: bouncycastle::gpg::keybox

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class UserID {

    public func getOffsetToUserId(): Int64 {
    return offsetToUserId
    }

    public func getLengthOfUserId(): Int64 {
    return lengthOfUserId
    }

    public func getUserIdFlags(): Int64 {
    return userIdFlags
    }

    public func getValidity(): Int64 {
    return validity
    }

    public func getReserved(): Int64 {
    return reserved
    }

    public func getUserID(): Array<Int8> {
    return Arrays.clone(userID)
    }

    public func getUserIDAsString(): String {
    return Strings.fromUTF8ByteArray(userID)
    }

}