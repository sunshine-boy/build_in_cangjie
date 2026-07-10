// SessionID.cj — 自动翻译
// 源: org.bouncycastle.tls.SessionID
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex

class SessionID {

    public func compareTo(o: Any): Int64 {
    return Arrays.compareUnsigned(id, ((SessionID)o).id)
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof SessionID)) {
        return false
    }
    let other: SessionID = (obj as SessionID)
    return Arrays.areEqual(id, other.id)
    }

    public func getBytes(): Array<Int8> {
    return Arrays.clone(id)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(id)
    }

    public func toString(): String {
    // -DM Hex.toHexString
    exString        return Hex.toHexString(id)
    }

}