// Flags.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.Flags
// 模块: bouncycastle::asn1::eac

use std::collection

class Flags {

    public func set(flag: Int64) {
    value |= flag
    }

    public func isSet(flag: Int64): Bool {
    return (value & flag) != 0
    }

    public func getFlags(): Int64 {
    return value
    }

    public func add(str: String) {
    if (First) {
        First = false
    }
    else            {
                b.append(mSeparator);
            }
    b.append(str)
    }

    public func toString(): String {
    return b.toString()
    }

}