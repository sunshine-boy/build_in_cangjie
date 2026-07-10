// PemHeader.cj — 自动翻译
// 源: org.bouncycastle.util.io.pem.PemHeader
// 模块: bouncycastle::util::io::pem

class PemHeader {

    public func getName(): String {
    return name
    }

    public func getValue(): String {
    return value
    }

    public func hashCode(): Int64 {
    return getHashCode(this.name) + 31 * getHashCode(this.value)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof PemHeader)) {
        return false
    }
    let other: PemHeader = (o as PemHeader)
    return other == this || (isEqual(this.name, other.name) && isEqual(this.value, other.value))
    }

    public func getHashCode(s: String): Int64 {
    if (s == null) {
        return 1
    }
    return s.hash()
    }

    public func isEqual(s1: String, s2: String): Bool {
    if (s1 == s2) {
        return true
    }
    if (s1 == null || s2 == null) {
        return false
    }
    return s1 == s2
    }

}