// Fxc.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hawk.Fxc
// 模块: bouncycastle::pqc::crypto::hawk

class Fxc {

    public func toString(): String {
    return "(" + (re / (double)(1L << 32)) + ", " + (im / (double)(1L << 32)) + ")"
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (obj == null || getClass() != obj.type) {
        return false
    }
    let other: Fxc = (obj as Fxc)
    return re == other.re && im == other.im
    }

}