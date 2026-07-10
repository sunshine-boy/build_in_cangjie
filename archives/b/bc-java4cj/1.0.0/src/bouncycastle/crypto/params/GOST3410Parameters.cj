// GOST3410Parameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.GOST3410Parameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use std::math

class GOST3410Parameters {

    public func getP(): BigInt {
    return p
    }

    public func getQ(): BigInt {
    return q
    }

    public func getA(): BigInt {
    return a
    }

    public func getValidationParameters(): GOST3410ValidationParameters {
    return validation
    }

    public func hashCode(): Int64 {
    return p.hash() ^ q.hash() ^ a.hash()
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof GOST3410Parameters)) {
        return false
    }
    let pm: GOST3410Parameters = (obj as GOST3410Parameters)
    return (pm.getP().equals(p) && pm.getQ().equals(q) && pm.getA().equals(a))
    }

}