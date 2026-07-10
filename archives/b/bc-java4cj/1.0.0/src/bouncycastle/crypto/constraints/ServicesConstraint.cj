// ServicesConstraint.cj — 自动翻译
// 源: org.bouncycastle.crypto.constraints.ServicesConstraint
// 模块: bouncycastle::crypto::constraints

use bouncycastle::crypto::CryptoServicesConstraints
use bouncycastle::util::Strings
use std::collection

class for {

    public func isException(algorithm: String): Bool {
    if (exceptions.size == 0) {
        return false
    }
    return exceptions.contains(Strings.toUpperCase(algorithm))
    }

}