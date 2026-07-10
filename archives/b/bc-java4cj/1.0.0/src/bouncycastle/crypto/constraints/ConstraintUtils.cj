// ConstraintUtils.cj — 自动翻译
// 源: org.bouncycastle.crypto.constraints.ConstraintUtils
// 模块: bouncycastle::crypto::constraints

use bouncycastle::math::ec::ECCurve
use std::math

class ConstraintUtils {

    static public func bitsOfSecurityFor(p: BigInt): Int64 {
    return bitsOfSecurityForFF(p.bitLength())
    }

    static public func bitsOfSecurityForFF(strength: Int64): Int64 {
    if (strength >= 2048)        {
            return (strength >= 3072) ?
                        ((strength >= 7680) ?
                            ((strength >= 15360) ? 256
                            : 192)
                        : 128) {
        : 112
    }
    return (if((strength >= 1024)) { 80 } else { 20 })
    // TODO: possibly a bit harsh...
    }

}