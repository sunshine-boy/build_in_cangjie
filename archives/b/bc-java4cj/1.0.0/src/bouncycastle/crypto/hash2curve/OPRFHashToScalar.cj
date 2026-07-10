// OPRFHashToScalar.cj — 自动翻译
// 源: org.bouncycastle.crypto.hash2curve.OPRFHashToScalar
// 模块: bouncycastle::crypto::hash2curve

use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::hash2curve::impl::XmdMessageExpansion
use bouncycastle::math::ec::ECCurve
use std::math

class implements {

    public func process(input: Array<final byte>, dst: Array<final byte>): BigInt {
    final byte[] expandMessage = this.messageExpansion.expandMessage(input, dst, this.L)
    return BigInt(1, expandMessage).mod(this.curve.getOrder())
    }

}