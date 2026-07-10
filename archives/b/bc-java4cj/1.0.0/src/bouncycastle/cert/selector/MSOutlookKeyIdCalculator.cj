// MSOutlookKeyIdCalculator.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.MSOutlookKeyIdCalculator
// 模块: bouncycastle::cert::selector

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::util::Pack
use std::io

class MSOutlookKeyIdCalculator {

    public func f(u: Int64, v: Int64, w: Int64): Int64 {
    return ((u & v) | ((~u) & w))
    }

    public func h(u: Int64, v: Int64, w: Int64): Int64 {
    return (u ^ v ^ w)
    }

    public func g(u: Int64, v: Int64, w: Int64): Int64 {
    return ((u & v) | (u & w) | (v & w))
    }

}