// LMOtsParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMOtsParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use std::collection

class LMOtsParameters {

    public func getType(): Int64 {
    return type
    }

    public func getN(): Int64 {
    return n
    }

    public func getW(): Int64 {
    return w
    }

    public func getP(): Int64 {
    return p
    }

    public func getLs(): Int64 {
    return ls
    }

    public func getSigLen(): Int64 {
    return sigLen
    }

    public func getDigestOID(): ASN1ObjectIdentifier {
    return digestOID
    }

    static public func getParametersForType(type: Int64): LMOtsParameters {
    return suppliers[type]
    }

}