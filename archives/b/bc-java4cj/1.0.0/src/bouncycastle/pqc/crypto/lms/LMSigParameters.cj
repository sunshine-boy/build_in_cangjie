// LMSigParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSigParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use std::collection

class LMSigParameters {

    public func getType(): Int64 {
    return type
    }

    public func getH(): Int64 {
    return h
    }

    public func getM(): Int64 {
    return m
    }

    public func getDigestOID(): ASN1ObjectIdentifier {
    return digestOid
    }

    static public func getParametersForType(type: Int64): LMSigParameters {
    return paramBuilders[type]
    }

}