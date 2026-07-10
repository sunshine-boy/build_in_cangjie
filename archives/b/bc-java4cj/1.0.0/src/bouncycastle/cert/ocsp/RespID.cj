// RespID.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.RespID
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::ocsp::ResponderID
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::DigestCalculator
use std::io

class RespID {

    public func toASN1Primitive(): ResponderID {
    return id
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof RespID)) {
        return false
    }
    let obj: RespID = (o as RespID)
    return id == obj.id
    }

    public func hashCode(): Int64 {
    return id.hash()
    }

}