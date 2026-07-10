// SequenceOfCertificate.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SequenceOfCertificate
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use std::collection

class SequenceOfCertificate {

    static public func getInstance(src: Any): SequenceOfCertificate {
    if (src instanceof SequenceOfCertificate)        {
            return (SequenceOfCertificate) {
        src
    }
    if (src != null)        {
            return new SequenceOfCertificate(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(certificates)
    }

    public func getCertificates(): Certificate {
    return certificates
    }

    public func add(certificates: Certificate...): Builder {
    this.certificates.appendAll([certificates])
    return this
    }

    public func build(): SequenceOfCertificate {
    return SequenceOfCertificate(certificates)
    }

}