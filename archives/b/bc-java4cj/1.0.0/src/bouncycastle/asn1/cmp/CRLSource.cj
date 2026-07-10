// CRLSource.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.CRLSource
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::GeneralNames

class CRLSource {

    static public func getInstance(o: Any): CRLSource {
    if (o instanceof CRLSource)        {
            return (CRLSource) {
        o
    }
    if (o != null)        {
            return new CRLSource(ASN1TaggedObject.getInstance(o)) {
    }
    return null
    }

    public func getDpn(): DistributionPointName {
    return dpn
    }

    public func getIssuer(): GeneralNames {
    return issuer
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (dpn != null)        {
            return new DERTaggedObject(true, 0, dpn) {
    }
    return DERTaggedObject(true, 1, issuer)
    }

}