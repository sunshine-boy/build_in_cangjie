// ServiceLocator.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.ServiceLocator
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AuthorityInformationAccess

class ServiceLocator {

    static public func getInstance(obj: Any): ServiceLocator {
    if (obj instanceof ServiceLocator)        {
            return (ServiceLocator) {
        obj
    }
    else if (obj != null)        {
            return new ServiceLocator(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getLocator(): AuthorityInformationAccess {
    return locator
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(issuer)
    if (locator != null)        {
            v.add(locator) {
    }
    return DERSequence(v)
    }

}