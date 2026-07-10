// CertPolicyId.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CertPolicyId
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive

class CertPolicyId {

    static public func getInstance(o: Any): CertPolicyId {
    if (o instanceof CertPolicyId)        {
            return (CertPolicyId) {
        o
    }
    else if (o != null)        {
            return new CertPolicyId(ASN1ObjectIdentifier.getInstance(o));
        }
    return null
    }

    public func getId(): String {
    return id.getId()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return id
    }

}