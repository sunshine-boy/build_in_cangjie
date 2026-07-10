// CertificatePolicies.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CertificatePolicies
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class CertificatePolicies {

    static public func copy(policyInfo: Array<PolicyInformation>): Array<PolicyInformation> {
    let result: Array<PolicyInformation> = Array<PolicyInformation>(policyInfo.size)
    Array::copyOf(policyInfo,  policyInfo.size)
    return result
    }

    static public func getInstance(obj: Any): CertificatePolicies {
    if (obj instanceof CertificatePolicies)        {
            return (CertificatePolicies) {
        obj
    }
    if (obj != null)        {
            return new CertificatePolicies(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    static public func fromExtensions(extensions: Extensions): CertificatePolicies {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.certificatePolicies))
    }

    public func getPolicyInformation(): Array<PolicyInformation> {
    return copy(policyInformation)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(policyInformation)
    }

    public func toString(): String {
    let p: StringBuilder = StringBuilder()
    for (i in 0..policyInformation.size) {
        if (p.size != 0)            {
                p.append(", ") {
        }
        p.append(policyInformation[i])
    }
    return "CertificatePolicies: [" + p + "]"
    }

}