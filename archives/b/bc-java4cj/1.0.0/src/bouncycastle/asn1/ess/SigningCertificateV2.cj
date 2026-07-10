// SigningCertificateV2.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.SigningCertificateV2
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::PolicyInformation

class SigningCertificateV2 {

    static public func getInstance(o: Any): SigningCertificateV2 {
    if (o == null || o instanceof SigningCertificateV2)        {
            return (SigningCertificateV2) {
        o
    }
    else if (o instanceof ASN1Sequence)        {
            return new SigningCertificateV2((ASN1Sequence) o);
        }
    return null
    }

    public func getCerts(): Array<ESSCertIDv2> {
    let certIds: Array<ESSCertIDv2> = Array<ESSCertIDv2>(certs.size)
    var i = 0
    while (i != certs.size) {
        certIds[i] = ESSCertIDv2.getInstance(certs.getObjectAt(i))
        i++
    }
    return certIds
    }

    public func getPolicies(): Array<PolicyInformation> {
    if (policies == null) {
        return null
    }
    let policyInformations: Array<PolicyInformation> = Array<PolicyInformation>(policies.size)
    var i = 0
    while (i != policies.size) {
        policyInformations[i] = PolicyInformation.getInstance(policies.getObjectAt(i))
        i++
    }
    return policyInformations
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(certs)
    if (policies != null)        {
            v.add(policies) {
    }
    return DERSequence(v)
    }

}