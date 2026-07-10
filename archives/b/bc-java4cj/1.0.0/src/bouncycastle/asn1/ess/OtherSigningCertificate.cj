// OtherSigningCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.ess.OtherSigningCertificate
// 模块: bouncycastle::asn1::ess

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::PolicyInformation

class OtherSigningCertificate {

    static public func getInstance(o: Any): OtherSigningCertificate {
    if (o instanceof OtherSigningCertificate)        {
            return (OtherSigningCertificate) {
        o
    }
    else if (o != null)        {
            return new OtherSigningCertificate(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCerts(): Array<OtherCertID> {
    let cs: Array<OtherCertID> = Array<OtherCertID>(certs.size)
    var i = 0
    while (i != certs.size) {
        cs[i] = OtherCertID.getInstance(certs.getObjectAt(i))
        i++
    }
    return cs
    }

    public func getPolicies(): Array<PolicyInformation> {
    if (policies == null) {
        return null
    }
    let ps: Array<PolicyInformation> = Array<PolicyInformation>(policies.size)
    var i = 0
    while (i != policies.size) {
        ps[i] = PolicyInformation.getInstance(policies.getObjectAt(i))
        i++
    }
    return ps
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