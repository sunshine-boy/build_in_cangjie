// AdmissionSyntax.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.AdmissionSyntax
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::GeneralName
use std::collection

class AdmissionSyntax {

    static public func getInstance(obj: Any): AdmissionSyntax {
    if (obj == null || obj instanceof AdmissionSyntax)        {
            return (AdmissionSyntax) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new AdmissionSyntax((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(2)
    if (admissionAuthority != null)        {
            vec.add(admissionAuthority) {
    }
    vec.append(contentsOfAdmissions)
    return DERSequence(vec)
    }

    public func getAdmissionAuthority(): GeneralName {
    return admissionAuthority
    }

    public func getContentsOfAdmissions(): Array<Admissions> {
    let admissions: Array<Admissions> = Array<Admissions>(contentsOfAdmissions.size)
    let count: Int64 = 0
    var e = contentsOfAdmissions.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            admissions[count++] = Admissions.getInstance(e.nextElement(
    }
    return admissions
    }

}