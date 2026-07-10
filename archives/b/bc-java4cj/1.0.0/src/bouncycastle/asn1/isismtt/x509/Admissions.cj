// Admissions.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.Admissions
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::GeneralName
use std::collection

class Admissions {

    static public func getInstance(obj: Any): Admissions {
    if (obj == null || obj instanceof Admissions)        {
            return (Admissions) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new Admissions((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    public func getAdmissionAuthority(): GeneralName {
    return admissionAuthority
    }

    public func getNamingAuthority(): NamingAuthority {
    return namingAuthority
    }

    public func getProfessionInfos(): Array<ProfessionInfo> {
    let infos: Array<ProfessionInfo> = Array<ProfessionInfo>(professionInfos.size)
    let count: Int64 = 0
    var e = professionInfos.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            infos[count++] = ProfessionInfo.getInstance(e.nextElement(
    }
    return infos
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(3)
    if (admissionAuthority != null)        {
            vec.append(new DERTaggedObject(true, 0, admissionAuthority)) {
    }
    if (namingAuthority != null)        {
            vec.append(new DERTaggedObject(true, 1, namingAuthority)) {
    }
    vec.append(professionInfos)
    return DERSequence(vec)
    }

}