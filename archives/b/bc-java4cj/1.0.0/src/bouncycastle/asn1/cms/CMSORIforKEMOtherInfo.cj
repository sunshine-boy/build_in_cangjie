// CMSORIforKEMOtherInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.CMSORIforKEMOtherInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class CMSORIforKEMOtherInfo {

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(wrap)
    v.append(kekLength)
    if (ukm != null)        {
            v.append(new DERTaggedObject(true, 0, new DEROctetString(ukm))) {
    }
    return DERSequence(v)
    }

}