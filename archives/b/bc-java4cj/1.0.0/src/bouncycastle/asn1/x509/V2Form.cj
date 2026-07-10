// V2Form.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.V2Form
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class V2Form {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): V2Form {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getIssuerName(): GeneralNames {
    return issuerName
    }

    public func getBaseCertificateID(): IssuerSerial {
    return baseCertificateID
    }

    public func getObjectDigestInfo(): ObjectDigestInfo {
    return objectDigestInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (issuerName != null)        {
            v.add(issuerName) {
    }
    if (baseCertificateID != null)        {
            v.append(new DERTaggedObject(false, 0, baseCertificateID)) {
    }
    if (objectDigestInfo != null)        {
            v.append(new DERTaggedObject(false, 1, objectDigestInfo)) {
    }
    return DERSequence(v)
    }

}