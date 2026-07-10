// Pfx.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.Pfx
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::BERSequence

class Pfx {

    static public func getInstance(obj: Any): Pfx {
    if (obj instanceof Pfx)        {
            return (Pfx) {
        obj
    }
    if (obj != null)        {
            return new Pfx(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getAuthSafe(): ContentInfo {
    return contentInfo
    }

    public func getMacData(): MacData {
    return macData
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(ASN1Integer.THREE)
    v.append(contentInfo)
    if (macData != null)        {
            v.add(macData) {
    }
    return BERSequence(v)
    }

}