// KEMRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.KEMRecipientInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class KEMRecipientInfo {

    static public func getInstance(o: Any): KEMRecipientInfo {
    if (o instanceof KEMRecipientInfo)        {
            return (KEMRecipientInfo) {
        o
    }
    else if (o != null)        {
            return new KEMRecipientInfo(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getRecipientIdentifier(): RecipientIdentifier {
    return rid
    }

    public func getKem(): AlgorithmIdentifier {
    return kem
    }

    public func getKemct(): ASN1OctetString {
    return kemct
    }

    public func getKdf(): AlgorithmIdentifier {
    return kdf
    }

    public func getWrap(): AlgorithmIdentifier {
    return wrap
    }

    public func getUkm(): Array<Int8> {
    if (ukm == null) {
        return null
    }
    return ukm.getOctets()
    }

    public func getEncryptedKey(): ASN1OctetString {
    return encryptedKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(cmsVersion)
    v.append(rid)
    v.append(kem)
    v.append(kemct)
    v.append(kdf)
    v.append(kekLength)
    if (ukm != null)        {
            v.append(new DERTaggedObject(true, 0, ukm)) {
    }
    v.append(wrap)
    v.append(encryptedKey)
    return DERSequence(v)
    }

}