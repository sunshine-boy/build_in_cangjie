// KemOtherInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.KemOtherInfo
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class KemOtherInfo {

    static public func getInstance(o: Any): KemOtherInfo {
    if (o instanceof KemOtherInfo)        {
            return (KemOtherInfo) {
        o
    }
    if (o != null)        {
            return new KemOtherInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getTransactionID(): ASN1OctetString {
    return transactionID
    }

    public func getSenderNonce(): ASN1OctetString {
    return senderNonce
    }

    public func getRecipNonce(): ASN1OctetString {
    return recipNonce
    }

    public func getLen(): ASN1Integer {
    return len
    }

    public func getMac(): AlgorithmIdentifier {
    return mac
    }

    public func getCt(): ASN1OctetString {
    return ct
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(7)
    v.append(staticString)
    addOptional(v, 0, transactionID)
    addOptional(v, 1, senderNonce)
    addOptional(v, 2, recipNonce)
    v.append(len)
    v.append(mac)
    v.append(ct)
    return DERSequence(v)
    }

    static public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

    static public func tryGetTagged(seq: ASN1Sequence, seqPos: Int64): ASN1TaggedObject {
    let element: ASN1Encodable = seq.getObjectAt(seqPos)
    return (if((element is ASN1TaggedObject)) { (element as ASN1TaggedObject) } else { null })
    }

}