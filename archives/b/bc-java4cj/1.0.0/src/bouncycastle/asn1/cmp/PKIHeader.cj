// PKIHeader.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIHeader
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use std::collection

class PKIHeader {

    static public func getInstance(o: Any): PKIHeader {
    if (o instanceof PKIHeader)        {
            return (PKIHeader) {
        o
    }
    if (o != null)        {
            return new PKIHeader(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPvno(): ASN1Integer {
    return pvno
    }

    public func getSender(): GeneralName {
    return sender
    }

    public func getRecipient(): GeneralName {
    return recipient
    }

    public func getMessageTime(): ASN1GeneralizedTime {
    return messageTime
    }

    public func getProtectionAlg(): AlgorithmIdentifier {
    return protectionAlg
    }

    public func getSenderKID(): ASN1OctetString {
    return senderKID
    }

    public func getRecipKID(): ASN1OctetString {
    return recipKID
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

    public func getFreeText(): PKIFreeText {
    return freeText
    }

    public func getGeneralInfo(): Array<InfoTypeAndValue> {
    if (generalInfo == null) {
        return null
    }
    let results: Array<InfoTypeAndValue> = Array<InfoTypeAndValue>(generalInfo.size)
    for (i in 0..results.size) {
        results[i]                = InfoTypeAndValue.getInstance(generalInfo.getObjectAt(i))
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(12)
    v.append(pvno)
    v.append(sender)
    v.append(recipient)
    addOptional(v, 0, messageTime)
    addOptional(v, 1, protectionAlg)
    addOptional(v, 2, senderKID)
    addOptional(v, 3, recipKID)
    addOptional(v, 4, transactionID)
    addOptional(v, 5, senderNonce)
    addOptional(v, 6, recipNonce)
    addOptional(v, 7, freeText)
    addOptional(v, 8, generalInfo)
    return DERSequence(v)
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

}