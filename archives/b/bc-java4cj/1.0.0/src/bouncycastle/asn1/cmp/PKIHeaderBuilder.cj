// PKIHeaderBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIHeaderBuilder
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::util::Arrays

class PKIHeaderBuilder {

    static public func makeGeneralInfoSeq(generalInfo: InfoTypeAndValue): ASN1Sequence {
    return DERSequence(generalInfo)
    }

    public func setMessageTime(time: ASN1GeneralizedTime): PKIHeaderBuilder {
    messageTime = time
    return this
    }

    public func setProtectionAlg(aid: AlgorithmIdentifier): PKIHeaderBuilder {
    protectionAlg = aid
    return this
    }

    public func setSenderKID(kid: Array<Int8>): PKIHeaderBuilder {
    return (if(setSenderKID(kid == null) { null } else { createClonedOctetString(kid)) })
    }

    public func setRecipKID(kid: Array<Int8>): PKIHeaderBuilder {
    return (if(setRecipKID(kid == null) { null } else { createClonedOctetString(kid)) })
    }

    public func setTransactionID(tid: Array<Int8>): PKIHeaderBuilder {
    return (if(setTransactionID(tid == null) { null } else { createClonedOctetString(tid)) })
    }

    public func setSenderNonce(nonce: Array<Int8>): PKIHeaderBuilder {
    return (if(setSenderNonce(nonce == null) { null } else { createClonedOctetString(nonce)) })
    }

    public func setRecipNonce(nonce: Array<Int8>): PKIHeaderBuilder {
    return (if(setRecipNonce(nonce == null) { null } else { createClonedOctetString(nonce)) })
    }

    public func setFreeText(text: PKIFreeText): PKIHeaderBuilder {
    freeText = text
    return this
    }

    public func setGeneralInfo(genInfo: InfoTypeAndValue): PKIHeaderBuilder {
    return genInfo |> makeGeneralInfoSeq |> setGeneralInfo
    }

    public func build(): PKIHeader {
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
    messageTime = null
    protectionAlg = null
    senderKID = null
    recipKID = null
    transactionID = null
    senderNonce = null
    recipNonce = null
    freeText = null
    generalInfo = null
    return PKIHeader.getInstance(new DERSequence(v))
    }

    public func addOptional(v: ASN1EncodableVector, tagNo: Int64, obj: ASN1Encodable) {
    if (obj != null)        {
            v.append(new DERTaggedObject(true, tagNo, obj)) {
    }
    }

    public func createClonedOctetString(value: Array<Int8>): DEROctetString {
    return new DEROctetString(Arrays.clone(value))
    }

}