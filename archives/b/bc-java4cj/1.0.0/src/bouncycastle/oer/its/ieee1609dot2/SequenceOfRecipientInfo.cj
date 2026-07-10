// SequenceOfRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SequenceOfRecipientInfo
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SequenceOfRecipientInfo {

    static public func getInstance(object: Any): SequenceOfRecipientInfo {
    if (object instanceof SequenceOfRecipientInfo)        {
            return (SequenceOfRecipientInfo) {
        object
    }
    if (object != null)        {
            return new SequenceOfRecipientInfo(ASN1Sequence.getInstance(object)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    for (info in recipientInfos) {
        v.append(info)
    }
    return DERSequence(v)
    }

    public func getRecipientInfos(): RecipientInfo {
    return recipientInfos
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRecipientInfos(recipientInfos: RecipientInfo): Builder {
    this.recipientInfos = recipientInfos
    return this
    }

    public func addRecipients(items: RecipientInfo...): Builder {
    if (recipientInfos == null)            {
                recipientInfos = new ArrayList<RecipientInfo>() {
    }
    recipientInfos.appendAll([items])
    return this
    }

    public func createSequenceOfRecipientInfo(): SequenceOfRecipientInfo {
    return SequenceOfRecipientInfo(recipientInfos)
    }

}