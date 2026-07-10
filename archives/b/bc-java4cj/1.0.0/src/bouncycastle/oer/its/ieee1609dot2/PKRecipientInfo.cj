// PKRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.PKRecipientInfo
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class PKRecipientInfo {

    static public func getInstance(object: Any): PKRecipientInfo {
    if (object instanceof PKRecipientInfo)        {
            return (PKRecipientInfo) {
        object
    }
    if (object != null)        {
            return new PKRecipientInfo(ASN1Sequence.getInstance(object)) {
    }
    return null
    }

    public func getRecipientId(): HashedId {
    return recipientId
    }

    public func getEncKey(): EncryptedDataEncryptionKey {
    return encKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(recipientId, encKey)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRecipientId(recipientId: HashedId8): Builder {
    this.recipientId = recipientId
    return this
    }

    public func setEncKey(encKey: EncryptedDataEncryptionKey): Builder {
    this.encKey = encKey
    return this
    }

    public func createPKRecipientInfo(): PKRecipientInfo {
    return PKRecipientInfo(recipientId, encKey)
    }

}