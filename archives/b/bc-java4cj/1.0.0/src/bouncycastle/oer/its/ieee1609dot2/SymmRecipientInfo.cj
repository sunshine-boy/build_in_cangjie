// SymmRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SymmRecipientInfo
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class SymmRecipientInfo {

    static public func getInstance(o: Any): SymmRecipientInfo {
    if (o instanceof SymmRecipientInfo)        {
            return (SymmRecipientInfo) {
        o
    }
    if (o != null)        {
            return new SymmRecipientInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRecipientId(): HashedId {
    return recipientId
    }

    public func getEncKey(): SymmetricCiphertext {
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

    public func setEncKey(encKey: SymmetricCiphertext): Builder {
    this.encKey = encKey
    return this
    }

    public func createSymmRecipientInfo(): SymmRecipientInfo {
    return SymmRecipientInfo(recipientId, encKey)
    }

}