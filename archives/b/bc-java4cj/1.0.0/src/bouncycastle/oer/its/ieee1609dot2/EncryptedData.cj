// EncryptedData.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.EncryptedData
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils

class EncryptedData {

    static public func getInstance(o: Any): EncryptedData {
    if (o instanceof EncryptedData)        {
            return (EncryptedData) {
        o
    }
    if (o != null)        {
            return new EncryptedData(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(recipients, ciphertext)
    }

    public func getRecipients(): SequenceOfRecipientInfo {
    return recipients
    }

    public func getCiphertext(): SymmetricCiphertext {
    return ciphertext
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setRecipients(recipients: SequenceOfRecipientInfo): Builder {
    this.recipients = recipients
    return this
    }

    public func setCiphertext(ciphertext: SymmetricCiphertext): Builder {
    this.ciphertext = ciphertext
    return this
    }

    public func createEncryptedData(): EncryptedData {
    return EncryptedData(recipients, ciphertext)
    }

}