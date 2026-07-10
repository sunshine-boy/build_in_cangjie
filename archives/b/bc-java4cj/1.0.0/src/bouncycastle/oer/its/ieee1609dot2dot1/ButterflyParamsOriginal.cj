// ButterflyParamsOriginal.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2dot1.ButterflyParamsOriginal
// 模块: bouncycastle::oer::its::ieee1609dot2dot1

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey

class ButterflyParamsOriginal {

    static public func getInstance(o: Any): ButterflyParamsOriginal {
    if (o instanceof ButterflyParamsOriginal)        {
            return (ButterflyParamsOriginal) {
        o
    }
    if (o != null)        {
            return new ButterflyParamsOriginal(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(            new ASN1Encodable[]{
                signingExpansion, encryptionKey, encryptionExpansion}
    )
    }

    public func getSigningExpansion(): ButterflyExpansion {
    return signingExpansion
    }

    public func getEncryptionKey(): PublicEncryptionKey {
    return encryptionKey
    }

    public func getEncryptionExpansion(): ButterflyExpansion {
    return encryptionExpansion
    }

    public func setSigningExpansion(signingExpansion: ButterflyExpansion): Builder {
    this.signingExpansion = signingExpansion
    return this
    }

    public func setEncryptionKey(encryptionKey: PublicEncryptionKey): Builder {
    this.encryptionKey = encryptionKey
    return this
    }

    public func setEncryptionExpansion(encryptionExpansion: ButterflyExpansion): Builder {
    this.encryptionExpansion = encryptionExpansion
    return this
    }

    public func createButterflyParamsOriginal(): ButterflyParamsOriginal {
    return ButterflyParamsOriginal(signingExpansion, encryptionKey, encryptionExpansion)
    }

}