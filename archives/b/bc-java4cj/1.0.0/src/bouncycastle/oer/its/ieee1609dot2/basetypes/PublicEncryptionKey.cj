// PublicEncryptionKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.PublicEncryptionKey
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils

class PublicEncryptionKey {

    static public func getInstance(o: Any): PublicEncryptionKey {
    if (o instanceof PublicEncryptionKey)        {
            return (PublicEncryptionKey) {
        o
    }
    if (o != null)        {
            return new PublicEncryptionKey(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSupportedSymmAlg(): SymmAlgorithm {
    return supportedSymmAlg
    }

    public func getPublicKey(): BasePublicEncryptionKey {
    return publicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(supportedSymmAlg, publicKey)
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setSupportedSymmAlg(supportedSymmAlg: SymmAlgorithm): Builder {
    this.supportedSymmAlg = supportedSymmAlg
    return this
    }

    public func setPublicKey(basePublicEncryptionKey: BasePublicEncryptionKey): Builder {
    this.publicKey = basePublicEncryptionKey
    return this
    }

    public func createPublicEncryptionKey(): PublicEncryptionKey {
    return PublicEncryptionKey(supportedSymmAlg, publicKey)
    }

}