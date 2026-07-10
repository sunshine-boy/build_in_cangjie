// SignedData.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SignedData
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashAlgorithm
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature

class SignedData {

    static public func getInstance(src: Any): SignedData {
    if (src instanceof SignedData)        {
            return (SignedData) {
        src
    }
    if (src != null)        {
            return new SignedData(ASN1Sequence.getInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ItsUtils.toSequence(hashId, tbsData, signer, signature)
    }

    public func getHashId(): HashAlgorithm {
    return hashId
    }

    public func getTbsData(): ToBeSignedData {
    return tbsData
    }

    public func getSigner(): SignerIdentifier {
    return signer
    }

    public func getSignature(): Signature {
    return signature
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setHashId(hashId: HashAlgorithm): Builder {
    this.hashId = hashId
    return this
    }

    public func setTbsData(tbsData: ToBeSignedData): Builder {
    this.tbsData = tbsData
    return this
    }

    public func setSigner(signer: SignerIdentifier): Builder {
    this.signer = signer
    return this
    }

    public func setSignature(signature: Signature): Builder {
    this.signature = signature
    return this
    }

    public func createSignedData(): SignedData {
    return SignedData(hashId, tbsData, signer, signature)
    }

}