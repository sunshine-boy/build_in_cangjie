// POPOSigningKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.POPOSigningKey
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::AlgorithmIdentifier

class POPOSigningKey {

    static public func getInstance(o: Any): POPOSigningKey {
    if (o instanceof POPOSigningKey)        {
            return (POPOSigningKey) {
        o
    }
    if (o != null)        {
            return new POPOSigningKey(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPoposkInput(): POPOSigningKeyInput {
    return poposkInput
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithmIdentifier
    }

    public func getSignature(): ASN1BitString {
    return signature
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (poposkInput != null)        {
            v.append(new DERTaggedObject(false, 0, poposkInput)) {
    }
    v.append(algorithmIdentifier)
    v.append(signature)
    return DERSequence(v)
    }

}