// PopLinkWitnessV2.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.PopLinkWitnessV2
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class PopLinkWitnessV2 {

    static public func getInstance(o: Any): PopLinkWitnessV2 {
    if (o instanceof PopLinkWitnessV2)        {
            return (PopLinkWitnessV2) {
        o
    }
    if (o != null)        {
            return new PopLinkWitnessV2(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getKeyGenAlgorithm(): AlgorithmIdentifier {
    return keyGenAlgorithm
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return macAlgorithm
    }

    public func getWitness(): Array<Int8> {
    return Arrays.clone(witness)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(keyGenAlgorithm)
    v.append(macAlgorithm)
    v.append(new DEROctetString(getWitness()))
    return DERSequence(v)
    }

}