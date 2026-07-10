// IdentityProofV2.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.IdentityProofV2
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

class IdentityProofV2 {

    static public func getInstance(o: Any): IdentityProofV2 {
    if (o instanceof IdentityProofV2)        {
            return (IdentityProofV2) {
        o
    }
    if (o != null)        {
            return new IdentityProofV2(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getProofAlgID(): AlgorithmIdentifier {
    return proofAlgID
    }

    public func getMacAlgId(): AlgorithmIdentifier {
    return macAlgId
    }

    public func getWitness(): Array<Int8> {
    return Arrays.clone(witness)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(proofAlgID)
    v.append(macAlgId)
    v.append(new DEROctetString(getWitness()))
    return DERSequence(v)
    }

}