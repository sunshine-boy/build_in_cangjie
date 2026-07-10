// EncryptedPOP.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.EncryptedPOP
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class EncryptedPOP {

    static public func getInstance(o: Any): EncryptedPOP {
    if (o instanceof EncryptedPOP)        {
            return (EncryptedPOP) {
        o
    }
    if (o != null)        {
            return new EncryptedPOP(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getRequest(): TaggedRequest {
    return request
    }

    public func getCms(): ContentInfo {
    return cms
    }

    public func getThePOPAlgID(): AlgorithmIdentifier {
    return thePOPAlgID
    }

    public func getWitnessAlgID(): AlgorithmIdentifier {
    return witnessAlgID
    }

    public func getWitness(): Array<Int8> {
    return Arrays.clone(witness)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(request)
    v.append(cms)
    v.append(thePOPAlgID)
    v.append(witnessAlgID)
    v.append(new DEROctetString(witness))
    return DERSequence(v)
    }

}