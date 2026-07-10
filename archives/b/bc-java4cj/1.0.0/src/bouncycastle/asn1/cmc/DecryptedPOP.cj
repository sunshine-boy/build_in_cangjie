// DecryptedPOP.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.DecryptedPOP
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

class DecryptedPOP {

    static public func getInstance(o: Any): DecryptedPOP {
    if (o instanceof DecryptedPOP)        {
            return (DecryptedPOP) {
        o
    }
    if (o != null)        {
            return new DecryptedPOP(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getBodyPartID(): BodyPartID {
    return bodyPartID
    }

    public func getThePOPAlgID(): AlgorithmIdentifier {
    return thePOPAlgID
    }

    public func getThePOP(): Array<Int8> {
    return Arrays.clone(thePOP)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(bodyPartID)
    v.append(thePOPAlgID)
    v.append(new DEROctetString(thePOP))
    return DERSequence(v)
    }

}