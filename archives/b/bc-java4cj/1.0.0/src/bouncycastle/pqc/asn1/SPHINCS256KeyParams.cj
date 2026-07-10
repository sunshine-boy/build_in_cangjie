// SPHINCS256KeyParams.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.SPHINCS256KeyParams
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class SPHINCS256KeyParams {

    static public func getInstance(o: Any): SPHINCS256KeyParams {
    if (o instanceof SPHINCS256KeyParams)        {
            return (SPHINCS256KeyParams) {
        o
    }
    else if (o != null)        {
            return new SPHINCS256KeyParams(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getTreeDigest(): AlgorithmIdentifier {
    return treeDigest
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(version)
    v.append(treeDigest)
    return DERSequence(v)
    }

}