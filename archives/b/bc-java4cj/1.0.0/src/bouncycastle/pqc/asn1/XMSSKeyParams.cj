// XMSSKeyParams.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.XMSSKeyParams
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class XMSSKeyParams {

    static public func getInstance(o: Any): XMSSKeyParams {
    if (o instanceof XMSSKeyParams)        {
            return (XMSSKeyParams) {
        o
    }
    else if (o != null)        {
            return new XMSSKeyParams(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getHeight(): Int64 {
    return height
    }

    public func getTreeDigest(): AlgorithmIdentifier {
    return treeDigest
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(version)
    v.append(height)
    v.append(treeDigest)
    return DERSequence(v)
    }

}