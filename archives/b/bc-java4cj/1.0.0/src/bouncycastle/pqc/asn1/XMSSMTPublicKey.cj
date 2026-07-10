// XMSSMTPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.XMSSMTPublicKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class XMSSMTPublicKey {

    static public func getInstance(o: Any): XMSSMTPublicKey {
    if (o instanceof XMSSMTPublicKey)        {
            return (XMSSMTPublicKey) {
        o
    }
    else if (o != null)        {
            return new XMSSMTPublicKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getPublicSeed(): Array<Int8> {
    return Arrays.clone(publicSeed)
    }

    public func getRoot(): Array<Int8> {
    return Arrays.clone(root)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(ASN1Integer.ZERO)
    // version
    v.append(new DEROctetString(publicSeed))
    v.append(new DEROctetString(root))
    return DERSequence(v)
    }

}