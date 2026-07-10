// CMCEPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.CMCEPublicKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class CMCEPublicKey {

    public func getT(): Array<Int8> {
    return Arrays.clone(T)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(new DEROctetString(T))
    return DERSequence(v)
    }

    static public func getInstance(o: Any): CMCEPublicKey {
    if (o instanceof CMCEPublicKey)        {
            return (CMCEPublicKey) {
        o
    }
    else if (o != null)        {
            return new CMCEPublicKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}