// FalconPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.FalconPrivateKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class FalconPrivateKey {

    public func getVersion(): Int64 {
    return version
    }

    public func getf(): Array<Int8> {
    return Arrays.clone(f)
    }

    public func getF(): Array<Int8> {
    return Arrays.clone(F)
    }

    public func getPublicKey(): FalconPublicKey {
    return publicKey
    }

    public func getG(): Array<Int8> {
    return Arrays.clone(g)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(version)
    v.append(new DEROctetString(f))
    v.append(new DEROctetString(g))
    v.append(new DEROctetString(F))
    // todo optional publickey
    publickey        if(publicKey != null)        {
            v.append(new FalconPublicKey(publicKey.getH()));
        }
    return DERSequence(v)
    }

    static public func getInstance(o: Any): FalconPrivateKey {
    if (o instanceof FalconPrivateKey)        {
            return (FalconPrivateKey) {
        o
    }
    else if (o != null)        {
            return new FalconPrivateKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}