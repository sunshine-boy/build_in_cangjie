// CMCEPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.CMCEPrivateKey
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

class CMCEPrivateKey {

    public func getVersion(): Int64 {
    return version
    }

    public func getDelta(): Array<Int8> {
    return Arrays.clone(delta)
    }

    public func getC(): Array<Int8> {
    return Arrays.clone(C)
    }

    public func getG(): Array<Int8> {
    return Arrays.clone(g)
    }

    public func getAlpha(): Array<Int8> {
    return Arrays.clone(alpha)
    }

    public func getS(): Array<Int8> {
    return Arrays.clone(s)
    }

    public func getPublicKey(): CMCEPublicKey {
    return PublicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(version)
    v.append(new DEROctetString(delta))
    v.append(new DEROctetString(C))
    v.append(new DEROctetString(g))
    v.append(new DEROctetString(alpha))
    v.append(new DEROctetString(s))
    // todo optional publickey
    publickey        if(PublicKey != null)        {
            v.append(new CMCEPublicKey(PublicKey.getT()));
        }
    return DERSequence(v)
    }

    static public func getInstance(o: Any): CMCEPrivateKey {
    if (o instanceof CMCEPrivateKey)        {
            return (CMCEPrivateKey) {
        o
    }
    else if (o != null)        {
            return new CMCEPrivateKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}