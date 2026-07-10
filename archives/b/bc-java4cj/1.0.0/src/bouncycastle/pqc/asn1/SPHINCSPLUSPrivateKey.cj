// SPHINCSPLUSPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.SPHINCSPLUSPrivateKey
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

class SPHINCSPLUSPrivateKey {

    public func getVersion(): Int64 {
    return version
    }

    public func getSkseed(): Array<Int8> {
    return Arrays.clone(skseed)
    }

    public func getSkprf(): Array<Int8> {
    return Arrays.clone(skprf)
    }

    public func getPublicKey(): SPHINCSPLUSPublicKey {
    return PublicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(version)
    v.append(new DEROctetString(skseed))
    v.append(new DEROctetString(skprf))
    // todo optional publickey
    publickey        if(PublicKey != null)        {
            v.append(new SPHINCSPLUSPublicKey(PublicKey.getPkseed(), PublicKey.getPkroot()));
        }
    return DERSequence(v)
    }

    static public func getInstance(o: Any): SPHINCSPLUSPrivateKey {
    if (o instanceof SPHINCSPLUSPrivateKey)        {
            return (SPHINCSPLUSPrivateKey) {
        o
    }
    else if (o != null)        {
            return new SPHINCSPLUSPrivateKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}