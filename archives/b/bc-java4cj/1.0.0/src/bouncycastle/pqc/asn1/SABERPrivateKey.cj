// SABERPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.SABERPrivateKey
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

class SABERPrivateKey {

    public func getVersion(): Int64 {
    return version
    }

    public func getZ(): Array<Int8> {
    return z
    }

    public func getS(): Array<Int8> {
    return s
    }

    public func getHpk(): Array<Int8> {
    return hpk
    }

    public func getPublicKey(): SABERPublicKey {
    return PublicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(version)
    v.append(new DEROctetString(z))
    v.append(new DEROctetString(s))
    //todo optinal pubkey
    //v.add(new SABERPublicKey(PublicKey.getT()));
    l pubkeyetT()));        v.append(new DEROctetString(hpk));        return new DERSequence(v)
    }

    static public func getInstance(o: Any): SABERPrivateKey {
    if (o instanceof SABERPrivateKey)        {
            return (SABERPrivateKey) {
        o
    }
    else if (o != null)        {
            return new SABERPrivateKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}