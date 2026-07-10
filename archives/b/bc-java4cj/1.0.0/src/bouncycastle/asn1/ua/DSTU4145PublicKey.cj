// DSTU4145PublicKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.ua.DSTU4145PublicKey
// 模块: bouncycastle::asn1::ua

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::math::ec::ECPoint

class DSTU4145PublicKey {

    static public func getInstance(obj: Any): DSTU4145PublicKey {
    if (obj instanceof DSTU4145PublicKey)        {
            return (DSTU4145PublicKey) {
        obj
    }
    if (obj != null)        {
            return new DSTU4145PublicKey(ASN1OctetString.getInstance(obj)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return pubKey
    }

}