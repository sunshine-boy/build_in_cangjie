// LaId.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.LaId
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::util::Arrays

class LaId {

    static public func getInstance(o: Any): LaId {
    if (o instanceof LaId)        {
            return (LaId) {
        o
    }
    if (o != null)        {
            return new LaId(DEROctetString.getInstance(o)) {
    }
    return null
    }

    public func assertLength() {
    if (laId.size != 2)        {
            throw new IllegalArgumentException("laId must be 2 octets") {
    }
    }

    public func getLaId(): Array<Int8> {
    return Arrays.clone(laId)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DEROctetString(laId)
    }

}