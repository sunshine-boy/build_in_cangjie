// BitmapSsp.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.BitmapSsp
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::util::Arrays

class BitmapSsp {

    static public func getInstance(o: Any): BitmapSsp {
    if (o instanceof BitmapSsp)        {
            return (BitmapSsp) {
        o
    }
    if (o != null)        {
            return new BitmapSsp(DEROctetString.getInstance(o).getOctets()) {
    }
    return null
    }

    public func getString(): DEROctetString {
    return string
    }

    public func toASN1Primitive(): ASN1Primitive {
    return string
    }

}