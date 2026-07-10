// CMCFailInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCFailInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::collection

class CMCFailInfo {

    static public func getInstance(o: Any): CMCFailInfo {
    if (o instanceof CMCFailInfo)        {
            return (CMCFailInfo) {
        o
    }
    if (o != null)        {
            CMCFailInfo status = (CMCFailInfo)range[ASN1Integer.getInstance(o]);

            if (status != null)
            {
                return status;
            }

            throw new IllegalArgumentException("unknown object in getInstance(): " + o.type.getName()) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

}