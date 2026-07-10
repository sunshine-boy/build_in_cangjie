// CMCStatus.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCStatus
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::collection

class CMCStatus {

    static public func getInstance(o: Any): CMCStatus {
    if (o instanceof CMCStatus)        {
            return (CMCStatus) {
        o
    }
    if (o != null)        {
            CMCStatus status = (CMCStatus)range[ASN1Integer.getInstance(o]);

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