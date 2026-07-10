// ExtId.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi103097.extension.ExtId
// 模块: bouncycastle::oer::its::etsi103097::extension

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use std::math

class ExtId {

    public func getExtId(): BigInt {
    return extId
    }

    static public func getInstance(object: Any): ExtId {
    if (object instanceof ExtId)        {
            return (ExtId) {
        object
    }
    if (object != null)        {
            return new ExtId(ASN1Integer.getInstance(object)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ASN1Integer(extId)
    }

}