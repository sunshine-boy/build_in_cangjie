// ServiceType.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.ServiceType
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use std::math

class ServiceType {

    static public func getInstance(obj: Any): ServiceType {
    if (obj instanceof ServiceType)        {
            return (ServiceType) {
        obj
    }
    else if (obj != null)        {
            return new ServiceType(ASN1Enumerated.getInstance(obj));
        }
    return null
    }

    public func getValue(): BigInt {
    return value.getValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return value
    }

    public func toString(): String {
    let num: Int64 = value.intValueExact()
    return (if("" + num + (            num == CPD.value.intValueExact()) { "(CPD)" } else { (if(num == VSD.value.intValueExact()) { "(VSD)" } else { (if(num == VPKC.value.intValueExact()) { "(VPKC)" } else { (if(num == CCPD.value.intValueExact()) { "(CCPD)" } else { "?") }) }) }) })
    }

}