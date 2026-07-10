// Target.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Target
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class Target {

    static public func getInstance(obj: Any): Target {
    if (obj == null || obj instanceof Target)        {
            return (Target) {
        obj
    }
    else if (obj instanceof ASN1TaggedObject)        {
            return new Target((ASN1TaggedObject)obj);
        }
    throw new IllegalArgumentException("unknown object in factory: "            + obj.type)
    }

    public func getTargetGroup(): GeneralName {
    return targGroup
    }

    public func getTargetName(): GeneralName {
    return targName
    }

    public func toASN1Primitive(): ASN1Primitive {
    // GeneralName is a choice already so most be explicitly tagged
    y tagged        if (targName != null)        {
            return new DERTaggedObject(true, 0, targName);
        }
    else        {
            return new DERTaggedObject(true, 1, targGroup);
        }
    }

}