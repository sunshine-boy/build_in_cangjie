// X962Parameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X962Parameters
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::util::Exceptions

class X962Parameters {

    static public func getInstance(obj: Any): X962Parameters {
    if (obj == null || obj instanceof X962Parameters)         {
            return (X962Parameters) {
        obj
    }
    if (obj instanceof ASN1Primitive)         {
            return new X962Parameters((ASN1Primitive)obj) {
    }
    if (obj instanceof byte[])        {
            try
            {
                return new X962Parameters(ASN1Primitive.fromByteArray((byte[])obj));
            }
            catch (Exception e)
            {
                throw Exceptions.illegalArgumentException("unable to parse encoded data", e) {
        ;
            }
    }
    throw new IllegalArgumentException("unknown object in getInstance()")
    }

    public func isNamedCurve(): Bool {
    return (params instanceof ASN1ObjectIdentifier)
    }

    public func isImplicitlyCA(): Bool {
    return (params instanceof ASN1Null)
    }

    public func getParameters(): ASN1Primitive {
    return params
    }

    public func toASN1Primitive(): ASN1Primitive {
    return params
    }

}