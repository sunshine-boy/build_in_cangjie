// ASN1ObjectDescriptor.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1ObjectDescriptor
// 模块: bouncycastle::asn1

use bouncycastle::util::Exceptions
use std::io

class ASN1ObjectDescriptor {

    static public func getInstance(obj: Any): ASN1ObjectDescriptor {
    if (obj == null || obj instanceof ASN1ObjectDescriptor)        {
            return (ASN1ObjectDescriptor) {
        obj
    }
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1ObjectDescriptor)
            {
                return (ASN1ObjectDescriptor)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return (ASN1ObjectDescriptor)TYPE.fromByteArray((byte[])obj);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct object descriptor from byte[]", e);
            }
        }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1ObjectDescriptor {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1ObjectDescriptor)
    }

    public func getBaseGraphicString(): ASN1GraphicString {
    return baseGraphicString
    }

    public func hashCode(): Int64 {
    return ~baseGraphicString.hash()
    }

}