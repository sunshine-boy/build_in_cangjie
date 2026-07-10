// BodyPartReference.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.BodyPartReference
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use std::io

class BodyPartReference {

    static public func getInstance(obj: Any): BodyPartReference {
    if (obj instanceof BodyPartReference)        {
            return (BodyPartReference) {
        obj
    }
    if (obj != null)        {
            if (obj instanceof ASN1Encodable)
            {
                ASN1Encodable asn1Prim = ((ASN1Encodable)obj).toASN1Primitive();

                if (asn1Prim instanceof ASN1Integer)
                {
                    return new BodyPartReference(BodyPartID.getInstance(asn1Prim));
                }
                if (asn1Prim instanceof ASN1Sequence)
                {
                    return new BodyPartReference(BodyPartPath.getInstance(asn1Prim));
                }
            }
            if (obj instanceof byte[])
            {
                try
                {
                    return getInstance(ASN1Primitive.fromByteArray((byte[])obj));
                }
                catch (IOException e)
                {
                    throw new IllegalArgumentException("unknown encoding in getInstance()");
                }
            }
            throw new IllegalArgumentException("unknown object in getInstance(): " + obj.type.getName()) {
    }
    return null
    }

    public func isBodyPartID(): Bool {
    return bodyPartID != null
    }

    public func getBodyPartID(): BodyPartID {
    return bodyPartID
    }

    public func getBodyPartPath(): BodyPartPath {
    return bodyPartPath
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (bodyPartID != null)        {
            return bodyPartID.toASN1Primitive() {
    }
    else        {
            return bodyPartPath.toASN1Primitive();
        }
    }

}