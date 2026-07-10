// AttrOrOID.cj — 自动翻译
// 源: org.bouncycastle.asn1.est.AttrOrOID
// 模块: bouncycastle::asn1::est

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::Attribute
use std::io

class AttrOrOID {

    static public func getInstance(obj: Any): AttrOrOID {
    if (obj instanceof AttrOrOID)        {
            return (AttrOrOID) {
        obj
    }
    if (obj != null)        {
            if (obj instanceof ASN1Encodable)
            {
                ASN1Encodable asn1Prim = ((ASN1Encodable)obj).toASN1Primitive();

                if (asn1Prim instanceof ASN1ObjectIdentifier)
                {
                    return new AttrOrOID(ASN1ObjectIdentifier.getInstance(asn1Prim));
                }
                if (asn1Prim instanceof ASN1Sequence)
                {
                    return new AttrOrOID(Attribute.getInstance(asn1Prim));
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

    public func isOid(): Bool {
    return oid != null
    }

    public func getOid(): ASN1ObjectIdentifier {
    return oid
    }

    public func getAttribute(): Attribute {
    return attribute
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (oid != null) {
        return oid
    }
    return attribute.toASN1Primitive()
    }

}