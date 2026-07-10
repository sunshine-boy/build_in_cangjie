// ObjectStoreIntegrityCheck.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.ObjectStoreIntegrityCheck
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use std::io

class ObjectStoreIntegrityCheck {

    static public func getInstance(o: Any): ObjectStoreIntegrityCheck {
    if (o instanceof ObjectStoreIntegrityCheck)        {
            return (ObjectStoreIntegrityCheck) {
        o
    }
    else if (o instanceof byte[])        {
            try
            {
                return new ObjectStoreIntegrityCheck(ASN1Primitive.fromByteArray((byte[])o));
            }
            catch (IOException e)
            {
                throw new IllegalArgumentException("Unable to parse integrity check details.");
            }
        }
    else if (o != null)        {
            return new ObjectStoreIntegrityCheck((ASN1Encodable)(o));
        }
    return null
    }

    public func getType(): Int64 {
    return type
    }

    public func getIntegrityCheck(): ASN1Object {
    return integrityCheck
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (integrityCheck instanceof SignatureCheck)        {
            return new DERTaggedObject(0, integrityCheck) {
    }
    return integrityCheck.toASN1Primitive()
    }

}