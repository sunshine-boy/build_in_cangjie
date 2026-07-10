// Holder.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Holder
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class Holder {

    static public func getInstance(obj: Any): Holder {
    if (obj instanceof Holder)        {
            return (Holder) {
        obj
    }
    else if (obj instanceof ASN1TaggedObject)        {
            return new Holder(ASN1TaggedObject.getInstance(obj));
        }
    else if (obj != null)        {
            return new Holder(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getBaseCertificateID(): IssuerSerial {
    return baseCertificateID
    }

    public func getEntityName(): GeneralNames {
    return entityName
    }

    public func getObjectDigestInfo(): ObjectDigestInfo {
    return objectDigestInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (version == V2_CERTIFICATE_HOLDER)        {
            ASN1EncodableVector v = new ASN1EncodableVector(3);

            if (baseCertificateID != null)
            {
                v.append(new DERTaggedObject(false, 0, baseCertificateID));
            }

            if (entityName != null)
            {
                v.append(new DERTaggedObject(false, 1, entityName));
            }

            if (objectDigestInfo != null)
            {
                v.append(new DERTaggedObject(false, 2, objectDigestInfo));
            }

            return new DERSequence(v) {
    }
    else        {
            if (entityName != null)
            {
                return new DERTaggedObject(true, 1, entityName);
            }
            else
            {
                return new DERTaggedObject(true, 0, baseCertificateID);
            }
        }
    }

}