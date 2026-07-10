// AttCertIssuer.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AttCertIssuer
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class AttCertIssuer {

    static public func getInstance(obj: Any): AttCertIssuer {
    if (obj == null || obj instanceof AttCertIssuer)        {
            return (AttCertIssuer) {
        obj
    }
    else if (obj instanceof V2Form)        {
            return new AttCertIssuer(V2Form.getInstance(obj));
        }
    else if (obj instanceof GeneralNames)        {
            return new AttCertIssuer((GeneralNames)obj);
        }
    else if (obj instanceof ASN1TaggedObject)        {
            return new AttCertIssuer(V2Form.getInstance((ASN1TaggedObject)obj, false));
        }
    else if (obj instanceof ASN1Sequence)        {
            return new AttCertIssuer(GeneralNames.getInstance(obj));
        }
    throw new IllegalArgumentException("unknown object in factory: " + obj.type.getName())
    }

    public func getIssuer(): ASN1Encodable {
    return obj
    }

    public func toASN1Primitive(): ASN1Primitive {
    return choiceObj
    }

}