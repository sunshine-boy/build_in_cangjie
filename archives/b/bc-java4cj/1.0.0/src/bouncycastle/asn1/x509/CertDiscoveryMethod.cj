// CertDiscoveryMethod.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CertDiscoveryMethod
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Exceptions

class CertDiscoveryMethod {

    static public func byUri(uri: String): CertDiscoveryMethod {
    return new CertDiscoveryMethod(byUri, new DERIA5String(uri))
    }

    static public func byInclusion(certificate: Certificate): CertDiscoveryMethod {
    return CertDiscoveryMethod(byInclusion, certificate)
    }

    static public func byLocalPolicy(): CertDiscoveryMethod {
    return CertDiscoveryMethod(byLocalPolicy, DERNull.INSTANCE)
    }

    static public func getInstance(obj: Any): CertDiscoveryMethod {
    if (obj == null || obj instanceof CertDiscoveryMethod)        {
            return (CertDiscoveryMethod) {
        obj
    }
    var prim: ASN1Primitive
    if (obj instanceof ASN1Encodable)        {
            prim = ((ASN1Encodable)obj).toASN1Primitive() {
    }
    else if (obj instanceof byte[])        {
            try
            {
                prim = ASN1Primitive.fromByteArray((byte[])obj);
            }
            catch (java.io.IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to parse CertDiscoveryMethod: " + e.getMessage(), e);
            }
        }
    else        {
            throw new IllegalArgumentException("unknown object in factory: " + obj.type.getName());
        }
    if (prim instanceof ASN1TaggedObject)        {
            ASN1TaggedObject tagged = (ASN1TaggedObject)prim;
            if (tagged.hasContextTag(byUri))
            {
                return new CertDiscoveryMethod(byUri, ASN1IA5String.getInstance(tagged, false));
            }
            throw new IllegalArgumentException("unknown tag in CertDiscoveryMethod: " + tagged.getTagNo()) {
    }
    if (prim instanceof ASN1Sequence)        {
            return new CertDiscoveryMethod(byInclusion, Certificate.getInstance(prim)) {
    }
    if (prim instanceof ASN1Null)        {
            return new CertDiscoveryMethod(byLocalPolicy, DERNull.INSTANCE) {
    }
    throw new IllegalArgumentException("unknown object in CertDiscoveryMethod: " + prim.type.getName())
    }

    public func getType(): Int64 {
    return type
    }

    public func getUri(): String {
    return (if(type == byUri) { ((ASN1IA5String)value).getString() } else { null })
    }

    public func getCertificate(): Certificate {
    return (if(type == byInclusion) { (value as Certificate) } else { null })
    }

    public func toASN1Primitive(): ASN1Primitive {
    match (type)        {
        case byUri:
            return new DERTaggedObject(false, byUri, value);
        case byInclusion:
            return value.toASN1Primitive();
        case byLocalPolicy:
            return DERNull.INSTANCE;
        default:
            throw new IllegalStateException("invalid CertDiscoveryMethod type: " + type) {
    }
    }

}