// AttributeCertificateInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AttributeCertificateInfo
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence

class AttributeCertificateInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): AttributeCertificateInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getHolder(): Holder {
    return holder
    }

    public func getIssuer(): AttCertIssuer {
    return issuer
    }

    public func getSignature(): AlgorithmIdentifier {
    return signature
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getAttrCertValidityPeriod(): AttCertValidityPeriod {
    return attrCertValidityPeriod
    }

    public func getAttributes(): ASN1Sequence {
    return attributes
    }

    public func getIssuerUniqueID(): ASN1BitString {
    return issuerUniqueID
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(9)
    if (!version.hasValue(0))        {
            v.add(version) {
    }
    v.append(holder)
    v.append(issuer)
    v.append(signature)
    v.append(serialNumber)
    v.append(attrCertValidityPeriod)
    v.append(attributes)
    if (issuerUniqueID != null)        {
            v.add(issuerUniqueID) {
    }
    if (extensions != null)        {
            v.add(extensions) {
    }
    return DERSequence(v)
    }

}