// SMIMECapability.cj — 自动翻译
// 源: org.bouncycastle.asn1.smime.SMIMECapability
// 模块: bouncycastle::asn1::smime

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers

class SMIMECapability {

    static public func getInstance(obj: Any): SMIMECapability {
    if (obj == null || obj instanceof SMIMECapability)        {
            return (SMIMECapability) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new SMIMECapability((ASN1Sequence)obj) {
    }
    throw Error("Invalid SMIMECapability")
    }

    public func getCapabilityID(): ASN1ObjectIdentifier {
    return capabilityID
    }

    public func getParameters(): ASN1Encodable {
    return parameters
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(capabilityID)
    if (parameters != null)        {
            v.add(parameters) {
    }
    return DERSequence(v)
    }

}