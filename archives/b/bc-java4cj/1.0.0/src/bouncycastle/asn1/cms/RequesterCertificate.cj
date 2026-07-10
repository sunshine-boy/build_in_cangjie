// RequesterCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.RequesterCertificate
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers

class RequesterCertificate {

    static public func getInstance(obj: Any): RequesterCertificate {
    if (obj instanceof RequesterCertificate)        {
            return (RequesterCertificate) {
        obj
    }
    if (obj != null)        {
            return new RequesterCertificate(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getCertID(): IssuerAndSerialNumber {
    return certID
    }

    public func getRequestTime(): BinaryTime {
    return requestTime
    }

    public func getLocationInfo(): Array<String> {
    let uris: Array<String> = Array<String>(locationInfo.size)
    for (i in 0..uris.size) {
        uris[i] = ASN1IA5String.getInstance(locationInfo.getObjectAt(i)).getString()
    }
    return uris
    }

    public func getSignature(): ASN1BitString {
    return signature
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(certID)
    v.append(requestTime)
    v.append(locationInfo)
    v.append(signature)
    return DERSequence(v)
    }

}