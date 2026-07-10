// DVCSRequest.cj — 自动翻译
// 源: org.bouncycastle.dvcs.DVCSRequest
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::SignedData
use bouncycastle::asn1::dvcs::DVCSObjectIdentifiers
use bouncycastle::asn1::dvcs::ServiceType
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cms::CMSSignedData

class DVCSRequest {

    public func getContent(): ASN1Encodable {
    return asn1
    }

    public func getRequestInfo(): DVCSRequestInfo {
    return reqInfo
    }

    public func getData(): DVCSRequestData {
    return data
    }

    public func getTransactionIdentifier(): GeneralName {
    return asn1.getTransactionIdentifier()
    }

}