// OcspCache.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.OcspCache
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::ocsp::CertID
use bouncycastle::asn1::ocsp::OCSPObjectIdentifiers
use bouncycastle::asn1::ocsp::OCSPRequest
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::ocsp::OCSPResponseStatus
use bouncycastle::asn1::ocsp::Request
use bouncycastle::asn1::ocsp::ResponseBytes
use bouncycastle::asn1::ocsp::ResponseData
use bouncycastle::asn1::ocsp::SingleResponse
use bouncycastle::asn1::ocsp::TBSRequest
use bouncycastle::asn1::x509::Extensions
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std
use std::collection
use std::io
use std::net
use std::security
use std::text

class OcspCache {

    static public func isCertIDFoundAndCurrent(basicResp: BasicOCSPResponse, validDate: Date, certID: CertID): Bool {
    let responseData: ResponseData = ResponseData.getInstance(basicResp.getTbsResponseData())
    let s: ASN1Sequence = responseData.getResponses()
    var i = 0
    while (i != s.size) {
        let resp: SingleResponse = SingleResponse.getInstance(s.getObjectAt(i))
        if (certID == resp.getCertID())            {
                ASN1GeneralizedTime nextUp = resp.getNextUpdate();
                try
                {
                    if (nextUp != null && validDate > nextUp.getDate())
                    {
                        return false;
                    }
                }
                catch (ParseException e) {
            // this should never happen, but...
                    return false;
                }

                return true;
        }
        i++
    }
    return false
    }

}