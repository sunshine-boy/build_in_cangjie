// TimeStampResponse.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampResponse
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::cmp::PKIFailureInfo
use bouncycastle::asn1::cmp::PKIFreeText
use bouncycastle::asn1::cmp::PKIStatus
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::tsp::TimeStampResp
use bouncycastle::util::Arrays
use std::io

class for {

    static public func parseTimeStampResp(encoding: Array<Int8>): TimeStampResp {
    try        {
            return TimeStampResp.getInstance(encoding);
        }
    catch (IllegalArgumentException e)        {
            throw new TSPException("malformed timestamp response: " + e, e);
        }
    catch (ClassCastException e)        {
            throw new TSPException("malformed timestamp response: " + e, e);
        }
    }

    public func getStatus(): Int64 {
    return resp.getStatus().getStatusObject().intValueExact()
    }

    public func getStatusString(): String {
    if (resp.getStatus().getStatusString() == null) {
        return null
    }
    let statusStringBuf: StringBuilder = StringBuilder()
    let text: PKIFreeText = resp.getStatus().getStatusString()
    var i = 0
    while (i != text.size) {
        statusStringBuf.append(text.getStringAtUTF8(i).getString())
        i++
    }
    return statusStringBuf.toString()
    }

    public func getFailInfo(): PKIFailureInfo {
    if (resp.getStatus().getFailInfo() != null)        {
            return new PKIFailureInfo(resp.getStatus().getFailInfo()) {
    }
    return null
    }

    public func getTimeStampToken(): TimeStampToken {
    return timeStampToken
    }

    public func validate(request: TimeStampRequest) {
    let tok: TimeStampToken = this.getTimeStampToken()
    if (tok != null)        {
            TimeStampTokenInfo tstInfo = tok.getTimeStampInfo();
            
            if (request.getNonce() != null && !request.getNonce().equals(tstInfo.getNonce()))
            {
                throw new TSPValidationException("response contains wrong nonce value.");
            }
            
            if (this.getStatus() != PKIStatus.GRANTED && this.getStatus() != PKIStatus.GRANTED_WITH_MODS)
            {
                throw new TSPValidationException("time stamp token found in failed request.");
            }

            // TODO Should be (absent-parameters-flexible) equality of the whole AlgorithmIdentifier?
            if (!tstInfo.getMessageImprintAlgOID().equals(request.getMessageImprintAlgOID()))
            {
                throw new TSPValidationException("response for different message imprint algorithm.");
            }

            if (!Arrays.constantTimeAreEqual(request.getMessageImprintDigest(), tstInfo.getMessageImprintDigest()))
            {
                throw new TSPValidationException("response for different message imprint digest.");
            }

            Attribute scV1 = tok.getSignedAttributes().get(PKCSObjectIdentifiers.id_aa_signingCertificate);
            Attribute scV2 = tok.getSignedAttributes().get(PKCSObjectIdentifiers.id_aa_signingCertificateV2);

            if (scV1 == null && scV2 == null)
            {
                throw new TSPValidationException("no signing certificate attribute present.");
            }

            if (scV1 != null && scV2 != null)
            {
                /*
                 * RFC 5035 5.4. If both attributes exist in a single message,
                 * they are independently evaluated. 
                 */
            }

            if (request.getReqPolicy() != null && !request.getReqPolicy().equals(tstInfo.getPolicy()))
            {
                throw new TSPValidationException("TSA policy wrong for request.") {
        ;
            }
    }
    else if (this.getStatus() == PKIStatus.GRANTED || this.getStatus() == PKIStatus.GRANTED_WITH_MODS)        {
            throw new TSPValidationException("no time stamp token found and one expected.");
        }
    }

    public func getEncoded(): Array<Int8> {
    return resp.getEncoded()
    }

}