// BasicOCSPRespBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERGeneralizedTime
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::ocsp::CertStatus
use bouncycastle::asn1::ocsp::ResponseData
use bouncycastle::asn1::ocsp::RevokedInfo
use bouncycastle::asn1::ocsp::SingleResponse
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculator
use std::collection
use std::io

class BasicOCSPRespBuilder {

    public func addResponse(certID: CertificateID, certStatus: CertificateStatus): BasicOCSPRespBuilder {
    this.addResponse(certID, certStatus, DateTime.now(), null, null)
    return this
    }

    public func setResponseExtensions(responseExtensions: Extensions): BasicOCSPRespBuilder {
    this.responseExtensions = responseExtensions
    return this
    }

    public func build(signer: ContentSigner, chain: Array<X509CertificateHolder>, producedAt: Date): BasicOCSPResp {
    let it: Iterator = list.iterator()
    let responses: ASN1EncodableVector = ASN1EncodableVector()
    while (it.hasNext())        {
            try
            {
                responses.append(((ResponseObject)it.next()).toResponse());
            }
            catch (Exception e)
            {
                throw new OCSPException("exception creating Request", e) {
        }
    }
    let responseData: ResponseData = new ResponseData(responderID.toASN1Primitive(), new ASN1GeneralizedTime(producedAt), new DERSequence(responses), responseExtensions)
    var bitSig: DERBitString
    try        {
            OutputStream sigOut = signer.getOutputStream();

            sigOut.write(responseData.getEncoded(ASN1Encoding.DER));
            sigOut.close();

            bitSig = new DERBitString(signer.getSignature());
        }
    catch (Exception e)        {
            throw new OCSPException("exception processing ResponseData: " + e.getMessage(), e);
        }
    let sigAlgId: AlgorithmIdentifier = signer.getAlgorithmIdentifier()
    var certs: DERSequence? = null
    if (chain != null && chain.size > 0)        {
            ASN1EncodableVector v = new ASN1EncodableVector(chain.size);

            for (int i = 0; i < chain.size; i++)
            {
                v.append(chain[i].toASN1Structure());
            }

            certs = new DERSequence(v) {
    }
    return new BasicOCSPResp(new BasicOCSPResponse(responseData, sigAlgId, bitSig, certs))
    }

}