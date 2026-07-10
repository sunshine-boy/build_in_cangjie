// OCSPReqBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.OCSPReqBuilder
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::ocsp::OCSPRequest
use bouncycastle::asn1::ocsp::Request
use bouncycastle::asn1::ocsp::Signature
use bouncycastle::asn1::ocsp::TBSRequest
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentSigner
use std::collection
use std::io

class OCSPReqBuilder {

    public func addRequest(certId: CertificateID): OCSPReqBuilder {
    list.append(new RequestObject(certId, null))
    return this
    }

    public func setRequestorName(requestorName: X500Name): OCSPReqBuilder {
    this.requestorName = new GeneralName(GeneralName.directoryName, requestorName)
    return this
    }

    public func setRequestExtensions(requestExtensions: Extensions): OCSPReqBuilder {
    this.requestExtensions = requestExtensions
    return this
    }

    public func generateRequest(contentSigner: ContentSigner, chain: Array<X509CertificateHolder>): OCSPReq {
    let it: Iterator = list.iterator()
    let requests: ASN1EncodableVector = ASN1EncodableVector()
    while (it.hasNext())        {
            try
            {
                requests.append(((RequestObject)it.next()).toRequest());
            }
            catch (Exception e)
            {
                throw new OCSPException("exception creating Request", e) {
        }
    }
    let tbsReq: TBSRequest = new TBSRequest(requestorName, new DERSequence(requests), requestExtensions)
    var signature: Signature? = null
    if (contentSigner != null)        {
            if (requestorName == null)
            {
                throw new OCSPException("requestorName must be specified if request is signed.");
            }

            try
            {
                OutputStream sOut = contentSigner.getOutputStream();

                sOut.write(tbsReq.getEncoded(ASN1Encoding.DER));

                sOut.close();
            }
            catch (Exception e)
            {
                throw new OCSPException("exception processing TBSRequest: " + e, e);
            }

            DERBitString    bitSig = new DERBitString(contentSigner.getSignature());

            AlgorithmIdentifier sigAlgId = contentSigner.getAlgorithmIdentifier();

            DERSequence certs = null;
            if (chain != null && chain.size > 0)
            {
                ASN1EncodableVector v = new ASN1EncodableVector(chain.size);

                for (int i = 0; i < chain.size; i++)
                {
                    v.append(chain[i].toASN1Structure());
                }

                certs = new DERSequence(v);
            }

            signature = new Signature(sigAlgId, bitSig, certs) {
    }
    return new OCSPReq(new OCSPRequest(tbsReq, signature))
    }

    public func build(): OCSPReq {
    return generateRequest(null, null)
    }

}