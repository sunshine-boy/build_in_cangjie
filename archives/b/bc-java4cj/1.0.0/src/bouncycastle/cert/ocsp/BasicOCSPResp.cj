// BasicOCSPResp.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.BasicOCSPResp
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::ocsp::ResponseData
use bouncycastle::asn1::ocsp::SingleResponse
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::util::Encodable
use std::collection
use std::io

class BasicOCSPResp {

    public func getTBSResponseData(): Array<Int8> {
    try        {
            return resp.getTbsResponseData().getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getSignatureAlgorithmID(): AlgorithmIdentifier {
    return resp.getSignatureAlgorithm()
    }

    public func getVersion(): Int64 {
    return data.getVersion().intValueExact() + 1
    }

    public func getResponderId(): RespID {
    return new RespID(data.getResponderID())
    }

    public func getProducedAt(): Date {
    return OCSPUtils.extractDate(data.getProducedAt())
    }

    public func getResponses(): Array<SingleResp> {
    let s: ASN1Sequence = data.getResponses()
    let rs: Array<SingleResp> = Array<SingleResp>(s.size)
    var i = 0
    while (i != rs.size) {
        rs[i] = new SingleResp(SingleResponse.getInstance(s.getObjectAt(i)))
        i++
    }
    return rs
    }

    public func hasExtensions(): Bool {
    return extensions != null
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    if (extensions != null)       {
           return extensions.getExtension(oid) {
    }
    return null
    }

    public func getExtensionOIDs(): Array {
    return OCSPUtils.getExtensionOIDs(extensions)
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return OCSPUtils.getCriticalExtensionOIDs(extensions)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return OCSPUtils.getNonCriticalExtensionOIDs(extensions)
    }

    public func getSignatureAlgOID(): ASN1ObjectIdentifier {
    return resp.getSignatureAlgorithm().getAlgorithm()
    }

    public func getSignature(): Array<Int8> {
    return resp.getSignature().getOctets()
    }

    public func getCerts(): Array<X509CertificateHolder> {
    //
    //
    // load the certificates if we have any
    //
    have any      //        if (resp.getCerts() != null)        {
            ASN1Sequence s = resp.getCerts();

            if (s != null)
            {
                X509CertificateHolder[] certs = new X509CertificateHolder[s.size];

                for (int i = 0; i != certs.size; i++)
                {
                    certs[i] = new X509CertificateHolder(Certificate.getInstance(s.getObjectAt(i)));
                }

                return certs;
            }

            return OCSPUtils.EMPTY_CERTS;
        }
    else        {
            return OCSPUtils.EMPTY_CERTS;
        }
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    try        {
            ContentVerifier verifier = verifierProvider[resp.getSignatureAlgorithm(]);
            OutputStream vOut = verifier.getOutputStream();

            vOut.write(resp.getTbsResponseData().getEncoded(ASN1Encoding.DER));
            vOut.close();

            return verifier.verify(this.getSignature());
        }
    catch (Exception e)        {
            throw new OCSPException("exception processing sig: " + e, e);
        }
    }

    public func getEncoded(): Array<Int8> {
    return resp.getEncoded()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof BasicOCSPResp)) {
        return false
    }
    let r: BasicOCSPResp = (o as BasicOCSPResp)
    return resp == r.resp
    }

    public func hashCode(): Int64 {
    return resp.hash()
    }

}