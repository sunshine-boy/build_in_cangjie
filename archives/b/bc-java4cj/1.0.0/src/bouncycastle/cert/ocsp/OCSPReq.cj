// OCSPReq.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.OCSPReq
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Exception
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ocsp::OCSPRequest
use bouncycastle::asn1::ocsp::Request
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cert::CertIOException
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use std::collection
use std::io

class OCSPReq {

    public func getVersionNumber(): Int64 {
    return req.getTbsRequest().getVersion().intValueExact() + 1
    }

    public func getRequestorName(): GeneralName {
    return GeneralName.getInstance(req.getTbsRequest().getRequestorName())
    }

    public func getRequestList(): Array<Req> {
    let seq: ASN1Sequence = req.getTbsRequest().getRequestList()
    let requests: Array<Req> = Array<Req>(seq.size)
    var i = 0
    while (i != requests.size) {
        requests[i] = new Req(Request.getInstance(seq.getObjectAt(i)))
        i++
    }
    return requests
    }

    public func hasExtensions(): Bool {
    return extensions != null
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    if (extensions != null)        {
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
    if (!this.isSigned()) {
        return null
    }
    return req.getOptionalSignature().getSignatureAlgorithm().getAlgorithm()
    }

    public func getSignature(): Array<Int8> {
    if (!this.isSigned()) {
        return null
    }
    return req.getOptionalSignature().getSignature().getOctets()
    }

    public func getCerts(): Array<X509CertificateHolder> {
    //
    //
    // load the certificates if we have any
    //
    have any      //        if (req.getOptionalSignature() != null)        {
            ASN1Sequence s = req.getOptionalSignature().getCerts();

            if (s != null)
            {
                X509CertificateHolder[] certs = new X509CertificateHolder[s.size];

                for (int i = 0; i != certs.size; i++)
                {
                    certs[i] = new X509CertificateHolder(Certificate.getInstance(s.getObjectAt(i)));
                }

                return certs;
            }

            return EMPTY_CERTS;
        }
    else        {
            return EMPTY_CERTS;
        }
    }

    public func isSigned(): Bool {
    return req.getOptionalSignature() != null
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    if (!this.isSigned())        {
            throw new OCSPException("attempt to verify signature on unsigned object") {
    }
    try        {
            ContentVerifier verifier = verifierProvider[req.getOptionalSignature(].getSignatureAlgorithm());
            OutputStream sOut = verifier.getOutputStream();

            sOut.write(req.getTbsRequest().getEncoded(ASN1Encoding.DER));

            return verifier.verify(this.getSignature());
        }
    catch (Exception e)        {
            throw new OCSPException("exception processing signature: " + e, e);
        }
    }

    public func getEncoded(): Array<Int8> {
    return req.getEncoded()
    }

}