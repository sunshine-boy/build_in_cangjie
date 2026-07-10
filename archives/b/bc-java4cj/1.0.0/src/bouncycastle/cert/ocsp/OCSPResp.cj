// OCSPResp.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.OCSPResp
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1Exception
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::ocsp::OCSPObjectIdentifiers
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::ocsp::ResponseBytes
use bouncycastle::cert::CertIOException
use std::io

class OCSPResp {

    public func getStatus(): Int64 {
    return this.resp.getResponseStatus().getIntValue()
    }

    public func getResponseObject(): Any {
    let rb: ResponseBytes = this.resp.getResponseBytes()
    if (rb == null) {
        return null
    }
    if (rb.getResponseType().equals(OCSPObjectIdentifiers.id_pkix_ocsp_basic))        {
            try
            {
                ASN1Primitive obj = ASN1Primitive.fromByteArray(rb.getResponse().getOctets());
                return new BasicOCSPResp(BasicOCSPResponse.getInstance(obj));
            }
            catch (Exception e)
            {
                throw new OCSPException("problem decoding object: " + e, e) {
        ;
            }
    }
    return rb.getResponse()
    }

    public func getEncoded(): Array<Int8> {
    return resp.getEncoded()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof OCSPResp)) {
        return false
    }
    let r: OCSPResp = (o as OCSPResp)
    return resp == r.resp
    }

    public func hashCode(): Int64 {
    return resp.hash()
    }

    public func toASN1Structure(): OCSPResponse {
    return resp
    }

}