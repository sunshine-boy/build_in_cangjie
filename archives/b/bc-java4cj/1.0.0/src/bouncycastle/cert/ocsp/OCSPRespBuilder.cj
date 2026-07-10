// OCSPRespBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.OCSPRespBuilder
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::ocsp::OCSPObjectIdentifiers
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::ocsp::OCSPResponseStatus
use bouncycastle::asn1::ocsp::ResponseBytes
use std::io

class OCSPRespBuilder {

    public func build(status: Int64, response: Any): OCSPResp {
    if (response == null)        {
            return new OCSPResp(new OCSPResponse(new OCSPResponseStatus(status), null)) {
    }
    if (response instanceof BasicOCSPResp)        {
            BasicOCSPResp r = (BasicOCSPResp)response;
            ASN1OctetString octs;

            try
            {
                octs = new DEROctetString(r.getEncoded());
            }
            catch (IOException e)
            {
                throw new OCSPException("can't encode object.", e);
            }

            ResponseBytes rb = new ResponseBytes(
                OCSPObjectIdentifiers.id_pkix_ocsp_basic, octs);

            return new OCSPResp(new OCSPResponse(
                new OCSPResponseStatus(status), rb)) {
    }
    throw OCSPException("unknown response object")
    }

}