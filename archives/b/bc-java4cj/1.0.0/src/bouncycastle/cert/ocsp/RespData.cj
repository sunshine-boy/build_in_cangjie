// RespData.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.RespData
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ocsp::ResponseData
use bouncycastle::asn1::ocsp::SingleResponse
use bouncycastle::asn1::x509::Extensions
use std::collection

class RespData {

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

    public func getResponseExtensions(): Extensions {
    return data.getResponseExtensions()
    }

}