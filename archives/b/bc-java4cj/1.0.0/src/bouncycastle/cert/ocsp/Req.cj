// Req.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.Req
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ocsp::Request
use bouncycastle::asn1::x509::Extensions

class Req {

    public func getCertID(): CertificateID {
    return new CertificateID(req.getReqCert())
    }

    public func getSingleRequestExtensions(): Extensions {
    return req.getSingleRequestExtensions()
    }

}