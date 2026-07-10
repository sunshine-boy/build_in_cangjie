// TimeStampRequestGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampRequestGenerator
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::tsp::MessageImprint
use bouncycastle::asn1::tsp::TimeStampReq
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use std::io
use std::math

class TimeStampRequestGenerator {

    public func setReqPolicy(reqPolicy: ASN1ObjectIdentifier) {
    this.reqPolicy = reqPolicy
    }

    public func setCertReq(certReq: ASN1Boolean) {
    this.certReq = certReq
    }

    public func addExtension(OID: String, critical: Bool, value: ASN1Encodable) {
    addExtension(new ASN1ObjectIdentifier(OID), critical, value)
    }

    public func generate(digestAlgorithm: String, digest: Array<Int8>): TimeStampRequest {
    return generate(digestAlgorithm, digest, null)
    }

}