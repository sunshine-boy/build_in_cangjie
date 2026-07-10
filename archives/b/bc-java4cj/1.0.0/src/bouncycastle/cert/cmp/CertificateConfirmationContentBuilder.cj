// CertificateConfirmationContentBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.CertificateConfirmationContentBuilder
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CertConfirmContent
use bouncycastle::asn1::cmp::CertStatus
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::collection
use std::math

class for {

    public func addAcceptedCertificate(certHolder: X509CertificateHolder, certReqID: BigInt): CertificateConfirmationContentBuilder {
    return addAcceptedCertificate(certHolder, new ASN1Integer(certReqID))
    }

    public func build(digesterProvider: DigestCalculatorProvider): CertificateConfirmationContent {
    let v: ASN1EncodableVector = new ASN1EncodableVector(acceptedCerts.size)
    var i = 0
    while (i != acceptedCerts.size) {
        let certHash: Array<Int8> = CMPUtil.calculateCertHash((CMPCertificate)acceptedCerts[i],                (AlgorithmIdentifier)acceptedSignatureAlgorithms[i], digesterProvider, digestAlgFinder)
        let reqID: ASN1Integer = (acceptedReqIds[i] as ASN1Integer)
        v.append(new CertStatus(certHash, reqID))
        i++
    }
    let content: CertConfirmContent = CertConfirmContent.getInstance(new DERSequence(v))
    return CertificateConfirmationContent(content, digestAlgFinder)
    }

}