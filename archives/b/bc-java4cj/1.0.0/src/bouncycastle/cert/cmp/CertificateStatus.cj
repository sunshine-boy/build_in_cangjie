// CertificateStatus.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.CertificateStatus
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CertStatus
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use std::math

class CertificateStatus {

    public func getStatusInfo(): PKIStatusInfo {
    return certStatus.getStatusInfo()
    }

    public func getCertRequestID(): BigInt {
    return certStatus.getCertReqId().getValue()
    }

    public func isVerified(certHolder: X509CertificateHolder, digesterProvider: DigestCalculatorProvider): Bool {
    return isVerified(new CMPCertificate(certHolder.toASN1Structure()), certHolder.getSignatureAlgorithm(),            digesterProvider)
    }

}