// ITSCertificate.cj — 自动翻译
// 源: org.bouncycastle.its.ITSCertificate
// 模块: bouncycastle::its

use bouncycastle::its::operator::ECDSAEncoder
use bouncycastle::its::operator::ITSContentVerifierProvider
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::its::ieee1609dot2::CertificateBase
use bouncycastle::oer::its::ieee1609dot2::IssuerIdentifier
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::template::ieee1609dot2::IEEE1609dot2
use bouncycastle::operator::ContentVerifier
use bouncycastle::util::Encodable
use std::io

class ITSCertificate {

    public func getIssuer(): IssuerIdentifier {
    return certificate.getIssuer()
    }

    public func getValidityPeriod(): ITSValidityPeriod {
    return new ITSValidityPeriod(certificate.getToBeSigned().getValidityPeriod())
    }

    public func getPublicEncryptionKey(): ITSPublicEncryptionKey {
    let encryptionKey: PublicEncryptionKey = certificate.getToBeSigned().getEncryptionKey()
    if (encryptionKey != null)        {
            return new ITSPublicEncryptionKey(encryptionKey) {
    }
    return null
    }

    public func isSignatureValid(verifierProvider: ITSContentVerifierProvider): Bool {
    let contentVerifier: ContentVerifier = verifierProvider[certificate.getSignature(].getChoice())
    let verOut: OutputStream = contentVerifier.getOutputStream()
    verOut.write(            OEREncoder.toByteArray(certificate.getToBeSigned(),                IEEE1609dot2.ToBeSignedCertificate.build()))
    verOut.close()
    let sig: Signature = certificate.getSignature()
    return contentVerifier.verify(ECDSAEncoder.toX962(sig))
    }

    public func toASN1Structure(): CertificateBase {
    return certificate
    }

    public func getEncoded(): Array<Int8> {
    return OEREncoder.toByteArray(certificate, IEEE1609dot2.CertificateBase.build())
    }

}