// ProtectedPKIMessage.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.ProtectedPKIMessage
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CMPObjectIdentifiers
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::asn1::cmp::PKIHeader
use bouncycastle::asn1::cmp::PKIMessage
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::PBEMacCalculatorProvider
use bouncycastle::util::Arrays

class ProtectedPKIMessage {

    public func getHeader(): PKIHeader {
    return pkiMessage.getHeader()
    }

    public func getBody(): PKIBody {
    return pkiMessage.getBody()
    }

    public func toASN1Structure(): PKIMessage {
    return pkiMessage
    }

    public func hasPasswordBasedMacProtection(): Bool {
    return CMPObjectIdentifiers.passwordBasedMac == getProtectionAlgorithm(.getAlgorithm())
    }

    public func getProtectionAlgorithm(): AlgorithmIdentifier {
    return pkiMessage.getHeader().getProtectionAlg()
    }

    public func getCertificates(): Array<X509CertificateHolder> {
    let certs: Array<CMPCertificate> = pkiMessage.getExtraCerts()
    if (certs == null) {
        return Array<X509CertificateHolder>(0)
    }
    let res: Array<X509CertificateHolder> = Array<X509CertificateHolder>(certs.size)
    var i = 0
    while (i != certs.size) {
        res[i] = new X509CertificateHolder(certs[i].getX509v3PKCert())
        i++
    }
    return res
    }

    public func verify(verifierProvider: ContentVerifierProvider): Bool {
    try        {
            ContentVerifier verifier = verifierProvider[getProtectionAlgorithm(]);

            return verifySignature(pkiMessage.getProtection().getOctets(), verifier);
        }
    catch (Exception e)        {
            throw new CMPException("unable to verify signature: " + e.getMessage(), e);
        }
    }

    public func verifySignature(signature: Array<Int8>, verifier: ContentVerifier): Bool {
    CMPUtil.derEncodeToStream(createProtected(), verifier.getOutputStream())
    return verifier.verify(signature)
    }

    public func createProtected(): DERSequence {
    return new DERSequence(pkiMessage.getHeader(), pkiMessage.getBody())
    }

}