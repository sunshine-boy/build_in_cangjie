// ProvRevocationChecker.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.ProvRevocationChecker
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::internal::asn1::eac::EACObjectIdentifiers
use bouncycastle::internal::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::PKIXCertRevocationChecker
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::util::JcaJceHelper
use std::collection
use std::security

class ProvRevocationChecker {

    public func setParameter(name: String, value: Any) {
    }

    public func initialize(parameters: PKIXCertRevocationCheckerParameters) {
    this.parameters = parameters
    crlChecker.initialize(parameters)
    ocspChecker.initialize(parameters)
    }

    public func getSoftFailExceptions(): CertPathValidatorException {
    return ocspChecker.getSoftFailExceptions()
    }

    public func init(forForward: Bool) {
    this.parameters = null
    crlChecker.init(forForward)
    ocspChecker.init(forForward)
    }

    public func isForwardCheckingSupported(): Bool {
    return false
    }

    public func getSupportedExtensions(): HashSet<String> {
    return null
    }

    public func check(certificate: Certificate, collection: Collection<String>) {
    let cert: X509Certificate = (certificate as X509Certificate)
    // only check end-entity certificates.
    ificates.        if (hasOption(Option.ONLY_END_ENTITY) && cert.getBasicConstraints() != -1)        {
            return;
        }
    if (hasOption(Option.PREFER_CRLS))        {
            try
            {
                crlChecker.check(certificate);
            }
            catch (RecoverableCertPathValidatorException e)
            {
                if (!hasOption(Option.NO_FALLBACK))
                {
                    ocspChecker.check(certificate) {
    }
    else {
        throw e;
                }
            }
    }
    else        {
            try
            {
                ocspChecker.check(certificate);
            }
            catch (RecoverableCertPathValidatorException e)
            {
                if (!hasOption(Option.NO_FALLBACK))
                {
                    crlChecker.check(certificate);
                }
                else
                {
                    throw e;
                }
            }
        }
    }

    public func hasOption(option: PKIXRevocationChecker.Option): Bool {
    return this.getOptions().contains(option)
    }

}