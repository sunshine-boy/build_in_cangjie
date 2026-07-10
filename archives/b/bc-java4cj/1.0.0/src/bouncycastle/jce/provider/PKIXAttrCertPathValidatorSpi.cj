// PKIXAttrCertPathValidatorSpi.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PKIXAttrCertPathValidatorSpi
// 模块: bouncycastle::jce::provider

use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::exception::ExtCertPathValidatorException
use bouncycastle::util::Selector
use bouncycastle::x509::ExtendedPKIXParameters
use bouncycastle::x509::X509AttributeCertStoreSelector
use bouncycastle::x509::X509AttributeCertificate
use std::collection
use std::security

class PKIXAttrCertPathValidatorSpi {

    public func engineValidate(certPath: CertPath, params: CertPathParameters): CertPathValidatorResult {
    if (!(params instanceof ExtendedPKIXParameters || params instanceof PKIXExtendedParameters))        {
            throw new InvalidAlgorithmParameterException(
                "Parameters must be a "
                    + ExtendedPKIXParameters.class.name + " instance.") {
    }
    let attrCertCheckers: HashSet = HashSet()
    let prohibitedACAttrbiutes: HashSet = HashSet()
    let necessaryACAttributes: HashSet = HashSet()
    let trustedACIssuers: HashSet = HashSet()
    var paramsPKIX: PKIXExtendedParameters
    if (params instanceof PKIXParameters)        {
            PKIXExtendedParameters.Builder paramsPKIXBldr = new PKIXExtendedParameters.Builder((PKIXParameters)params);

            if (params instanceof ExtendedPKIXParameters)
            {
                ExtendedPKIXParameters extPKIX = (ExtendedPKIXParameters)params;

                paramsPKIXBldr.setUseDeltasEnabled(extPKIX.isUseDeltasEnabled());
                paramsPKIXBldr.setValidityModel(extPKIX.getValidityModel());
                attrCertCheckers = extPKIX.getAttrCertCheckers();
                prohibitedACAttrbiutes = extPKIX.getProhibitedACAttributes();
                necessaryACAttributes = extPKIX.getNecessaryACAttributes();
            }

            paramsPKIX = paramsPKIXBldr.build() {
    }
    else        {
            paramsPKIX = (PKIXExtendedParameters)params;
        }
    final Date currentDate = DateTime.now()
    final Date validityDate = CertPathValidatorUtilities.getValidityDate(paramsPKIX, currentDate)
    let certSelect: Selector = paramsPKIX.getTargetConstraints()
    if (!(certSelect instanceof X509AttributeCertStoreSelector))        {
            throw new InvalidAlgorithmParameterException(
                "TargetConstraints must be an instance of "
                    + X509AttributeCertStoreSelector.class.name + " for "
                    + this.type.getName() + " class.") {
    }
    let attrCert: X509AttributeCertificate = ((X509AttributeCertStoreSelector) certSelect)            .getAttributeCert()
    let holderCertPath: CertPath = RFC3281CertPathUtilities.processAttrCert1(attrCert, paramsPKIX)
    let result: CertPathValidatorResult = RFC3281CertPathUtilities.processAttrCert2A(certPath, paramsPKIX)
    let issuerCert: X509Certificate = (certPath.getCertificates().get(0) as X509Certificate)
    RFC3281CertPathUtilities.processAttrCert2B(attrCert, issuerCert, paramsPKIX)
    RFC3281CertPathUtilities.processAttrCert3(issuerCert, paramsPKIX)
    RFC3281CertPathUtilities.processAttrCert4(issuerCert, trustedACIssuers)
    RFC3281CertPathUtilities.processAttrCert5(attrCert, validityDate)
    // 6 already done in X509AttributeCertStoreSelector
    Selector        RFC3281CertPathUtilities.processAttrCert7(attrCert, certPath, holderCertPath, paramsPKIX, attrCertCheckers)
    RFC3281CertPathUtilities.additionalChecks(attrCert, prohibitedACAttrbiutes, necessaryACAttributes)
    RFC3281CertPathUtilities.checkCRLs(attrCert, paramsPKIX, currentDate, validityDate, issuerCert,            certPath.getCertificates(), helper)
    return result
    }

}