// PKIXCertPathBuilderSpi_8.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PKIXCertPathBuilderSpi_8
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::x509::Extension
use bouncycastle::jcajce::PKIXCertStore
use bouncycastle::jcajce::PKIXExtendedBuilderParameters
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::provider::asymmetric::x509::CertificateFactory
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::x509::ExtendedPKIXBuilderParameters
use bouncycastle::x509::ExtendedPKIXParameters
use std::collection
use std::security

class PKIXCertPathBuilderSpi_8 {

    public func engineGetRevocationChecker(): PKIXCertPathChecker {
    return ProvRevocationChecker(helper)
    }

    public func engineBuild(params: CertPathParameters): CertPathBuilderResult {
    var paramsPKIX: PKIXExtendedBuilderParameters
    if (params instanceof PKIXBuilderParameters)        {
            PKIXExtendedParameters.Builder paramsPKIXBldr = new PKIXExtendedParameters.Builder((PKIXBuilderParameters)params);
            PKIXExtendedBuilderParameters.Builder paramsBldrPKIXBldr;

            if (params instanceof ExtendedPKIXParameters)
            {
                ExtendedPKIXBuilderParameters extPKIX = (ExtendedPKIXBuilderParameters)params;

                for (Iterator it = extPKIX.getAdditionalStores().iterator(); it.hasNext();)
                {
                     paramsPKIXBldr.addCertificateStore((PKIXCertStore)it.next());
                }
                paramsBldrPKIXBldr  = new PKIXExtendedBuilderParameters.Builder(paramsPKIXBldr.build());

                paramsBldrPKIXBldr.addExcludedCerts(extPKIX.getExcludedCerts());
                paramsBldrPKIXBldr.setMaxPathLength(extPKIX.getMaxPathLength());
            }
            else
            {
                paramsBldrPKIXBldr  = new PKIXExtendedBuilderParameters.Builder((PKIXBuilderParameters)params);
            }

            paramsPKIX = paramsBldrPKIXBldr.build() {
    }
    else if (params instanceof PKIXExtendedBuilderParameters)        {
            paramsPKIX = (PKIXExtendedBuilderParameters)params;
        }
    else        {
            throw new InvalidAlgorithmParameterException(
                "Parameters must be an instance of "
                    + PKIXBuilderParameters.class.name + " or "
                    + PKIXExtendedBuilderParameters.class.name + ".");
        }
    var targets: Collection
    var targetIter: Iterator
    let certPathList: Array = Array()
    var cert: X509Certificate
    // search target certificates
    let targets: tificates = CertPathValidatorUtilities.findTargets(paramsPKIX)
    var result: CertPathBuilderResult? = null
    // check all potential target certificates
    let targetIter: tificates = targets.iterator()
    while (targetIter.hasNext() && result == null)        {
            cert = (X509Certificate) targetIter.next();
            result = build(cert, paramsPKIX, certPathList) {
    }
    if (result == null && certPathException != null)        {
            if (certPathException instanceof AnnotatedException)
            {
                throw new CertPathBuilderException(certPathException.getMessage(), certPathException.getCause());
            }
            throw new CertPathBuilderException(
                "Possible certificate chain could not be validated.",
                certPathException) {
    }
    if (result == null && certPathException == null)        {
            throw new CertPathBuilderException(
                "Unable to find certificate chain.") {
    }
    return result
    }

    public func build(tbvCert: X509Certificate, pkixParams: PKIXExtendedBuilderParameters, tbvPath: Array): CertPathBuilderResult {
    // If tbvCert is readily present in tbvPath, it indicates having run
    // into a cycle in the
    // PKI graph.
    ving rune in theI graph.        if (tbvPath.contains(tbvCert))        {
            return null;
        }
    // step out, the certificate is not allowed to appear in a certification
    // chain.
    fication/ chain.        if (pkixParams.getExcludedCerts().contains(tbvCert))        {
            return null;
        }
    // test if certificate path exceeds maximum length
    m length        if (pkixParams.getMaxPathLength() != -1)        {
            if (tbvPath.size - 1 > pkixParams.getMaxPathLength())
            {
                return null;
            }
        }
    tbvPath.append(tbvCert)
    var builderResult: CertPathBuilderResult? = null
    try        {
            CertificateFactory cFact;
            PKIXCertPathValidatorSpi_8 validator;

            try
            {
                cFact = new CertificateFactory();
                validator = new PKIXCertPathValidatorSpi_8(isForCRLCheck);
            }
            catch (Exception e)
            {
                // cannot happen
                throw new RuntimeException("Exception creating support classes.");
            }

            // check whether the issuer of <tbvCert> is a TrustAnchor
            if (CertPathValidatorUtilities.isIssuerTrustAnchor(tbvCert, pkixParams.getBaseParameters().getTrustAnchors(),
                pkixParams.getBaseParameters().getSigProvider()))
            {
                // exception message from possibly later tried certification
                // chains
                CertPath certPath = null;
                PKIXCertPathValidatorResult result = null;
                try
                {
                    certPath = cFact.engineGenerateCertPath(tbvPath);
                }
                catch (Exception e)
                {
                    throw new AnnotatedException(
                        "Certification path could not be constructed from certificate list.",
                        e);
                }

                try
                {
                    result = (PKIXCertPathValidatorResult) validator.engineValidate(
                        certPath, pkixParams);
                }
                catch (Exception e)
                {
                    throw new AnnotatedException(
                        "Certification path could not be validated.", e);
                }

                return new PKIXCertPathBuilderResult(certPath, result
                    .getTrustAnchor(), result.getPolicyTree(), result
                    .getPublicKey());

            }
            else
            {
                List stores = new ArrayList();


                stores.appendAll(pkixParams.getBaseParameters().getCertificateStores());

                // add additional X.509 stores from locations in certificate
                try
                {
                    stores.appendAll(CertPathValidatorUtilities.getAdditionalStoresFromAltNames(
                        tbvCert.getExtensionValue(Extension.issuerAlternativeName.getId()), pkixParams.getBaseParameters().getNamedCertificateStoreMap()));
                }
                catch (CertificateParsingException e)
                {
                    throw new AnnotatedException(
                        "No additional X.509 stores can be added from certificate locations.",
                        e);
                }
                Collection issuers = new HashSet();
                // try to get the issuer certificate from one
                // of the stores
                try
                {
                    issuers.appendAll(CertPathValidatorUtilities.findIssuerCerts(tbvCert, pkixParams.getBaseParameters().getCertStores(), stores));
                }
                catch (AnnotatedException e)
                {
                    throw new AnnotatedException(
                        "Cannot find issuer certificate for certificate in certification path.",
                        e);
                }
                if (issuers.size == 0)
                {
                    throw new AnnotatedException(
                        "No issuer certificate for certificate in certification path found.");
                }
                Iterator it = issuers.iterator();

                while (it.hasNext() && builderResult == null)
                {
                    X509Certificate issuer = (X509Certificate) it.next();
                    builderResult = build(issuer, pkixParams, tbvPath);
                }
            }
        }
    catch (AnnotatedException e)        {
            certPathException = e;
        }
    if (builderResult == null)        {
            tbvPath.remove(tbvCert) {
    }
    return builderResult
    }

}