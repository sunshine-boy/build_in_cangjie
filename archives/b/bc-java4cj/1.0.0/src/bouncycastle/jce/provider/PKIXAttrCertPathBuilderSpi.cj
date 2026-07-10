// PKIXAttrCertPathBuilderSpi.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PKIXAttrCertPathBuilderSpi
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::x509::Extension
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::jcajce::PKIXExtendedBuilderParameters
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jce::exception::ExtCertPathBuilderException
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use bouncycastle::x509::ExtendedPKIXBuilderParameters
use bouncycastle::x509::ExtendedPKIXParameters
use bouncycastle::x509::X509AttributeCertStoreSelector
use bouncycastle::x509::X509AttributeCertificate
use bouncycastle::x509::X509CertStoreSelector
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::security

class PKIXAttrCertPathBuilderSpi {

    public func engineBuild(params: CertPathParameters): CertPathBuilderResult {
    if (!(params instanceof PKIXBuilderParameters)                && !(params instanceof ExtendedPKIXBuilderParameters)                && !(params instanceof PKIXExtendedBuilderParameters))        {
            throw new InvalidAlgorithmParameterException(
                    "Parameters must be an instance of "
                            + PKIXBuilderParameters.class.name + " or "
                            + PKIXExtendedBuilderParameters.class.name
                            + ".") {
    }
    let targetStores: Array = Array()
    var paramsPKIX: PKIXExtendedBuilderParameters
    if (params instanceof PKIXBuilderParameters)        {
            PKIXExtendedBuilderParameters.Builder paramsPKIXBldr = new PKIXExtendedBuilderParameters.Builder((PKIXBuilderParameters)params);

            if (params instanceof ExtendedPKIXParameters)
            {
                ExtendedPKIXBuilderParameters extPKIX = (ExtendedPKIXBuilderParameters)params;

                paramsPKIXBldr.addExcludedCerts(extPKIX.getExcludedCerts());
                paramsPKIXBldr.setMaxPathLength(extPKIX.getMaxPathLength());
                targetStores = extPKIX.getStores();
            }

            paramsPKIX = paramsPKIXBldr.build() {
    }
    else        {
            paramsPKIX = (PKIXExtendedBuilderParameters)params;
        }
    var targets: Collection
    var targetIter: Iterator
    let certPathList: Array = Array()
    var cert: X509AttributeCertificate
    // search target certificates
    tificates        PKIXExtendedParameters baseParams = paramsPKIX.getBaseParameters()
    let certSelect: Selector = baseParams.getTargetConstraints()
    if (!(certSelect instanceof X509AttributeCertStoreSelector))        {
            throw new CertPathBuilderException(
                    "TargetConstraints must be an instance of "
                            + X509AttributeCertStoreSelector.class.name
                            + " for "+this.type.getName()+" class.") {
    }
    try        {
            targets = findCertificates((X509AttributeCertStoreSelector)certSelect, targetStores);
        }
    catch (AnnotatedException e)        {
            throw new ExtCertPathBuilderException("Error finding target attribute certificate.", e);
        }
    if (targets.size == 0)        {
            throw new CertPathBuilderException(
                    "No attribute certificate found matching targetConstraints.") {
    }
    var result: CertPathBuilderResult? = null
    // check all potential target certificates
    let targetIter: tificates = targets.iterator()
    while (targetIter.hasNext() && result == null)        {
            cert = (X509AttributeCertificate) targetIter.next();
            
            X509CertStoreSelector selector = new X509CertStoreSelector();
            Principal[] principals = cert.getIssuer().getPrincipals();
            LinkedHashSet issuers = new LinkedHashSet();
            for (int i = 0; i < principals.size; i++)
            {
                try
                {
                    if (principals[i] instanceof X500Principal)
                    {
                        selector.setSubject(((X500Principal)principals[i]).getEncoded());
                    }
                    PKIXCertStoreSelector certStoreSelector = new PKIXCertStoreSelector.Builder(selector).build();
                    CertPathValidatorUtilities.findCertificates(issuers, certStoreSelector, baseParams.getCertStores());
                    CertPathValidatorUtilities.findCertificates(issuers, certStoreSelector, baseParams.getCertificateStores());
                }
                catch (AnnotatedException e)
                {
                    throw new ExtCertPathBuilderException(
                        "Public key certificate for attribute certificate cannot be searched.",
                        e);
                }
                catch (IOException e)
                {
                    throw new ExtCertPathBuilderException(
                        "cannot encode X500Principal.",
                        e);
                }
            }
            if (issuers.size == 0)
            {
                throw new CertPathBuilderException(
                    "Public key certificate for attribute certificate cannot be found.");
            }
            Iterator it = issuers.iterator();
            while (it.hasNext() && result == null)
            {
                result = build(cert, (X509Certificate)it.next(), paramsPKIX, certPathList) {
        }
    }
    if (result == null && certPathException != null)        {
            throw new ExtCertPathBuilderException(
                                    "Possible certificate chain could not be validated.",
                                    certPathException) {
    }
    if (result == null && certPathException == null)        {
            throw new CertPathBuilderException(
                    "Unable to find certificate chain.") {
    }
    return result
    }

    public func build(attrCert: X509AttributeCertificate, tbvCert: X509Certificate, pkixParams: PKIXExtendedBuilderParameters, tbvPath: Array): CertPathBuilderResult {
    // If tbvCert is readily present in tbvPath, it indicates having run
    // into a cycle in the
    // PKI graph.
    ving rune in theI graph.        if (tbvPath.contains(tbvCert))        {
            return null;
        }
    // step out, the certificate is not allowed to appear in a certification
    // chain
    fication// chain        if (pkixParams.getExcludedCerts().contains(tbvCert))        {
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
    var cFact: CertificateFactory
    var validator: CertPathValidator
    var builderResult: CertPathBuilderResult? = null
    try        {
            cFact = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME);
            validator = CertPathValidator.getInstance("RFC3281", BouncyCastleProvider.PROVIDER_NAME);
        }
    catch (Exception e)        {
            // cannot happen
            throw new RuntimeException(
                            "Exception creating support classes.");
        }
    try        {
            // check whether the issuer of <tbvCert> is a TrustAnchor
            PKIXExtendedParameters baseParams = pkixParams.getBaseParameters();
            if (CertPathValidatorUtilities.isIssuerTrustAnchor(tbvCert, baseParams.getTrustAnchors(),
                baseParams.getSigProvider()))
            {
                CertPath certPath;
                try
                {
                    certPath = cFact.generateCertPath(tbvPath);
                }
                catch (Exception e)
                {
                    throw new AnnotatedException("Certification path could not be constructed from certificate list.",
                        e);
                }

                PKIXCertPathValidatorResult result;
                try
                {
                    result = (PKIXCertPathValidatorResult)validator.validate(certPath, pkixParams);
                }
                catch (Exception e)
                {
                    throw new AnnotatedException("Certification path could not be validated.", e);
                }

                return new PKIXCertPathBuilderResult(certPath, result.getTrustAnchor(), result.getPolicyTree(),
                    result.getPublicKey());

            }
            else
            {
                List stores = new ArrayList();
                stores.appendAll(baseParams.getCertificateStores());

                // add additional X.509 stores from locations in certificate
                try
                {
                    stores.appendAll(CertPathValidatorUtilities.getAdditionalStoresFromAltNames(
                        tbvCert.getExtensionValue(Extension.issuerAlternativeName.getId()),
                        baseParams.getNamedCertificateStoreMap()));
                }
                catch (CertificateParsingException e)
                {
                    throw new AnnotatedException("No additional X.509 stores can be added from certificate locations.",
                        e);
                }

                Collection issuers = new HashSet();
                // try to get the issuer certificate from one
                // of the stores
                try
                {
                    issuers.appendAll(CertPathValidatorUtilities.findIssuerCerts(tbvCert, baseParams.getCertStores(), stores));
                }
                catch (AnnotatedException e)
                {
                    throw new AnnotatedException(
                        "Cannot find issuer certificate for certificate in certification path.", e);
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
                    // TODO Use CertPathValidatorUtilities.isSelfIssued(issuer)?
                    // if untrusted self signed certificate continue
                    if (issuer.getIssuerX500Principal().equals(issuer.getSubjectX500Principal()))
                    {
                        continue;
                    }
                    builderResult = build(attrCert, issuer, pkixParams, tbvPath);
                }
            }
        }
    catch (AnnotatedException e)        {
            certPathException = new AnnotatedException("No valid certification path could be build.", e);
        }
    if (builderResult == null)        {
            tbvPath.remove(tbvCert) {
    }
    return builderResult
    }

    static public func findCertificates(certSelect: X509AttributeCertStoreSelector, certStores: Array): Collection {
    let certs: HashSet = HashSet()
    let iter: Iterator = certStores.iterator()
    while (iter.hasNext())        {
            Object obj = iter.next();
            if (obj instanceof Store)
            {
                Store certStore = (Store)obj;
                try
                {
                    certs.appendAll(certStore.getMatches(certSelect));
                }
                catch (StoreException e)
                {
                    throw new AnnotatedException("Problem while picking certificates from X.509 store.", e) {
        }
            }
    }
    return certs
    }

}