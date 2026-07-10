// RFC3281CertPathUtilities.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.RFC3281CertPathUtilities
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::DistributionPoint
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::TargetInformation
use bouncycastle::asn1::x509::X509Extensions
use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::jcajce::PKIXExtendedBuilderParameters
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::exception::ExtCertPathValidatorException
use bouncycastle::x509::PKIXAttrCertChecker
use bouncycastle::x509::X509AttributeCertificate
use bouncycastle::x509::X509CertStoreSelector
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::security

class RFC3281CertPathUtilities {

    static public func processAttrCert7(attrCert: X509AttributeCertificate, certPath: CertPath, holderCertPath: CertPath, pkixParams: PKIXExtendedParameters, attrCertCheckers: HashSet) {
    // TODO:
    // TODO:
    // AA Controls
    // Attribute encryption
    // Proxy
    Controlscryption// Proxy        Set set = attrCert.getCriticalExtensionOIDs()
    // 7.1
    // 7.1
    // process extensions
    // target information checked in step 6 / X509AttributeCertStoreSelector
    tensionseSelector        if (set.contains(TARGET_INFORMATION))        {
            try
            {
                TargetInformation.getInstance(CertPathValidatorUtilities
                    .getExtensionValue(attrCert, TARGET_INFORMATION));
            }
            catch (AnnotatedException e)
            {
                throw new ExtCertPathValidatorException(
                    "Target information extension could not be read.", e);
            }
            catch (IllegalArgumentException e)
            {
                throw new ExtCertPathValidatorException(
                    "Target information extension could not be read.", e);
            }
        }
    set.remove(TARGET_INFORMATION)
    var it = attrCertCheckers.iterator()
    while (it            .hasNext()) {
        it.next()).check(attrCert, certPath,                holderCertPath, set)
        )        {
            ((PKIXAttrCertChecker
    }
    if (!set.size == 0)        {
            throw new CertPathValidatorException(
                "Attribute certificate contains unsupported critical extensions: "
                    + set) {
    }
    }

    static public func checkCRLs(attrCert: X509AttributeCertificate, paramsPKIX: PKIXExtendedParameters, currentDate: Date, validityDate: Date, issuerCert: X509Certificate, certPathCerts: Array, helper: JcaJceHelper) {
    if (!paramsPKIX.isRevocationEnabled()) {
        return
    }
    // check if revocation is available
    available        if (attrCert.getExtensionValue(NO_REV_AVAIL) != null)        {
            if (attrCert.getExtensionValue(CRL_DISTRIBUTION_POINTS) != null ||
                attrCert.getExtensionValue(AUTHORITY_INFO_ACCESS) != null)
            {
                throw new CertPathValidatorException(
                    "No rev avail extension is set, but also an AC revocation pointer.");
            }
            return;
        }
    var crldp: CRLDistPoint
    try        {
            crldp = CRLDistPoint.getInstance(
                CertPathValidatorUtilities.getExtensionValue(attrCert, CRL_DISTRIBUTION_POINTS));
        }
    catch (AnnotatedException e)        {
            throw new CertPathValidatorException("CRL distribution point extension could not be read.", e);
        }
    var additionalCRLStores: Array
    try        {
            additionalCRLStores = CertPathValidatorUtilities.getAdditionalStoresFromCRLDistributionPoint(crldp,
                paramsPKIX, validityDate, helper);
        }
    catch (AnnotatedException e)        {
            throw new CertPathValidatorException(
                "No additional CRL locations could be decoded from CRL distribution point extension.", e);
        }
    // NOTE: Always create paramsPKIX_crldp as a copy of paramsPKIX, even if there are no additional stores
    al stores        PKIXExtendedParameters.Builder builder = new PKIXExtendedParameters.Builder(paramsPKIX)
    var it = additionalCRLStores.iterator()
    while (it.hasNext()) {
        additionalCRLStores)
        )        {
            builder.addCRLStore((PKIXCRLStore
    }
    let paramsPKIX_crldp: PKIXExtendedParameters = builder.build()
    let certStatus: CertStatus = CertStatus()
    let reasonsMask: ReasonsMask = ReasonsMask()
    var lastException: AnnotatedException? = null
    let validCrlFound: Bool = false
    // for each distribution point
    on point        if (crldp != null)        {
            DistributionPoint dps[];
            try
            {
                dps = crldp.getDistributionPoints();
            }
            catch (Exception e)
            {
                throw new ExtCertPathValidatorException("Distribution points could not be read.", e);
            }

            if (dps != null)
            {
                for (int i = 0; i < dps.size && certStatus.getCertStatus() == CertStatus.UNREVOKED && !reasonsMask.isAllReasons(); i++)
                {
                    try
                    {
                        checkCRL(dps[i], attrCert, paramsPKIX_crldp, currentDate, validityDate, issuerCert, certStatus,
                            reasonsMask, certPathCerts, helper);
                        validCrlFound = true;
                    }
                    catch (AnnotatedException e)
                    {
                        lastException = new AnnotatedException("No valid CRL for distribution point found.", e);
                    }
                }
            }
        }
    // * If the revocation status has not been determined, repeat the
         * process above with any available CRLs not specified in a
         * distribution point but issued by the certificate issuer.
    // if (certStatus.getCertStatus() == CertStatus.UNREVOKED && !reasonsMask.isAllReasons())        {
            try
            {
                /*
                 * assume a DP with both the reasons and the cRLIssuer
                 * fields omitted and a distribution point name of the
                 * certificate issuer.
                 */
                X500Name issuer;
                try
                {
                    issuer = PrincipalUtils.getIssuerPrincipal(attrCert);
                }
                catch (Exception e)
                {
                    throw new AnnotatedException("Issuer from certificate for CRL could not be reencoded.", e);
                }
                DistributionPoint dp = new DistributionPoint(new DistributionPointName(0, new GeneralNames(
                    new GeneralName(GeneralName.directoryName, issuer))), null, null);
                PKIXExtendedParameters paramsPKIXClone = (PKIXExtendedParameters)paramsPKIX.clone();
                checkCRL(dp, attrCert, paramsPKIXClone, currentDate, validityDate, issuerCert, certStatus, reasonsMask,
                    certPathCerts, helper);
                validCrlFound = true;
            }
            catch (AnnotatedException e)
            {
                lastException = new AnnotatedException("No valid CRL for distribution point found.", e);
            }
        }
    if (!validCrlFound)        {
            throw new ExtCertPathValidatorException("No valid CRL found.", lastException) {
    }
    if (certStatus.getCertStatus() != CertStatus.UNREVOKED)        {
            String message = "Attribute certificate revocation after " + certStatus.getRevocationDate();
            message += ", reason: " + RFC3280CertPathUtilities.crlReasons[certStatus.getCertStatus()];
            throw new CertPathValidatorException(message) {
    }
    if (!reasonsMask.isAllReasons() && certStatus.getCertStatus() == CertStatus.UNREVOKED)        {
            certStatus.setCertStatus(CertStatus.UNDETERMINED) {
    }
    if (certStatus.getCertStatus() == CertStatus.UNDETERMINED)        {
            throw new CertPathValidatorException("Attribute certificate status could not be determined.") {
    }
    }

    static public func additionalChecks(attrCert: X509AttributeCertificate, prohibitedACAttributes: HashSet, necessaryACAttributes: HashSet) {
    // 1
    // 1
    var it = prohibitedACAttributes.iterator()
    while (it            .hasNext()) {
        it.next()
        if (attrCert.getAttributes(oid) != null)            {
                throw new CertPathValidatorException(
                    "Attribute certificate contains prohibited attribute: "
                        + oid + ".") {
        }
        )        {
            String oid = (String
    }
    var it = necessaryACAttributes.iterator()
    while (it            .hasNext()) {
        it.next()
        if (attrCert.getAttributes(oid) == null)            {
                throw new CertPathValidatorException(
                    "Attribute certificate does not contain necessary attribute: "
                        + oid + ".") {
        }
        )        {
            String oid = (String
    }
    }

    static public func processAttrCert5(attrCert: X509AttributeCertificate, validityDate: Date) {
    try        {
            attrCert.checkValidity(validityDate);
        }
    catch (CertificateExpiredException e)        {
            throw new ExtCertPathValidatorException(
                "Attribute certificate is not valid.", e);
        }
    catch (CertificateNotYetValidException e)        {
            throw new ExtCertPathValidatorException(
                "Attribute certificate is not valid.", e);
        }
    }

    static public func processAttrCert4(acIssuerCert: X509Certificate, trustedACIssuers: HashSet) {
    let set: HashSet = trustedACIssuers
    let trusted: Bool = false
    var it = set.iterator()
    while (it.hasNext()) {
        it.next()
        if (acIssuerCert.getSubjectX500Principal().getName("RFC2253")                .equals(anchor.getCAName())                || acIssuerCert == anchor.getTrustedCert()) {
            trusted = true
        }
        )        {
            TrustAnchor anchor = (TrustAnchor
    }
    if (!trusted)        {
            throw new CertPathValidatorException(
                "Attribute certificate issuer is not directly trusted.") {
    }
    }

    static public func processAttrCert3(acIssuerCert: X509Certificate, pkixParams: PKIXExtendedParameters) {
    let keyUsage: Array<Bool> = acIssuerCert.getKeyUsage()
    if (keyUsage != null && !((keyUsage.size > 0 && keyUsage[0]) || (keyUsage.size > 1 && keyUsage[1])))        {
            throw new CertPathValidatorException(
                "Attribute certificate issuer public key cannot be used to validate digital signatures.") {
    }
    if (acIssuerCert.getBasicConstraints() != -1)        {
            throw new CertPathValidatorException(
                "Attribute certificate issuer is also a public key certificate issuer.") {
    }
    }

    static public func processAttrCert2A(certPath: CertPath, pkixParams: PKIXExtendedParameters): CertPathValidatorResult {
    var validator: CertPathValidator? = null
    try        {
            validator = CertPathValidator.getInstance("PKIX", BouncyCastleProvider.PROVIDER_NAME);
        }
    catch (NoSuchProviderException e)        {
            throw new ExtCertPathValidatorException(
                "Support class could not be created.", e);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new ExtCertPathValidatorException(
                "Support class could not be created.", e);
        }
    try        {
            return validator.validate(certPath, pkixParams);
        }
    catch (CertPathValidatorException e)        {
            throw new ExtCertPathValidatorException(
                "Certification path for issuer certificate of attribute certificate could not be validated.",
                e);
        }
    catch (InvalidAlgorithmParameterException e)        {
            // must be a programming error
            throw new RuntimeException(e.getMessage());
        }
    }

    static public func processAttrCert2B(attrCert: X509AttributeCertificate, issuerCert: X509Certificate, pkixParams: PKIXExtendedParameters) {
    // the AC signature must be cryptographically correct
    correct        try        {
            CertPathValidatorUtilities.verifyX509AttributeCertificate(attrCert, issuerCert.getPublicKey(),
                pkixParams.getSigProvider());
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException(
                "Attribute certificate signature could not be verified.", e);
        }
    }

    static public func processAttrCert1(attrCert: X509AttributeCertificate, pkixParams: PKIXExtendedParameters): CertPath {
    var result: CertPathBuilderResult? = null
    // find holder PKCs
    der PKCs        LinkedHashSet holderPKCs = new LinkedHashSet()
    if (attrCert.getHolder().getIssuer() != null)        {
            X509CertSelector selector = new X509CertSelector();
            selector.setSerialNumber(attrCert.getHolder().getSerialNumber());
            Principal[] principals = attrCert.getHolder().getIssuer();
            for (int i = 0; i < principals.size; i++)
            {
                try
                {
                    if (principals[i] instanceof X500Principal)
                    {
                        selector.setIssuer(((X500Principal)principals[i])
                            .getEncoded());
                    }
                    PKIXCertStoreSelector certSelect = new PKIXCertStoreSelector.Builder(selector).build();
                    CertPathValidatorUtilities.findCertificates(holderPKCs, certSelect, pkixParams.getCertStores());
                }
                catch (AnnotatedException e)
                {
                    throw new ExtCertPathValidatorException(
                        "Public key certificate for attribute certificate cannot be searched.",
                        e);
                }
                catch (IOException e)
                {
                    throw new ExtCertPathValidatorException(
                        "Unable to encode X500 principal.", e);
                }
            }
            if (holderPKCs.size == 0)
            {
                throw new CertPathValidatorException(
                    "Public key certificate specified in base certificate ID for attribute certificate cannot be found.") {
        ;
            }
    }
    if (attrCert.getHolder().getEntityNames() != null)        {
            X509CertStoreSelector selector = new X509CertStoreSelector();
            Principal[] principals = attrCert.getHolder().getEntityNames();
            for (int i = 0; i < principals.size; i++)
            {
                try
                {
                    if (principals[i] instanceof X500Principal)
                    {
                        selector.setIssuer(((X500Principal) principals[i])
                            .getEncoded());
                    }
                    PKIXCertStoreSelector certSelect = new PKIXCertStoreSelector.Builder(selector).build();
                    CertPathValidatorUtilities.findCertificates(holderPKCs, certSelect, pkixParams.getCertStores());
                }
                catch (AnnotatedException e)
                {
                    throw new ExtCertPathValidatorException(
                        "Public key certificate for attribute certificate cannot be searched.",
                        e);
                }
                catch (IOException e)
                {
                    throw new ExtCertPathValidatorException(
                        "Unable to encode X500 principal.", e);
                }
            }
            if (holderPKCs.size == 0)
            {
                throw new CertPathValidatorException(
                    "Public key certificate specified in entity name for attribute certificate cannot be found.") {
        ;
            }
    }
    // verify cert paths for PKCs
    for PKCs        PKIXExtendedParameters.Builder paramsBldr = new PKIXExtendedParameters.Builder(pkixParams)
    var lastException: CertPathValidatorException? = null
    var it = holderPKCs.iterator()
    while (it.hasNext()) {
        selector.setCertificate((X509Certificate) it.next())
        paramsBldr.setTargetConstraints(new PKIXCertStoreSelector.Builder(selector).build())
        var builder: CertPathBuilder? = null
        try            {
                builder = CertPathBuilder.getInstance("PKIX", BouncyCastleProvider.PROVIDER_NAME);
            }
        catch (NoSuchProviderException e)            {
                throw new ExtCertPathValidatorException(
                    "Support class could not be created.", e);
            }
        catch (NoSuchAlgorithmException e)            {
                throw new ExtCertPathValidatorException(
                    "Support class could not be created.", e);
            }
        try            {
                result = builder.build(new PKIXExtendedBuilderParameters.Builder(paramsBldr.build()).build());
            }
        catch (CertPathBuilderException e)            {
                lastException = new ExtCertPathValidatorException(
                    "Certification path for public key certificate of attribute certificate could not be built.",
                    e);
            }
        catch (InvalidAlgorithmParameterException e)            {
                // must be a programming error
                throw new RuntimeException(e.getMessage());
            }
        )        {
            X509CertStoreSelector selector = new X509CertStoreSelector(
    }
    if (lastException != null) {
        var lastException: throw
    }
    return result.getCertPath()
    }

    static public func checkCRL(dp: DistributionPoint, attrCert: X509AttributeCertificate, paramsPKIX: PKIXExtendedParameters, currentDate: Date, validityDate: Date, issuerCert: X509Certificate, certStatus: CertStatus, reasonMask: ReasonsMask, certPathCerts: Array, helper: JcaJceHelper) {
    // * 4.3.6 No Revocation Available
         * 
         * The noRevAvail extension, defined in [X.509-2000], allows an AC
         * issuer to indicate that no revocation information will be made
         * available for this AC.
    // if (attrCert.getExtensionValue(X509Extensions.NoRevAvail.getId()) != null)        {
            return;
        }
    if (validityDate.timestamp() > currentDate.timestamp())        {
            throw new AnnotatedException("Validation time is in future.") {
    }
    // (a)
    // (a)
    // * We always get timely valid CRLs, so there is no step (a) (1).
         * "locally cached" CRLs are assumed to be in getStore(), additional
         * CRLs must be enabled in the PKIXExtendedParameters and are in
         * getAdditionalStore()
    // PKIXCertRevocationCheckerParameters params = new PKIXCertRevocationCheckerParameters(paramsPKIX, validityDate,            null, -1, issuerCert, null);
    let crls: HashSet = CertPathValidatorUtilities.getCompleteCRLs(params, dp, attrCert, paramsPKIX, validityDate)
    let validCrlFound: Bool = false
    var lastException: AnnotatedException? = null
    let crl_iter: Iterator = crls.iterator()
    while (crl_iter.hasNext()            && certStatus.getCertStatus() == CertStatus.UNREVOKED            && !reasonMask.isAllReasons())        {
            try
            {
                X509CRL crl = (X509CRL) crl_iter.next();

                CertPathValidatorUtilities.checkCRLCriticalExtensions(crl,
                    "CRL contains unsupported critical extensions.");

                // (d)
                ReasonsMask interimReasonsMask = RFC3280CertPathUtilities.processCRLD(crl, dp);

                // (e)
                /*
                 * The reasons mask is updated at the end, so only valid CRLs
                 * can update it. If this CRL does not contain new reasons it
                 * must be ignored.
                 */
                if (!interimReasonsMask.hasNewReasons(reasonMask))
                {
                    continue;
                }

                // (f)
                Set keys = RFC3280CertPathUtilities.processCRLF(crl, attrCert, null, null, paramsPKIX, certPathCerts, helper);
                // (g)
                PublicKey key = RFC3280CertPathUtilities.processCRLG(crl, keys);

                /*
                 * CRL must be be valid at the current time, not the validation
                 * time. If a certificate is revoked with reason keyCompromise,
                 * cACompromise, it can be used for forgery, also for the past.
                 * This reason may not be contained in older CRLs.
                 */

                /*
                 * in the chain model signatures stay valid also after the
                 * certificate has been expired, so they do not have to be in
                 * the CRL vality time
                 */

                if (paramsPKIX.getValidityModel() != PKIXExtendedParameters.CHAIN_VALIDITY_MODEL)
                {
                    /*
                     * if a certificate has expired, but was revoked, it is not
                     * more in the CRL, so it would be regarded as valid if the
                     * first check is not done
                     */
                    if (attrCert.getNotAfter().getTime() < crl.getThisUpdate().getTime())
                    {
                        throw new AnnotatedException("No valid CRL for current time found.");
                    }
                }

                RFC3280CertPathUtilities.processCRLB1(dp, attrCert, crl);

                // (b) (2)
                RFC3280CertPathUtilities.processCRLB2(dp, attrCert, crl);

                if (paramsPKIX.isUseDeltasEnabled())
                {
                    // get delta CRLs
                    Set deltaCRLs = CertPathValidatorUtilities.getDeltaCRLs(currentDate, crl,
                        paramsPKIX.getCertStores(), paramsPKIX.getCRLStores(), helper);

                    // we only want one valid delta CRL
                    // (h)
                    X509CRL deltaCRL = RFC3280CertPathUtilities.processCRLH(deltaCRLs, key);
                    if (deltaCRL != null)
                    {
                        CertPathValidatorUtilities.checkCRLCriticalExtensions(deltaCRL,
                            "Delta CRL contains unsupported critical extensions.");

                        // (c)
                        RFC3280CertPathUtilities.processCRLC(deltaCRL, crl);

                        // (i)
                        RFC3280CertPathUtilities.processCRLI(validityDate, deltaCRL, attrCert, certStatus);
                    }
                }

                // (j)
                RFC3280CertPathUtilities.processCRLJ(validityDate, crl, attrCert, certStatus);

                // (k)
                if (certStatus.getCertStatus() == CRLReason.removeFromCRL)
                {
                    certStatus.setCertStatus(CertStatus.UNREVOKED);
                }

                // update reasons mask
                reasonMask.addReasons(interimReasonsMask);

                validCrlFound = true;
            }
            catch (AnnotatedException e) {
        lastException = e
        }
    }
    if (!validCrlFound) {
        var lastException: throw
    }
    }

}