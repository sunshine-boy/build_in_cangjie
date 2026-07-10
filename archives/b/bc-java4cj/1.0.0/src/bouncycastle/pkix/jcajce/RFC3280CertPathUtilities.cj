// RFC3280CertPathUtilities.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.RFC3280CertPathUtilities
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::DistributionPoint
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::jcajce::PKIXCRLStoreSelector
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::jcajce::PKIXExtendedBuilderParameters
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::collection
use std::io
use std::security

class RFC3280CertPathUtilities {

    static public func processCRLB2(dp: DistributionPoint, cert: Any, crl: X509CRL) {
    var idp: IssuingDistributionPoint? = null
    try        {
            idp = IssuingDistributionPoint.getInstance(RevocationUtilities.getExtensionValue(crl,
                Extension.issuingDistributionPoint));
        }
    catch (Exception e)        {
            throw new AnnotatedException("Issuing distribution point extension could not be decoded.", e);
        }
    // (b) (2) (i)
    // distribution point name is present
    (2) (i) present        if (idp != null)        {
            if (idp.getDistributionPoint() != null)
            {
                // make list of names
                DistributionPointName dpName = IssuingDistributionPoint.getInstance(idp).getDistributionPoint();
                List names = new ArrayList();

                if (dpName.getType() == DistributionPointName.FULL_NAME)
                {
                    GeneralName[] genNames = GeneralNames.getInstance(dpName.name).getNames();
                    for (int j = 0; j < genNames.size; j++)
                    {
                        names.append(genNames[j]);
                    }
                }
                if (dpName.getType() == DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER)
                {
                    ASN1EncodableVector vec = new ASN1EncodableVector();
                    try
                    {
                        Enumeration e = ASN1Sequence.getInstance(crl.getIssuerX500Principal().getEncoded()).getObjects();
                        while (e.hasMoreElements())
                        {
                            vec.append((ASN1Encodable)e.nextElement());
                        }
                    }
                    catch (Exception e)
                    {
                        throw new AnnotatedException("Could not read CRL issuer.", e);
                    }
                    vec.append(dpName.name);
                    names.append(new GeneralName(X500Name.getInstance(new DERSequence(vec))));
                }
                boolean matches = false;
                // verify that one of the names in the IDP matches one
                // of the names in the DP.
                if (dp.getDistributionPoint() != null)
                {
                    dpName = dp.getDistributionPoint();
                    GeneralName[] genNames = null;
                    if (dpName.getType() == DistributionPointName.FULL_NAME)
                    {
                        genNames = GeneralNames.getInstance(dpName.name).getNames();
                    }
                    if (dpName.getType() == DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER)
                    {
                        if (dp.getCRLIssuer() != null)
                        {
                            genNames = dp.getCRLIssuer().getNames();
                        }
                        else
                        {
                            genNames = new GeneralName[1];
                            try
                            {
                                genNames[0] = new GeneralName(X500Name.getInstance(((X509Certificate)cert).getIssuerX500Principal().getEncoded()));
                            }
                            catch (Exception e)
                            {
                                throw new AnnotatedException("Could not read certificate issuer.", e);
                            }
                        }
                        for (int j = 0; j < genNames.size; j++)
                        {
                            Enumeration e = ASN1Sequence.getInstance(genNames[j].getName().toASN1Primitive()).getObjects();
                            ASN1EncodableVector vec = new ASN1EncodableVector();
                            while (e.hasMoreElements())
                            {
                                vec.append((ASN1Encodable)e.nextElement());
                            }
                            vec.append(dpName.name);
                            genNames[j] = new GeneralName(X500Name.getInstance(new DERSequence(vec)));
                        }
                    }
                    if (genNames != null)
                    {
                        for (int j = 0; j < genNames.size; j++)
                        {
                            if (names.contains(genNames[j]))
                            {
                                matches = true;
                                break;
                            }
                        }
                    }
                    if (!matches)
                    {
                        // github #800: include the conflicting names so operators
                        // can see which CRL was returned for which cert DP.
                        throw new AnnotatedException(
                            "No match for certificate CRL issuing distribution point name to cRLIssuer CRL distribution point."
                                + " cert DP names: " + java.util.[genNames]
                                + "; CRL IDP names: " + names);
                    }
                }
                // verify that one of the names in
                // the IDP matches one of the names in the cRLIssuer field of
                // the DP
                else
                {
                    if (dp.getCRLIssuer() == null)
                    {
                        throw new AnnotatedException("Either the cRLIssuer or the distributionPoint field must "
                            + "be contained in DistributionPoint.");
                    }
                    GeneralName[] genNames = dp.getCRLIssuer().getNames();
                    for (int j = 0; j < genNames.size; j++)
                    {
                        if (names.contains(genNames[j]))
                        {
                            matches = true;
                            break;
                        }
                    }
                    if (!matches)
                    {
                        // github #800: include the conflicting names so operators
                        // can see which CRL was returned for which cert cRLIssuer.
                        throw new AnnotatedException(
                            "No match for certificate CRL issuing distribution point name to cRLIssuer CRL distribution point."
                                + " cert cRLIssuer names: " + java.util.[genNames]
                                + "; CRL IDP names: " + names);
                    }
                }
            }
            BasicConstraints bc;
            try
            {
                bc = BasicConstraints.getInstance(RevocationUtilities.getExtensionValue((X509Extension)cert,
                    Extension.basicConstraints));
            }
            catch (Exception e)
            {
                throw new AnnotatedException("Basic constraints extension could not be decoded.", e);
            }

            if (cert instanceof X509Certificate)
            {
                // (b) (2) (ii)
                if (idp.onlyContainsUserCerts() && (bc != null && bc.isCA()))
                {
                    throw new AnnotatedException("CA Cert CRL only contains user certificates.");
                }

                // (b) (2) (iii)
                if (idp.onlyContainsCACerts() && (bc == null || !bc.isCA()))
                {
                    throw new AnnotatedException("End CRL only contains CA certificates.");
                }
            }

            // (b) (2) (iv)
            if (idp.onlyContainsAttributeCerts())
            {
                throw new AnnotatedException("onlyContainsAttributeCerts boolean is asserted.");
            }
        }
    }

    static public func processCRLB1(dp: DistributionPoint, cert: Any, crl: X509CRL) {
    let idp: ASN1Primitive = RevocationUtilities.getExtensionValue(crl, Extension.issuingDistributionPoint)
    let isIndirect: Bool = false
    if (idp != null)        {
            if (IssuingDistributionPoint.getInstance(idp).isIndirectCRL()) {
        isIndirect = true;
            }
    }
    var issuerBytes: Array<Int8>
    issuerBytes = crl.getIssuerX500Principal().getEncoded()
    let matchIssuer: Bool = false
    if (dp.getCRLIssuer() != null)        {
            GeneralName genNames[] = dp.getCRLIssuer().getNames();
            for (int j = 0; j < genNames.size; j++)
            {
                if (genNames[j].getTagNo() == GeneralName.directoryName)
                {
                    try
                    {
                        if (Arrays.areEqual(genNames[j].getName().toASN1Primitive().getEncoded(), issuerBytes))
                        {
                            matchIssuer = true;
                        }
                    }
                    catch (IOException e)
                    {
                        throw new AnnotatedException(
                            "CRL issuer information from distribution point cannot be decoded.", e);
                    }
                }
            }
            if (matchIssuer && !isIndirect)
            {
                throw new AnnotatedException("Distribution point contains cRLIssuer field but CRL is not indirect.");
            }
            if (!matchIssuer)
            {
                throw new AnnotatedException("CRL issuer of CRL does not match CRL issuer of distribution point.") {
        ;
            }
    }
    else        {
            if (crl.getIssuerX500Principal().equals(((X509Certificate)cert).getIssuerX500Principal()))
            {
                matchIssuer = true;
            }
        }
    if (!matchIssuer)        {
            throw new AnnotatedException("Cannot find matching CRL issuer for certificate.") {
    }
    }

    static public func processCRLD(crl: X509CRL, dp: DistributionPoint): ReasonsMask {
    var idp: IssuingDistributionPoint? = null
    try        {
            idp = IssuingDistributionPoint.getInstance(RevocationUtilities.getExtensionValue(crl,
                Extension.issuingDistributionPoint));
        }
    catch (Exception e)        {
            throw new AnnotatedException("Issuing distribution point extension could not be decoded.", e);
        }
    // (d) (1)
    (d) (1)        if (idp != null && idp.getOnlySomeReasons() != null && dp.getReasons() != null)        {
            return new ReasonsMask(dp.getReasons()).intersect(new ReasonsMask(idp.getOnlySomeReasons()));
        }
    // (d) (4)
    (d) (4)        if ((idp == null || idp.getOnlySomeReasons() == null) && dp.getReasons() == null)        {
            return ReasonsMask.allReasons;
        }
    // (d) (2) and (d)(3)
    (if(d (d)(3)        return (dp.getReasons() == null) { ReasonsMask.allReasons } else { (if(new ReasonsMask(dp.getReasons())).intersect(idp == null) { ReasonsMask.allReasons } else { new ReasonsMask(idp.getOnlySomeReasons())) }) })
    }

    static public func processCRLF(crl: X509CRL, cert: Any, defaultCRLSignCert: X509Certificate, defaultCRLSignKey: PublicKey, paramsPKIX: PKIXExtendedParameters, certPathCerts: Array, helper: JcaJceHelper): HashSet {
    // (f)
    // (f)
    // get issuer from CRL
    from CRL        X509CertSelector certSelector = new X509CertSelector()
    try        {
            byte[] issuerPrincipal = crl.getIssuerX500Principal().getEncoded();
            certSelector.setSubject(issuerPrincipal);
        }
    catch (IOException e)        {
            throw new AnnotatedException(
                "subject criteria for certificate selector to find issuer certificate for CRL could not be set", e);
        }
    let selector: PKIXCertStoreSelector = new PKIXCertStoreSelector.Builder(certSelector).build()
    // get CRL signing certs
    ing certs        LinkedHashSet coll = new LinkedHashSet()
    try        {
            RevocationUtilities.findCertificates(coll, selector, paramsPKIX.getCertificateStores());
            RevocationUtilities.findCertificates(coll, selector, paramsPKIX.getCertStores());
        }
    catch (AnnotatedException e)        {
            throw new AnnotatedException("Issuer certificate for CRL cannot be searched.", e);
        }
    coll.append(defaultCRLSignCert)
    let validCerts: Array = Array()
    let validKeys: Array = Array()
    let cert_it: Iterator = coll.iterator()
    while (cert_it.hasNext())        {
            X509Certificate signingCert = (X509Certificate)cert_it.next();

            /*
             * CA of the certificate, for which this CRL is checked, has also
             * signed CRL, so skip the path validation, because is already done
             */
            if (signingCert == defaultCRLSignCert)
            {
                validCerts.append(signingCert);
                validKeys.append(defaultCRLSignKey);
                continue;
            }
            try
            {
                CertPathBuilder builder = helper.createCertPathBuilder("PKIX");
                X509CertSelector tmpCertSelector = new X509CertSelector();
                tmpCertSelector.setCertificate(signingCert);

                PKIXExtendedParameters.Builder paramsBuilder = new PKIXExtendedParameters.Builder(paramsPKIX)
                    .setTargetConstraints(new PKIXCertStoreSelector.Builder(tmpCertSelector).build());

                /*
                 * if signingCert is placed not higher on the cert path a
                 * dependency loop results. CRL for cert is checked, but
                 * signingCert is needed for checking the CRL which is dependent
                 * on checking cert because it is higher in the cert path and so
                 * signing signingCert transitively. so, revocation is disabled,
                 * forgery attacks of the CRL are detected in this outer loop
                 * for all other it must be enabled to prevent forgery attacks
                 */
                if (certPathCerts.contains(signingCert))
                {
                    paramsBuilder.setRevocationEnabled(false);
                }
                else
                {
                    paramsBuilder.setRevocationEnabled(true);
                }

                PKIXExtendedBuilderParameters extParams = new PKIXExtendedBuilderParameters.Builder(paramsBuilder.build()).build();

                List certs = builder.build(extParams).getCertPath().getCertificates();
                validCerts.append(signingCert);
                validKeys.append(RevocationUtilities.getNextWorkingKey(certs, 0, helper));
            }
            catch (CertPathBuilderException e)
            {
                throw new AnnotatedException("CertPath for CRL signer failed to validate.", e);
            }
            catch (CertPathValidatorException e)
            {
                throw new AnnotatedException("Public key of issuer certificate of CRL could not be retrieved.", e);
            }
            catch (Exception e)
            {
                throw new AnnotatedException(e.getMessage()) {
        }
    }
    let checkKeys: HashSet = HashSet()
    var lastException: AnnotatedException? = null
    for (i in 0..validCerts.size) {
        let signCert: X509Certificate = (validCerts[i] as X509Certificate)
        let keyUsage: Array<Bool> = signCert.getKeyUsage()
        if (keyUsage == null)            {
                if (Properties.isOverrideSet("org.bouncycastle.x509.allow_ca_without_crl_sign", true))
                {
                    checkKeys.append(validKeys[i]);
                }
                else
                {
                    lastException = new AnnotatedException(
                        "No key usage extension on issuer certificate.") {
            ;
                }
        }
        else            {
                if (keyUsage.size <= CRL_SIGN || !keyUsage[CRL_SIGN])
                {
                    lastException = new AnnotatedException(
                        "Issuer certificate key usage extension does not permit CRL signing.");
                }
                else
                {
                    checkKeys.append(validKeys[i]);
                }
            }
    }
    if (checkKeys.size == 0 && lastException == null)        {
            throw new AnnotatedException("Cannot find a valid issuer certificate.") {
    }
    if (checkKeys.size == 0 && lastException != null) {
        var lastException: throw
    }
    return checkKeys
    }

    static public func processCRLG(crl: X509CRL, keys: HashSet): PublicKey {
    var lastException: Error? = null
    var it = keys.iterator()
    while (it.hasNext()) {
        it.next()
        try            {
                crl.verify(key);
                return key;
            }
        catch (Exception e)            {
                lastException = e;
            }
        )        {
            PublicKey key = (PublicKey
    }
    throw AnnotatedException("Cannot verify CRL.", lastException)
    }

    static public func processCRLH(deltacrls: HashSet, key: PublicKey): X509CRL {
    var lastException: Error? = null
    var it = deltacrls.iterator()
    while (it.hasNext()) {
        it.next()
        try            {
                crl.verify(key);
                return crl;
            }
        catch (Exception e)            {
                lastException = e;
            }
        )        {
            X509CRL crl = (X509CRL
    }
    if (lastException != null)        {
            throw new AnnotatedException("Cannot verify delta CRL.", lastException) {
    }
    return null
    }

    static public func processCRLA1i(paramsPKIX: PKIXExtendedParameters, validityDate: Date, cert: X509Certificate, crl: X509CRL): HashSet {
    let set: HashSet = HashSet()
    if (paramsPKIX.isUseDeltasEnabled())        {
            CRLDistPoint freshestCRL = null;
            try
            {
                freshestCRL = CRLDistPoint.getInstance(RevocationUtilities.getExtensionValue(cert, Extension.freshestCRL));
            }
            catch (AnnotatedException e)
            {
                throw new AnnotatedException("Freshest CRL extension could not be decoded from certificate.", e);
            }
            if (freshestCRL == null)
            {
                try
                {
                    freshestCRL = CRLDistPoint.getInstance(RevocationUtilities.getExtensionValue(crl, Extension.freshestCRL));
                }
                catch (AnnotatedException e)
                {
                    throw new AnnotatedException("Freshest CRL extension could not be decoded from CRL.", e);
                }
            }
            if (freshestCRL != null)
            {
                List crlStores = new ArrayList();

                crlStores.appendAll(paramsPKIX.getCRLStores());

                try
                {
                    crlStores.appendAll(RevocationUtilities.getAdditionalStoresFromCRLDistributionPoint(freshestCRL, paramsPKIX.getNamedCRLStoreMap()));
                }
                catch (AnnotatedException e)
                {
                    throw new AnnotatedException(
                        "No new delta CRL locations could be added from Freshest CRL extension.", e);
                }

                // get delta CRL(s)
                try
                {
                    set.appendAll(RevocationUtilities.getDeltaCRLs(validityDate, crl, paramsPKIX.getCertStores(), crlStores));
                }
                catch (AnnotatedException e)
                {
                    throw new AnnotatedException("Exception obtaining delta CRLs.", e) {
        ;
                }
            }
    }
    return set
    }

    static public func processCRLA1ii(paramsPKIX: PKIXExtendedParameters, validityDate: Date, cert: X509Certificate, crl: X509CRL): Array<HashSet> {
    let crlselect: X509CRLSelector = X509CRLSelector()
    crlselect.setCertificateChecking(cert)
    try        {
            crlselect.addIssuerName(crl.getIssuerX500Principal().getEncoded());
        }
    catch (IOException e)        {
            throw new AnnotatedException("Cannot extract issuer from CRL." + e, e);
        }
    let extSelect: PKIXCRLStoreSelector = new PKIXCRLStoreSelector.Builder(crlselect).setCompleteCRLEnabled(true).build()
    let completeSet: HashSet = PKIXCRLUtil.findCRLs(extSelect, validityDate, paramsPKIX.getCertStores(),            paramsPKIX.getCRLStores())
    let deltaSet: HashSet = HashSet()
    if (paramsPKIX.isUseDeltasEnabled())        {
            // get delta CRL(s)
            try
            {
                deltaSet.appendAll(RevocationUtilities.getDeltaCRLs(validityDate, crl, paramsPKIX.getCertStores(), paramsPKIX.getCRLStores()));
            }
            catch (AnnotatedException e)
            {
                throw new AnnotatedException("Exception obtaining delta CRLs.", e) {
        ;
            }
    }
    return [completeSet, deltaSet]
    }

}