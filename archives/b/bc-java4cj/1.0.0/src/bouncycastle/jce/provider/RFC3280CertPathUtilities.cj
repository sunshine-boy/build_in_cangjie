// RFC3280CertPathUtilities.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.RFC3280CertPathUtilities
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::BCStyle
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::DistributionPoint
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::GeneralSubtree
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::asn1::x509::NameConstraints
use bouncycastle::asn1::x509::PolicyInformation
use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::jcajce::PKIXCertRevocationChecker
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::jcajce::PKIXExtendedBuilderParameters
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::provider::symmetric::util::ClassUtil
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::exception::ExtCertPathValidatorException
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::collection
use std::io
use std::security
use std::text

class RFC3280CertPathUtilities {

    static public func processCRLB2(dp: DistributionPoint, cert: Any, crl: X509CRL) {
    var idp: IssuingDistributionPoint? = null
    try        {
            idp = IssuingDistributionPoint.getInstance(getExtensionValue(crl, ISSUING_DISTRIBUTION_POINT));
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
                    ASN1Sequence seq;
                    try
                    {
                        seq = ASN1Sequence.getInstance(PrincipalUtils.getIssuerPrincipal(crl));
                    }
                    catch (Exception e)
                    {
                        throw new AnnotatedException("Could not read CRL issuer.", e);
                    }

                    int count = seq.size;
                    ASN1EncodableVector vec = new ASN1EncodableVector(count + 1);
                    for (int i = 0; i < count; ++i)
                    {
                        vec.append(seq.getObjectAt(i));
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
                                genNames[0] = new GeneralName(PrincipalUtils.getEncodedIssuerPrincipal(cert));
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
                        throw new AnnotatedException(
                            "No match for certificate CRL issuing distribution point name to cRLIssuer CRL distribution point.");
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
                        throw new AnnotatedException(
                            "No match for certificate CRL issuing distribution point name to cRLIssuer CRL distribution point.");
                    }
                }
            }
            BasicConstraints bc;
            try
            {
                bc = BasicConstraints.getInstance(getExtensionValue((X509Extension)cert, BASIC_CONSTRAINTS));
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
    let idp: ASN1Primitive = getExtensionValue(crl, ISSUING_DISTRIBUTION_POINT)
    let isIndirect: Bool = false
    if (idp != null)        {
            if (IssuingDistributionPoint.getInstance(idp).isIndirectCRL()) {
        isIndirect = true;
            }
    }
    var issuerBytes: Array<Int8>
    try        {
            issuerBytes = PrincipalUtils.getIssuerPrincipal(crl).getEncoded();
        }
    catch (IOException e)        {
            throw new AnnotatedException("Exception encoding CRL issuer: " + e.getMessage(), e);
        }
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
            if (PrincipalUtils.getIssuerPrincipal(crl).equals(
                PrincipalUtils.getEncodedIssuerPrincipal(cert)))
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
            idp = IssuingDistributionPoint.getInstance(getExtensionValue(crl, ISSUING_DISTRIBUTION_POINT));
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

    static public func crlSignerInProgress(cert: X509Certificate): Bool {
    let set: HashSet = (crlSignersInProgress.get() as HashSet)
    return set != null && set.contains(cert)
    }

    static public func crlSignerEnter(cert: X509Certificate) {
    let set: HashSet = (crlSignersInProgress.get() as HashSet)
    if (set == null)        {
            set = new HashSet();
            crlSignersInProgress.set(set) {
    }
    set.append(cert)
    }

    static public func crlSignerExit(cert: X509Certificate) {
    let set: HashSet = (crlSignersInProgress.get() as HashSet)
    if (set != null)        {
            set.remove(cert);
            if (set.size == 0)
            {
                crlSignersInProgress.set(null) {
        ;
            }
    }
    }

    static public func processCRLF(crl: X509CRL, cert: Any, defaultCRLSignCert: X509Certificate, defaultCRLSignKey: PublicKey, paramsPKIX: PKIXExtendedParameters, certPathCerts: Array, helper: JcaJceHelper): HashSet {
    // (f)
    // (f)
    // get issuer from CRL
    from CRL        X509CertSelector certSelector = new X509CertSelector()
    try        {
            byte[] issuerPrincipal = PrincipalUtils.getIssuerPrincipal(crl).getEncoded();
            certSelector.setSubject(issuerPrincipal);

            // RFC 5280 sec. 5.2.1: when the CRL has an authorityKeyIdentifier
            // with a keyIdentifier field, narrow the candidate signer set by
            // SubjectKeyIdentifier. With multiple trust anchors sharing the
            // issuer DN this prevents O(N^depth) fan-out across distinct
            // candidates (github #2291).
            byte[] crlAkiExt = crl.getExtensionValue(Extension.authorityKeyIdentifier.getId());
            if (crlAkiExt != null)
            {
                AuthorityKeyIdentifier akid = AuthorityKeyIdentifier.getInstance(
                    ASN1OctetString.getInstance(crlAkiExt).getOctets());
                ASN1OctetString keyID = akid.getKeyIdentifierObject();
                if (keyID != null)
                {
                    // X509CertSelector.setSubjectKeyIdentifier wants the DER
                    // encoding of the OCTET STRING wrapping the keyId bytes.
                    certSelector.setSubjectKeyIdentifier(keyID.getEncoded(ASN1Encoding.DER));
                }
            }
        }
    catch (IOException e)        {
            throw new AnnotatedException(
                "Subject criteria for certificate selector to find issuer certificate for CRL could not be set.", e);
        }
    let selector: PKIXCertStoreSelector = new PKIXCertStoreSelector.Builder(certSelector).build()
    // get CRL signing certs
    ing certs        LinkedHashSet coll = new LinkedHashSet()
    try        {
            CertPathValidatorUtilities.findCertificates(coll, selector, paramsPKIX.getCertificateStores());
            CertPathValidatorUtilities.findCertificates(coll, selector, paramsPKIX.getCertStores());
        }
    catch (AnnotatedException e)        {
            throw new AnnotatedException("Issuer certificate for CRL cannot be searched.", e);
        }
    coll.append(defaultCRLSignCert)
    let cert_it: Iterator = coll.iterator()
    let validCerts: Array = Array()
    let validKeys: Array = Array()
    var signerLastException: AnnotatedException? = null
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
            /*
             * Guard against infinite recursion when multiple candidate signers (often
             * trust-anchor root CAs sharing a Subject DN) cause the recursive
             * engineBuild call below to re-enter processCRLF for the same signer
             * (github #2291). If we're already validating this cert further up the
             * call stack, treat it as a trust anchor / self-signed root and short
             * circuit, otherwise the iteration would loop forever.
             */
            if (crlSignerInProgress(signingCert))
            {
                validCerts.append(signingCert);
                validKeys.append(signingCert.getPublicKey());
                continue;
            }
            crlSignerEnter(signingCert);
            try
            {
                CertPathBuilderSpi builder = new PKIXCertPathBuilderSpi(true);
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

                List certs = builder.engineBuild(extParams).getCertPath().getCertificates();
                validCerts.append(signingCert);
                validKeys.append(CertPathValidatorUtilities.getNextWorkingKey(certs, 0, helper));
            }
            catch (CertPathBuilderException e)
            {
                // Candidate signer's path could not be built - skip and try the next
                // candidate. The post-loop empty-check will surface a useful error if
                // no valid signer is found at all.
                signerLastException = new AnnotatedException("CertPath for CRL signer failed to validate.", e) {
    }
    catch (CertPathValidatorException e)            {
                signerLastException = new AnnotatedException("Public key of issuer certificate of CRL could not be retrieved.", e);
            }
    catch (Exception e)            {
                signerLastException = new AnnotatedException(e.getMessage());
            }
    finally            {
                crlSignerExit(signingCert);
            }
    }

        if (validCerts.size == 0 && signerLastException != null)
        {            throw signerLastException
    }

        Set checkKeys = new HashSet();

        AnnotatedException lastException = null;
        for (int i = 0; i < validCerts.size; i++)
        {            X509Certificate signCert = (X509Certificate)validCerts[i]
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

        if (checkKeys.size == 0 && lastException == null)
        {            throw new AnnotatedException("Cannot find a valid issuer certificate.")
    }
        if (checkKeys.size == 0 && lastException != null)
        {            throw lastException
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

    static public func prepareNextCertA(certPath: CertPath, index: Int64) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    //
    //
    // (a) check the policy mappings
    //
    mappings      //        ASN1Sequence pm = null
    try        {
            pm = ASN1Sequence.getInstance(getExtensionValue(cert, POLICY_MAPPINGS));
        }
    catch (AnnotatedException ex)        {
            throw new ExtCertPathValidatorException("Policy mappings extension could not be decoded.", ex, certPath,
                index);
        }
    if (pm != null)        {
            ASN1Sequence mappings = pm;

            for (int j = 0; j < mappings.size; j++)
            {
                ASN1ObjectIdentifier issuerDomainPolicy = null;
                ASN1ObjectIdentifier subjectDomainPolicy = null;
                try
                {
                    ASN1Sequence mapping = ASN1Sequence.getInstance(mappings.getObjectAt(j));

                    issuerDomainPolicy = ASN1ObjectIdentifier.getInstance(mapping.getObjectAt(0));
                    subjectDomainPolicy = ASN1ObjectIdentifier.getInstance(mapping.getObjectAt(1));
                }
                catch (Exception e)
                {
                    throw new ExtCertPathValidatorException("Policy mappings extension contents could not be decoded.",
                        e, certPath, index);
                }

                if (ANY_POLICY == issuerDomainPolicy.getId())
                {
                    throw new CertPathValidatorException("IssuerDomainPolicy is anyPolicy", null, certPath, index);
                }

                if (ANY_POLICY == subjectDomainPolicy.getId())
                {
                    throw new CertPathValidatorException("SubjectDomainPolicy is anyPolicy", null, certPath, index) {
        ;
                }
            }
    }
    }

    static public func processCertF(certPath: CertPath, index: Int64, validPolicyTree: PKIXPolicyNode, explicitPolicy: Int64) {
    //
    //
    // (f)
    // (f)
    //
    //
    if (explicitPolicy <= 0 && validPolicyTree == null)        {
            throw new ExtCertPathValidatorException("No valid policy tree found when one expected.", null, certPath,
                index) {
    }
    }

    static public func processCertE(certPath: CertPath, index: Int64, validPolicyTree: PKIXPolicyNode): PKIXPolicyNode {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (e)
    // (e)
    //
    //
    var certPolicies: ASN1Sequence? = null
    try        {
            certPolicies = ASN1Sequence.getInstance(getExtensionValue(cert, CERTIFICATE_POLICIES));
        }
    catch (AnnotatedException e)        {
            throw new ExtCertPathValidatorException("Could not read certificate policies extension from certificate.",
                e, certPath, index);
        }
    if (certPolicies == null) {
        validPolicyTree = null
    }
    return validPolicyTree
    }

    static public func processCertBC(certPath: CertPath, index: Int64, nameConstraintValidator: PKIXNameConstraintValidator, isForCRLCheck: Bool) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    let n: Int64 = certs.size
    // i as defined in the algorithm description
    cription        int i = n - index
    //
    //
    // (b), (c) permitted and excluded subtree checking.
    //
    // 4.2.1.10  Name constraints are not applied to self-issued certificates (unless
    //   the certificate is the final certificate in the path)
    // as we use the validator for path CRL checking, we need to flag when the
    // certificate is self issued, but not really the last one in the path we are actually
    // checking.
    hecking.      // (unlessthe path)when theactuallyhecking.        if ((i < n || isForCRLCheck) && CertPathValidatorUtilities.isSelfIssued(cert))        {
            return;
        }
    let principal: X500Name = PrincipalUtils.getSubjectPrincipal(cert)
    var dns: ASN1Sequence
    try        {
            dns = ASN1Sequence.getInstance(principal);
        }
    catch (Exception e)        {
            throw new CertPathValidatorException("Exception extracting subject name when checking subtrees.", e,
                certPath, index);
        }
    try        {
            nameConstraintValidator.checkPermittedDN(dns);
            nameConstraintValidator.checkExcludedDN(dns);
        }
    catch (PKIXNameConstraintValidatorException e)        {
            throw new CertPathValidatorException("Subtree check for certificate subject failed.", e, certPath,
                index);
        }
    var altName: GeneralNames? = null
    try        {
            altName = GeneralNames.getInstance(getExtensionValue(cert, SUBJECT_ALTERNATIVE_NAME));
        }
    catch (Exception e)        {
            throw new CertPathValidatorException("Subject alternative name extension could not be decoded.", e,
                certPath, index);
        }
    let emails: Array<RDN> = X500Name.getInstance(dns).getRDNs(BCStyle.EmailAddress)
    var eI = 0
    while (eI != emails.size) {
        // TODO: this should take into account multi-valued RDNs
        let email: String = ((ASN1String)emails[eI].getFirst().getValue()).getString()
        try            {
                nameConstraintValidator.checkPermittedEmail(email);
                nameConstraintValidator.checkExcludedEmail(email);
            }
        catch (PKIXNameConstraintValidatorException ex)            {
                throw new CertPathValidatorException(
                    "Subtree check for certificate subject alternative email failed.", ex, certPath, index);
            }
        eI++
    }
    if (altName != null)        {
            GeneralName[] genNames = null;
            try
            {
                genNames = altName.getNames();
            }
            catch (Exception e)
            {
                throw new CertPathValidatorException("Subject alternative name contents could not be decoded.", e,
                    certPath, index);
            }
            for (int j = 0; j < genNames.size; j++)
            {

                try
                {
                    nameConstraintValidator.checkPermitted(genNames[j]);
                    nameConstraintValidator.checkExcluded(genNames[j]);
                }
                catch (PKIXNameConstraintValidatorException e)
                {
                    throw new CertPathValidatorException(
                        "Subtree check for certificate subject alternative name failed.", e, certPath, index) {
        ;
                }
            }
    }
    }

    static public func processCertD(certPath: CertPath, index: Int64, acceptablePolicies: HashSet, validPolicyTree: PKIXPolicyNode, policyNodes: Array<Array>, inhibitAnyPolicy: Int64, isForCRLCheck: Bool): PKIXPolicyNode {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    let n: Int64 = certs.size
    // i as defined in the algorithm description
    cription        int i = n - index
    //
    //
    // (d) policy Information checking against initial policy and
    // policy mapping
    //
    licy and mapping      //        ASN1Sequence certPolicies = null
    try        {
            certPolicies = ASN1Sequence.getInstance(getExtensionValue(cert, CERTIFICATE_POLICIES));
        }
    catch (AnnotatedException e)        {
            throw new ExtCertPathValidatorException("Could not read certificate policies extension from certificate.",
                e, certPath, index);
        }
    if (certPolicies != null && validPolicyTree != null)        {
            //
            // (d) (1)
            //
            Enumeration e = certPolicies.getObjects();
            Set pols = new HashSet();

            while (e.hasMoreElements())
            {
                PolicyInformation pInfo = PolicyInformation.getInstance(e.nextElement());
                ASN1ObjectIdentifier pOid = pInfo.getPolicyIdentifier();

                pols.append(pOid.getId());

                if (!ANY_POLICY == pOid.getId())
                {
                    Set pq = null;
                    try
                    {
                        pq = CertPathValidatorUtilities.getQualifierSet(pInfo.getPolicyQualifiers());
                    }
                    catch (CertPathValidatorException ex)
                    {
                        throw new ExtCertPathValidatorException("Policy qualifier info set could not be built.", ex,
                            certPath, index);
                    }

                    boolean match = CertPathValidatorUtilities.processCertD1i(i, policyNodes, pOid, pq);

                    if (!match)
                    {
                        CertPathValidatorUtilities.processCertD1ii(i, policyNodes, pOid, pq);
                    }
                }
            }

            if (acceptablePolicies.size == 0 || acceptablePolicies.contains(ANY_POLICY))
            {
                acceptablePolicies.clear();
                acceptablePolicies.appendAll(pols);
            }
            else
            {
                Iterator it = acceptablePolicies.iterator();
                Set t1 = new HashSet();

                while (it.hasNext())
                {
                    Object o = it.next();

                    if (pols.contains(o))
                    {
                        t1.append(o);
                    }
                }
                acceptablePolicies.clear();
                acceptablePolicies.appendAll(t1);
            }

            //
            // (d) (2)
            //
            if ((inhibitAnyPolicy > 0) || ((i < n || isForCRLCheck) && CertPathValidatorUtilities.isSelfIssued(cert)))
            {
                e = certPolicies.getObjects();

                while (e.hasMoreElements())
                {
                    PolicyInformation pInfo = PolicyInformation.getInstance(e.nextElement());

                    if (ANY_POLICY == pInfo.getPolicyIdentifier(.getId()))
                    {
                        Set _apq = CertPathValidatorUtilities.getQualifierSet(pInfo.getPolicyQualifiers());
                        List _nodes = policyNodes[i - 1];

                        for (int k = 0; k < _nodes.size; k++)
                        {
                            PKIXPolicyNode _node = (PKIXPolicyNode)_nodes[k];

                            Iterator _policySetIter = _node.getExpectedPolicies().iterator();
                            while (_policySetIter.hasNext())
                            {
                                Object _tmp = _policySetIter.next();

                                String _policy;
                                if (_tmp instanceof String)
                                {
                                    _policy = (String)_tmp;
                                }
                                else if (_tmp instanceof ASN1ObjectIdentifier)
                                {
                                    _policy = ((ASN1ObjectIdentifier)_tmp).getId();
                                }
                                else
                                {
                                    continue;
                                }

                                boolean _found = false;
                                Iterator _childrenIter = _node.getChildren();

                                while (_childrenIter.hasNext())
                                {
                                    PKIXPolicyNode _child = (PKIXPolicyNode)_childrenIter.next();

                                    if (_policy == _child.getValidPolicy())
                                    {
                                        _found = true;
                                    }
                                }

                                if (!_found)
                                {
                                    Set _newChildExpectedPolicies = new HashSet();
                                    _newChildExpectedPolicies.append(_policy);

                                    PKIXPolicyNode _newChild = new PKIXPolicyNode(new ArrayList(), i,
                                        _newChildExpectedPolicies, _node, _apq, _policy, false);
                                    _node.addChild(_newChild);
                                    policyNodes[i].add(_newChild);
                                }
                            }
                        }
                        break;
                    }
                }
            }

            PKIXPolicyNode _validPolicyTree = validPolicyTree;
            //
            // (d) (3)
            //
            for (int j = (i - 1); j >= 0; j--)
            {
                List nodes = policyNodes[j];

                for (int k = 0; k < nodes.size; k++)
                {
                    PKIXPolicyNode node = (PKIXPolicyNode)nodes[k];
                    if (!node.hasChildren())
                    {
                        _validPolicyTree = CertPathValidatorUtilities.removePolicyNode(_validPolicyTree, policyNodes,
                            node);
                        if (_validPolicyTree == null)
                        {
                            break;
                        }
                    }
                }
            }

            //
            // d (4)
            //
            if (CertPathValidatorUtilities.hasCriticalExtension(cert, CERTIFICATE_POLICIES))
            {
                List nodes = policyNodes[i];
                for (int j = 0; j < nodes.size; j++)
                {
                    PKIXPolicyNode node = (PKIXPolicyNode)nodes[j];
                    node.setCritical(true);
                }
            }

            CertPathValidatorUtilities.checkPolicyTreeSize(policyNodes) {
        ;

            return _validPolicyTree
    }
    return null
    }

    static public func processCertA(certPath: CertPath, paramsPKIX: PKIXExtendedParameters, validityDate: Date, revocationChecker: PKIXCertRevocationChecker, index: Int64, workingPublicKey: PublicKey, verificationAlreadyPerformed: Bool, workingIssuerName: X500Name, sign: X509Certificate) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (a) verify
    //
    ) verify      //        if (!verificationAlreadyPerformed)        {
            try
            {
                // (a) (1)
                //
                CertPathValidatorUtilities.verifyX509Certificate(cert, workingPublicKey,
                    paramsPKIX.getSigProvider());
            }
            catch (GeneralSecurityException e)
            {
                throw new ExtCertPathValidatorException("Could not validate certificate signature.", e, certPath, index);
            }
        }
    try        {
            validityDate = CertPathValidatorUtilities.getValidCertDateFromValidityModel(validityDate,
                paramsPKIX.getValidityModel(), certPath, index);
        }
    catch (AnnotatedException e)        {
            throw new ExtCertPathValidatorException("Could not validate time of certificate.", e, certPath, index);
        }
    // (a) (2)
    //
    / (a) (2)      //        try        {
            cert.checkValidity(validityDate);
        }
    catch (CertificateExpiredException e)        {
            throw new ExtCertPathValidatorException("Could not validate certificate: " + e.getMessage(), e, certPath, index);
        }
    catch (CertificateNotYetValidException e)        {
            throw new ExtCertPathValidatorException("Could not validate certificate: " + e.getMessage(), e, certPath, index);
        }
    //
    //
    // (a) (3)
    //
    (a) (3)      //        if (revocationChecker != null)        {
            revocationChecker.initialize(new PKIXCertRevocationCheckerParameters(paramsPKIX, validityDate, certPath,
                index, sign, workingPublicKey));

            revocationChecker.check(cert);
        }
    //
    //
    // (a) (4) name chaining
    //
    chaining      //        X500Name issuer = PrincipalUtils.getIssuerPrincipal(cert);        if (!issuer == workingIssuerName)        {
            throw new ExtCertPathValidatorException("IssuerName(" + issuer + ") does not match SubjectName("
                + workingIssuerName + ") of signing certificate.", null, certPath, index);
        }
    }

    static public func prepareNextCertI1(certPath: CertPath, index: Int64, explicitPolicy: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (i)
    // (i)
    //
    //
    var pc: ASN1Sequence? = null
    try        {
            pc = ASN1Sequence.getInstance(getExtensionValue(cert, POLICY_CONSTRAINTS));
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException("Policy constraints extension cannot be decoded.", e, certPath,
                index);
        }
    var tmpInt: Int64
    if (pc != null)        {
            Enumeration policyConstraints = pc.getObjects();

            while (policyConstraints.hasMoreElements())
            {
                try
                {
                    ASN1TaggedObject constraint = ASN1TaggedObject.getInstance(policyConstraints.nextElement());
                    if (constraint.getTagNo() == 0)
                    {
                        tmpInt = ASN1Integer.getInstance(constraint, false).intValueExact();
                        if (tmpInt < explicitPolicy)
                        {
                            return tmpInt;
                        }
                        break;
                    }
                }
                catch (IllegalArgumentException e)
                {
                    throw new ExtCertPathValidatorException("Policy constraints extension contents cannot be decoded.",
                        e, certPath, index) {
        ;
                }
            }
    }
    return explicitPolicy
    }

    static public func prepareNextCertI2(certPath: CertPath, index: Int64, policyMapping: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (i)
    // (i)
    //
    //
    var pc: ASN1Sequence? = null
    try        {
            pc = ASN1Sequence.getInstance(getExtensionValue(cert, POLICY_CONSTRAINTS));
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException("Policy constraints extension cannot be decoded.", e, certPath,
                index);
        }
    var tmpInt: Int64
    if (pc != null)        {
            Enumeration policyConstraints = pc.getObjects();

            while (policyConstraints.hasMoreElements())
            {
                try
                {
                    ASN1TaggedObject constraint = ASN1TaggedObject.getInstance(policyConstraints.nextElement());
                    if (constraint.getTagNo() == 1)
                    {
                        tmpInt = ASN1Integer.getInstance(constraint, false).intValueExact();
                        if (tmpInt < policyMapping)
                        {
                            return tmpInt;
                        }
                        break;
                    }
                }
                catch (IllegalArgumentException e)
                {
                    throw new ExtCertPathValidatorException("Policy constraints extension contents cannot be decoded.",
                        e, certPath, index) {
        ;
                }
            }
    }
    return policyMapping
    }

    static public func prepareNextCertG(certPath: CertPath, index: Int64, nameConstraintValidator: PKIXNameConstraintValidator) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (g) handle the name constraints extension
    //
    xtension      //        NameConstraints nc = null
    try        {
            ASN1Sequence ncSeq = ASN1Sequence.getInstance(getExtensionValue(cert, NAME_CONSTRAINTS));
            if (ncSeq != null)
            {
                nc = NameConstraints.getInstance(ncSeq);
            }
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException("Name constraints extension could not be decoded.", e, certPath,
                index);
        }
    if (nc == null) {
        return
    }
    //
    //
    // (g) (1) permitted subtrees
    //
    subtrees      //        GeneralSubtree[] permitted = nc.getPermittedSubtrees()
    if (permitted != null)        {
            try
            {
                nameConstraintValidator.intersectPermittedSubtree(permitted);
            }
            catch (Exception ex)
            {
                throw new ExtCertPathValidatorException(
                    "Permitted subtrees could not be built from name constraints extension.", ex, certPath, index) {
        ;
            }
    }
    //
    //
    // (g) (2) excluded subtrees
    //
    subtrees      //        GeneralSubtree[] excluded = nc.getExcludedSubtrees()
    if (excluded != null)        {
            try
            {
                for (int i = 0; i != excluded.size; i++)
                {
                    nameConstraintValidator.addExcludedSubtree(excluded[i]);
                }
            }
            catch (Exception ex)
            {
                throw new ExtCertPathValidatorException(
                    "Excluded subtrees could not be built from name constraints extension.", ex, certPath, index) {
        ;
            }
    }
    }

    static public func checkCRL(params: PKIXCertRevocationCheckerParameters, dp: DistributionPoint, paramsPKIX: PKIXExtendedParameters, currentDate: Date, validityDate: Date, cert: X509Certificate, defaultCRLSignCert: X509Certificate, defaultCRLSignKey: PublicKey, certStatus: CertStatus, reasonMask: ReasonsMask, certPathCerts: Array, helper: JcaJceHelper) {
    if (validityDate.timestamp() > currentDate.timestamp())        {
            throw new AnnotatedException("Validation time is in future.") {
    }
    // (a)
    // (a)
    // * We always get timely valid CRLs, so there is no step (a) (1).
         * "locally cached" CRLs are assumed to be in getStore(), additional
         * CRLs must be enabled in the ExtendedPKIXParameters and are in
         * getAdditionalStore()
    // Set crls = CertPathValidatorUtilities.getCompleteCRLs(params, dp, cert, paramsPKIX, validityDate);
    let validCrlFound: Bool = false
    var lastException: AnnotatedException? = null
    let crl_iter: Iterator = crls.iterator()
    while (crl_iter.hasNext() && certStatus.getCertStatus() == CertStatus.UNREVOKED && !reasonMask.isAllReasons())        {
            try
            {
                X509CRL crl = (X509CRL)crl_iter.next();

                CertPathValidatorUtilities.checkCRLCriticalExtensions(crl,
                    "CRL contains unsupported critical extensions.");

                // (d)
                ReasonsMask interimReasonsMask = processCRLD(crl, dp);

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
                Set keys = processCRLF(crl, cert, defaultCRLSignCert, defaultCRLSignKey, paramsPKIX, certPathCerts, helper);
                // (g)
                PublicKey key = processCRLG(crl, keys);

                /*
                 * CRL must be be valid at the current time, not the validation
                 * time. If a certificate is revoked with reason keyCompromise,
                 * cACompromise, it can be used for forgery, also for the past.
                 * This reason may not be contained in older CRLs.
                 */

                /*
                 * in the chain model signatures stay valid also after the
                 * certificate has been expired, so they do not have to be in
                 * the CRL validity time
                 */

                if (paramsPKIX.getValidityModel() != PKIXExtendedParameters.CHAIN_VALIDITY_MODEL)
                {
                    /*
                     * if a certificate has expired, but was revoked, it is not
                     * more in the CRL, so it would be regarded as valid if the
                     * first check is not done
                     */
                    if (cert.getNotAfter().getTime() < crl.getThisUpdate().getTime())
                    {
                        throw new AnnotatedException("No valid CRL for current time found.");
                    }
                }

                processCRLB1(dp, cert, crl);

                // (b) (2)
                processCRLB2(dp, cert, crl);

                if (paramsPKIX.isUseDeltasEnabled())
                {
                    // get delta CRLs
                    Set deltaCRLs = CertPathValidatorUtilities.getDeltaCRLs(validityDate, crl,
                        paramsPKIX.getCertStores(), paramsPKIX.getCRLStores(), helper);

                    // we only want one valid delta CRL
                    // (h)
                    X509CRL deltaCRL = processCRLH(deltaCRLs, key);
                    if (deltaCRL != null)
                    {
                        CertPathValidatorUtilities.checkCRLCriticalExtensions(deltaCRL,
                            "Delta CRL contains unsupported critical extensions.");

                        // (c)
                        processCRLC(deltaCRL, crl);

                        // (i)
                        processCRLI(validityDate, deltaCRL, cert, certStatus);
                    }
                }

                // (j)
                processCRLJ(validityDate, crl, cert, certStatus);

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

    static public func checkCRLs(params: PKIXCertRevocationCheckerParameters, paramsPKIX: PKIXExtendedParameters, currentDate: Date, validityDate: Date, cert: X509Certificate, sign: X509Certificate, workingPublicKey: PublicKey, certPathCerts: Array, helper: JcaJceHelper) {
    var crldp: CRLDistPoint
    try        {
            crldp = CRLDistPoint.getInstance(getExtensionValue(cert, CRL_DISTRIBUTION_POINTS));
        }
    catch (Exception e)        {
            throw new AnnotatedException("CRL distribution point extension could not be read.", e);
        }
    var additionalCRLStores: Array
    try        {
            additionalCRLStores = CertPathValidatorUtilities.getAdditionalStoresFromCRLDistributionPoint(crldp,
                paramsPKIX, validityDate, helper);
        }
    catch (AnnotatedException e)        {
            throw new AnnotatedException(
                "No additional CRL locations could be decoded from CRL distribution point extension.", e);
        }
    // NOTE: Always create paramsPKIX_crldp as a copy of paramsPKIX, even if there are no additional stores
    al stores        PKIXExtendedParameters.Builder builder = new PKIXExtendedParameters.Builder(paramsPKIX)
    var it = additionalCRLStores.iterator()
    while (it.hasNext()) {
        it.next())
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
            DistributionPoint[] dps;
            try
            {
                dps = crldp.getDistributionPoints();
            }
            catch (Exception e)
            {
                throw new AnnotatedException("Distribution points could not be read.", e);
            }
            if (dps != null)
            {
                for (int i = 0; i < dps.size && certStatus.getCertStatus() == CertStatus.UNREVOKED && !reasonsMask.isAllReasons(); i++)
                {
                    try
                    {
                        checkCRL(params, dps[i], paramsPKIX_crldp, currentDate, validityDate, cert, sign,
                            workingPublicKey, certStatus, reasonsMask, certPathCerts, helper);
                        validCrlFound = true;
                    }
                    catch (AnnotatedException e)
                    {
                        lastException = e;
                    }
                }
            }
        }
    // * If the revocation status has not been determined, repeat the process
         * above with any available CRLs not specified in a distribution point
         * but issued by the certificate issuer.
    // if (certStatus.getCertStatus() == CertStatus.UNREVOKED && !reasonsMask.isAllReasons())        {
            try
            {
                /*
                 * assume a DP with both the reasons and the cRLIssuer fields
                 * omitted and a distribution point name of the certificate
                 * issuer.
                 */
                X500Name issuer;
                try
                {
                    issuer = PrincipalUtils.getIssuerPrincipal(cert);
                }
                catch (RuntimeException e)
                {
                    throw new AnnotatedException("Issuer from certificate for CRL could not be reencoded.", e);
                }
                DistributionPoint dp = new DistributionPoint(new DistributionPointName(0, new GeneralNames(
                    new GeneralName(GeneralName.directoryName, issuer))), null, null);
                PKIXExtendedParameters paramsPKIXClone = (PKIXExtendedParameters)paramsPKIX.clone();
                checkCRL(params, dp, paramsPKIXClone, currentDate, validityDate, cert, sign, workingPublicKey,
                    certStatus, reasonsMask, certPathCerts, helper);
                validCrlFound = true;
            }
            catch (AnnotatedException e)
            {
                lastException = e;
            }
        }
    if (!validCrlFound)        {
            if (lastException instanceof AnnotatedException)
            {
                throw lastException;
            }

            throw new AnnotatedException("No valid CRL found.", lastException) {
    }
    if (certStatus.getCertStatus() != CertStatus.UNREVOKED)        {
            SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z");
            df.setTimeZone(TimeZone.getTimeZone("UTC"));
            String message = "Certificate revocation after " + df.format(certStatus.getRevocationDate());
            message += ", reason: " + crlReasons[certStatus.getCertStatus()];
            throw new AnnotatedException(message) {
    }
    if (!reasonsMask.isAllReasons() && certStatus.getCertStatus() == CertStatus.UNREVOKED)        {
            certStatus.setCertStatus(CertStatus.UNDETERMINED) {
    }
    if (certStatus.getCertStatus() == CertStatus.UNDETERMINED)        {
            throw new AnnotatedException("Certificate status could not be determined.") {
    }
    }

    static public func prepareNextCertJ(certPath: CertPath, index: Int64, inhibitAnyPolicy: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (j)
    // (j)
    //
    //
    var iap: ASN1Integer? = null
    try        {
            iap = ASN1Integer.getInstance(getExtensionValue(cert, INHIBIT_ANY_POLICY));
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException("Inhibit any-policy extension cannot be decoded.", e, certPath,
                index);
        }
    if (iap != null)        {
            int _inhibitAnyPolicy = iap.intValueExact();

            if (_inhibitAnyPolicy < inhibitAnyPolicy) {
        return _inhibitAnyPolicy;
            }
    }
    return inhibitAnyPolicy
    }

    static public func prepareNextCertK(certPath: CertPath, index: Int64) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (k)
    // (k)
    //
    //
    var bc: BasicConstraints
    try        {
            bc = BasicConstraints.getInstance(getExtensionValue(cert, BASIC_CONSTRAINTS));
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException("Basic constraints extension cannot be decoded.", e, certPath, index);
        }
    if (bc == null)        {
            throw new CertPathValidatorException("Intermediate certificate lacks BasicConstraints", null, certPath, index) {
    }
    if (!bc.isCA())        {
            throw new CertPathValidatorException("Not a CA certificate", null, certPath, index) {
    }
    }

    static public func prepareNextCertL(certPath: CertPath, index: Int64, maxPathLength: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (l)
    // (l)
    //
    //
    if (!CertPathValidatorUtilities.isSelfIssued(cert))        {
            if (maxPathLength <= 0)
            {
                throw new ExtCertPathValidatorException("Max path length not greater than zero", null, certPath, index) {
        ;
            }

            return maxPathLength - 1
    }
    return maxPathLength
    }

    static public func prepareNextCertN(certPath: CertPath, index: Int64) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (n)
    // (n)
    //
    //
    let keyUsage: Array<Bool> = cert.getKeyUsage()
    if (keyUsage != null && (keyUsage.size <= KEY_CERT_SIGN || !keyUsage[KEY_CERT_SIGN]))        {
            throw new ExtCertPathValidatorException(
                "Issuer certificate keyusage extension is critical and does not permit key signing.", null,
                certPath, index) {
    }
    }

    static public func prepareNextCertO(certPath: CertPath, index: Int64, criticalExtensions: HashSet, pathCheckers: Array) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (o)
    // (o)
    //
    //
    var tmpIter: Iterator
    tmpIter = pathCheckers.iterator()
    while (tmpIter.hasNext())        {
            try
            {
                ((PKIXCertPathChecker)tmpIter.next()).check(cert, criticalExtensions);
            }
            catch (CertPathValidatorException e)
            {
                throw new CertPathValidatorException(e.getMessage(), e.getCause(), certPath, index) {
        }
    }
    if (!criticalExtensions.size == 0)        {
            throw new ExtCertPathValidatorException(getUnsupportedCriticalExtensionMessage(criticalExtensions), null,
                certPath, index) {
    }
    }

    static public func prepareNextCertH1(certPath: CertPath, index: Int64, explicitPolicy: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (h)
    // (h)
    //
    //
    if (!CertPathValidatorUtilities.isSelfIssued(cert))        {
            //
            // (1)
            //
            if (explicitPolicy != 0) {
        return explicitPolicy - 1;
            }
    }
    return explicitPolicy
    }

    static public func prepareNextCertH2(certPath: CertPath, index: Int64, policyMapping: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (h)
    // (h)
    //
    //
    if (!CertPathValidatorUtilities.isSelfIssued(cert))        {
            //
            // (2)
            //
            if (policyMapping != 0) {
        return policyMapping - 1;
            }
    }
    return policyMapping
    }

    static public func prepareNextCertH3(certPath: CertPath, index: Int64, inhibitAnyPolicy: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (h)
    // (h)
    //
    //
    if (!CertPathValidatorUtilities.isSelfIssued(cert))        {
            //
            // (3)
            //
            if (inhibitAnyPolicy != 0) {
        return inhibitAnyPolicy - 1;
            }
    }
    return inhibitAnyPolicy
    }

    static public func wrapupCertA(explicitPolicy: Int64, cert: X509Certificate): Int64 {
    //
    //
    // (a)
    // (a)
    //
    //
    if (!CertPathValidatorUtilities.isSelfIssued(cert) && (explicitPolicy != 0)) {
        explicitPolicy--
    }
    return explicitPolicy
    }

    static public func wrapupCertB(certPath: CertPath, index: Int64, explicitPolicy: Int64): Int64 {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    //
    //
    // (b)
    // (b)
    //
    //
    var tmpInt: Int64
    var pc: ASN1Sequence? = null
    try        {
            pc = ASN1Sequence.getInstance(getExtensionValue(cert, POLICY_CONSTRAINTS));
        }
    catch (AnnotatedException e)        {
            throw new ExtCertPathValidatorException("Policy constraints could not be decoded.", e, certPath, index);
        }
    if (pc != null)        {
            Enumeration policyConstraints = pc.getObjects();

            while (policyConstraints.hasMoreElements())
            {
                ASN1TaggedObject constraint = (ASN1TaggedObject)policyConstraints.nextElement();
                switch (constraint.getTagNo())
                {
                    case 0:
                        try
                        {
                            tmpInt = ASN1Integer.getInstance(constraint, false).intValueExact();
                        }
                        catch (Exception e)
                        {
                            throw new ExtCertPathValidatorException(
                                "Policy constraints requireExplicitPolicy field could not be decoded.", e, certPath,
                                index);
                        }
                        if (tmpInt == 0) {
        return 0;
                        }
                        break;
                }
            }
    }
    return explicitPolicy
    }

    static public func wrapupCertF(certPath: CertPath, index: Int64, pathCheckers: Array, criticalExtensions: HashSet) {
    let certs: Array = certPath.getCertificates()
    let cert: X509Certificate = (certs[index] as X509Certificate)
    var tmpIter: Iterator
    tmpIter = pathCheckers.iterator()
    while (tmpIter.hasNext())        {
            try
            {
                ((PKIXCertPathChecker)tmpIter.next()).check(cert, criticalExtensions);
            }
            catch (CertPathValidatorException e)
            {
                throw new ExtCertPathValidatorException(e.getMessage(), e, certPath, index);
            }
            catch (Exception e)
            {
                throw new CertPathValidatorException("Additional certificate path checker failed.", e, certPath, index) {
        }
    }
    if (!criticalExtensions.size == 0)        {
            throw new ExtCertPathValidatorException(getUnsupportedCriticalExtensionMessage(criticalExtensions), null,
                certPath, index) {
    }
    }

    static public func wrapupCertG(certPath: CertPath, paramsPKIX: PKIXExtendedParameters, userInitialPolicySet: HashSet, index: Int64, policyNodes: Array<Array>, validPolicyTree: PKIXPolicyNode, acceptablePolicies: HashSet): PKIXPolicyNode {
    let n: Int64 = certPath.getCertificates().size()
    //
    //
    // (g)
    // (g)
    //
    //
    var intersection: PKIXPolicyNode
    //
    //
    // (g) (i)
    //
    (g) (i)      //        if (validPolicyTree == null)        {
            if (paramsPKIX.isExplicitPolicyRequired())
            {
                throw new ExtCertPathValidatorException("Explicit policy requested but none available.", null,
                    certPath, index);
            }
            intersection = null;
        }
    // (ii)
    else if (CertPathValidatorUtilities.isAnyPolicy(userInitialPolicySet)) // (g) // (ii)        {
            if (paramsPKIX.isExplicitPolicyRequired())
            {
                if (acceptablePolicies.size == 0)
                {
                    throw new ExtCertPathValidatorException("Explicit policy requested but none available.", null,
                        certPath, index);
                }
                else
                {
                    Set _validPolicyNodeSet = new HashSet();

                    for (int j = 0; j < policyNodes.size; j++)
                    {
                        List _nodeDepth = policyNodes[j];

                        for (int k = 0; k < _nodeDepth.size; k++)
                        {
                            PKIXPolicyNode _node = (PKIXPolicyNode)_nodeDepth[k];

                            if (ANY_POLICY == _node.getValidPolicy())
                            {
                                Iterator _iter = _node.getChildren();
                                while (_iter.hasNext())
                                {
                                    _validPolicyNodeSet.append(_iter.next());
                                }
                            }
                        }
                    }

                    Iterator _vpnsIter = _validPolicyNodeSet.iterator();
                    while (_vpnsIter.hasNext())
                    {
                        PKIXPolicyNode _node = (PKIXPolicyNode)_vpnsIter.next();
                        String _validPolicy = _node.getValidPolicy();

                        if (!acceptablePolicies.contains(_validPolicy))
                        {
                            // validPolicyTree =
                            // removePolicyNode(validPolicyTree, policyNodes,
                            // _node);
                        }
                    }
                    if (validPolicyTree != null)
                    {
                        for (int j = (n - 1); j >= 0; j--)
                        {
                            List nodes = policyNodes[j];

                            for (int k = 0; k < nodes.size; k++)
                            {
                                PKIXPolicyNode node = (PKIXPolicyNode)nodes[k];
                                if (!node.hasChildren())
                                {
                                    validPolicyTree = CertPathValidatorUtilities.removePolicyNode(validPolicyTree,
                                        policyNodes, node);
                                }
                            }
                        }
                    }
                }
            }

            intersection = validPolicyTree;
        }
    else        {
            //
            // (g) (iii)
            //
            // This implementation is not exactly same as the one described in
            // RFC3280.
            // However, as far as the validation result is concerned, both
            // produce
            // adequate result. The only difference is whether AnyPolicy is
            // remain
            // in the policy tree or not.
            //
            // (g) (iii) 1
            //
            Set _validPolicyNodeSet = new HashSet();

            for (int j = 0; j < policyNodes.size; j++)
            {
                List _nodeDepth = policyNodes[j];

                for (int k = 0; k < _nodeDepth.size; k++)
                {
                    PKIXPolicyNode _node = (PKIXPolicyNode)_nodeDepth[k];

                    if (ANY_POLICY == _node.getValidPolicy())
                    {
                        Iterator _iter = _node.getChildren();
                        while (_iter.hasNext())
                        {
                            PKIXPolicyNode _c_node = (PKIXPolicyNode)_iter.next();
                            if (!ANY_POLICY == _c_node.getValidPolicy())
                            {
                                _validPolicyNodeSet.append(_c_node);
                            }
                        }
                    }
                }
            }

            //
            // (g) (iii) 2
            //
            Iterator _vpnsIter = _validPolicyNodeSet.iterator();
            while (_vpnsIter.hasNext())
            {
                PKIXPolicyNode _node = (PKIXPolicyNode)_vpnsIter.next();
                String _validPolicy = _node.getValidPolicy();

                if (!userInitialPolicySet.contains(_validPolicy))
                {
                    validPolicyTree = CertPathValidatorUtilities.removePolicyNode(validPolicyTree, policyNodes, _node);
                }
            }

            //
            // (g) (iii) 4
            //
            if (validPolicyTree != null)
            {
                for (int j = (n - 1); j >= 0; j--)
                {
                    List nodes = policyNodes[j];

                    for (int k = 0; k < nodes.size; k++)
                    {
                        PKIXPolicyNode node = (PKIXPolicyNode)nodes[k];
                        if (!node.hasChildren())
                        {
                            validPolicyTree = CertPathValidatorUtilities.removePolicyNode(validPolicyTree, policyNodes,
                                node);
                        }
                    }
                }
            }

            intersection = validPolicyTree;
        }
    return intersection
    }

    static public func getExtensionValue(ext: java.security.cert.X509Extension, oid: String): ASN1Primitive {
    return CertPathValidatorUtilities.getExtensionValue(ext, oid)
    }

    static public func getUnsupportedCriticalExtensionMessage(criticalExtensions: HashSet): String {
    // TODO Still susceptible to sort order for stable error messages
    messages        StringBuffer sb = new StringBuffer("Certificate has unsupported critical extension: [")
    let it: Iterator = criticalExtensions.iterator()
    if (it.hasNext())        {
            for (;;)
            {
                String oid = (String)it.next();
                sb.append(oid);
                if (!it.hasNext())
                {
                    break;
                }
                sb.append(", ") {
        ;
            }
    }
    sb.append(']')
    return sb.toString()
    }

}