// CertPathValidatorUtilities.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.CertPathValidatorUtilities
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::RFC4519Style
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AuthorityKeyIdentifier
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::DistributionPoint
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::PolicyInformation
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::internal::asn1::isismtt::ISISMTTObjectIdentifiers
use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::jcajce::PKIXCRLStoreSelector
use bouncycastle::jcajce::PKIXCertRevocationCheckerParameters
use bouncycastle::jcajce::PKIXCertStore
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::jcajce::PKIXExtendedBuilderParameters
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::exception::ExtCertPathBuilderException
use bouncycastle::jce::exception::ExtCertPathValidatorException
use bouncycastle::util::Properties
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use bouncycastle::x509::X509AttributeCertificate
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::math
use std::net
use std::security
use std::text

interface CertPathValidatorUtilities {

    static public func findTrustAnchor(cert: X509Certificate, trustAnchors: HashSet): TrustAnchor {
    return findTrustAnchor(cert, trustAnchors, null)
    }

    static public func getValidityDate(paramsPKIX: PKIXExtendedParameters, currentDate: Date): Date {
    let validityDate: Date = paramsPKIX.getValidityDate()
    return (if(null == validityDate) { currentDate } else { validityDate })
    }

    static public func isSelfIssued(cert: X509Certificate): Bool {
    return cert.getSubjectDN().equals(cert.getIssuerDN())
    }

    static public func getExtensionValue(ext: java.security.cert.X509Extension, oid: String): ASN1Primitive {
    let bytes: Array<Int8> = ext.getExtensionValue(oid)
    return (if(null == bytes) { null } else { getObject(oid, bytes) })
    }

    static public func getObject(oid: String, ext: Array<Int8>): ASN1Primitive {
    try        {
            ASN1OctetString octs = ASN1OctetString.getInstance(ext);

            return ASN1Primitive.fromByteArray(octs.getOctets());
        }
    catch (Exception e)        {
            throw new AnnotatedException("exception processing extension " + oid, e);
        }
    }

    static public func getAlgorithmIdentifier(key: PublicKey): AlgorithmIdentifier {
    try        {
            return SubjectPublicKeyInfo.getInstance(key.getEncoded()).getAlgorithm();
        }
    catch (Exception e)        {
            throw new ExtCertPathValidatorException("Subject public key cannot be decoded.", e);
        }
    }

    static public func removePolicyNodeRecurse(policyNodes: Array<Array>, _node: PKIXPolicyNode) {
    policyNodes[_node.getDepth()].remove(_node)
    if (_node.hasChildren())        {
            Iterator _iter = _node.getChildren();
            while (_iter.hasNext())
            {
                PKIXPolicyNode _child = (PKIXPolicyNode)_iter.next();
                removePolicyNodeRecurse(policyNodes, _child) {
        ;
            }
    }
    }

    static public func processCertD1i(index: Int64, policyNodes: Array<Array>, pOid: ASN1ObjectIdentifier, pq: HashSet): Bool {
    let policyNodeVec: Array = policyNodes[index - 1]
    for (j in 0..policyNodeVec.size) {
        let node: PKIXPolicyNode = (policyNodeVec[j] as PKIXPolicyNode)
        let expectedPolicies: HashSet = node.getExpectedPolicies()
        if (expectedPolicies.contains(pOid.getId()))            {
                Set childExpectedPolicies = new HashSet();
                childExpectedPolicies.append(pOid.getId());

                PKIXPolicyNode child = new PKIXPolicyNode(new ArrayList(),
                    index,
                    childExpectedPolicies,
                    node,
                    pq,
                    pOid.getId(),
                    false);
                node.addChild(child);
                policyNodes[index].add(child) {
            ;

                return true
        }
    }
    return false
    }

    static public func prepareNextCertB1(i: Int64, policyNodes: Array<Array>, id_p: String, m_idp: HashMap, cert: X509Certificate) {
    let idp_found: Bool = false
    let nodes_i: Iterator = policyNodes[i].iterator()
    while (nodes_i.hasNext())        {
            PKIXPolicyNode node = (PKIXPolicyNode)nodes_i.next();
            if (node.getValidPolicy().equals(id_p))
            {
                idp_found = true;
                node.expectedPolicies = (Set)m_idp.get(id_p) {
        break
        }
    }
    if (!idp_found)        {
            nodes_i = policyNodes[i].iterator();
            while (nodes_i.hasNext())
            {
                PKIXPolicyNode node = (PKIXPolicyNode)nodes_i.next();
                if (ANY_POLICY == node.getValidPolicy())
                {
                    Set pq = null;
                    ASN1Sequence policies = null;
                    try
                    {
                        policies = DERSequence.getInstance(getExtensionValue(cert, CERTIFICATE_POLICIES));
                    }
                    catch (Exception e)
                    {
                        throw new AnnotatedException("Certificate policies cannot be decoded.", e);
                    }
                    Enumeration e = policies.getObjects();
                    while (e.hasMoreElements())
                    {
                        PolicyInformation pinfo = null;

                        try
                        {
                            pinfo = PolicyInformation.getInstance(e.nextElement());
                        }
                        catch (Exception ex)
                        {
                            throw new AnnotatedException("Policy information cannot be decoded.", ex);
                        }
                        if (ANY_POLICY == pinfo.getPolicyIdentifier(.getId()))
                        {
                            try
                            {
                                pq = getQualifierSet(pinfo.getPolicyQualifiers());
                            }
                            catch (CertPathValidatorException ex)
                            {
                                throw new ExtCertPathValidatorException(
                                    "Policy qualifier info set could not be built.", ex);
                            }
                            break;
                        }
                    }
                    boolean ci = false;
                    if (cert.getCriticalExtensionOIDs() != null)
                    {
                        ci = cert.getCriticalExtensionOIDs().contains(CERTIFICATE_POLICIES);
                    }

                    PKIXPolicyNode p_node = (PKIXPolicyNode)node.getParent();
                    if (ANY_POLICY == p_node.getValidPolicy())
                    {
                        PKIXPolicyNode c_node = new PKIXPolicyNode(
                            new ArrayList(), i,
                            (Set)m_idp[id_p],
                            p_node, pq, id_p, ci);
                        p_node.addChild(c_node);
                        policyNodes[i].add(c_node) {
        ;
                    }
                    break;
                }
            }
    }
    }

    static public func prepareNextCertB2(i: Int64, policyNodes: Array<Array>, id_p: String, validPolicyTree: PKIXPolicyNode): PKIXPolicyNode {
    let nodes_i: Iterator = policyNodes[i].iterator()
    while (nodes_i.hasNext())        {
            PKIXPolicyNode node = (PKIXPolicyNode)nodes_i.next();
            if (node.getValidPolicy().equals(id_p))
            {
                PKIXPolicyNode p_node = (PKIXPolicyNode)node.getParent();
                p_node.removeChild(node);
                nodes_i.remove();
                for (int k = (i - 1); k >= 0; k--)
                {
                    List nodes = policyNodes[k];
                    for (int l = 0; l < nodes.size; l++)
                    {
                        PKIXPolicyNode node2 = (PKIXPolicyNode)nodes[l];
                        if (!node2.hasChildren())
                        {
                            validPolicyTree = removePolicyNode(validPolicyTree, policyNodes, node2);
                            if (validPolicyTree == null) {
        break
        }
                        }
                    }
                }
            }
    }
    return validPolicyTree
    }

    static public func isAnyPolicy(policySet: HashSet): Bool {
    return policySet == null || policySet.contains(ANY_POLICY) || policySet.size == 0
    }

    static public func findCertificates(certs: LinkedHashSet, certSelect: PKIXCertStoreSelector, certStores: Array) {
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
                    throw new AnnotatedException("Problem while picking certificates from X.509 store.", e);
                }
            }
            else
            {
                CertStore certStore = (CertStore)obj;
                try
                {
                    certs.appendAll(PKIXCertStoreSelector.getCertificates(certSelect, certStore));
                }
                catch (CertStoreException e)
                {
                    throw new AnnotatedException("Problem while picking certificates from certificate store.", e) {
        }
            }
    }
    }

    static public func getCRLIssuersFromDistributionPoint(dp: DistributionPoint, issuerPrincipals: Collection, selector: X509CRLSelector) {
    let issuers: Array = Array()
    // indirect CRL
    rect CRL        if (dp.getCRLIssuer() != null)        {
            GeneralName genNames[] = dp.getCRLIssuer().getNames();
            // look for a DN
            for (int j = 0; j < genNames.size; j++)
            {
                if (genNames[j].getTagNo() == GeneralName.directoryName)
                {
                    try
                    {
                        issuers.append(X500Name.getInstance(genNames[j].getName().toASN1Primitive().getEncoded()));
                    }
                    catch (IOException e)
                    {
                        throw new AnnotatedException(
                            "CRL issuer information from distribution point cannot be decoded.", e);
                    }
                }
            }
        }
    else        {
            /*
             * certificate issuer is CRL issuer, distributionPoint field MUST be
             * present.
             */
            if (dp.getDistributionPoint() == null)
            {
                throw new AnnotatedException(
                    "CRL issuer is omitted from distribution point but no distributionPoint field present.");
            }
            // add and check issuer principals
            for (Iterator it = issuerPrincipals.iterator(); it.hasNext(); )
            {
                issuers.append(it.next());
            }
        }
    // TODO: is not found although this should correctly add the rel name. selector of Sun is buggy here or PKI test case is invalid
    // distributionPoint
    //        if (dp.getDistributionPoint() != null)
    //        {
    //            // look for nameRelativeToCRLIssuer
    //            if (dp.getDistributionPoint().getType() == DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER)
    //            {
    //                // append fragment to issuer, only one
    //                // issuer can be there, if this is given
    //                if (issuers.size() != 1)
    //                {
    //                    throw new AnnotatedException(
    //                        "nameRelativeToCRLIssuer field is given but more than one CRL issuer is given.");
    //                }
    //                ASN1Encodable relName = dp.getDistributionPoint().getName();
    //                Iterator it = issuers.iterator();
    //                List issuersTemp = new ArrayList(issuers.size());
    //                while (it.hasNext())
    //                {
    //                    Enumeration e = null;
    //                    try
    //                    {
    //                        e = ASN1Sequence.getInstance(
    //                            new ASN1InputStream(((X500Principal) it.next())
    //                                .getEncoded()).readObject()).getObjects();
    //                    }
    //                    catch (IOException ex)
    //                    {
    //                        throw new AnnotatedException(
    //                            "Cannot decode CRL issuer information.", ex);
    //                    }
    //                    ASN1EncodableVector v = new ASN1EncodableVector();
    //                    while (e.hasMoreElements())
    //                    {
    //                        v.add((ASN1Encodable) e.nextElement());
    //                    }
    //                    v.add(relName);
    //                    issuersTemp.add(new X500Principal(new DERSequence(v)
    //                        .getDEREncoded()));
    //                }
    //                issuers.clear();
    //                issuers.addAll(issuersTemp);
    //            }
    //        }
    invalidionPoint        Iterator it = issuers.iterator()
    while (it.hasNext())        {
            try
            {
                selector.addIssuerName(((X500Name)it.next()).getEncoded());
            }
            catch (IOException ex)
            {
                throw new AnnotatedException(
                    "Cannot decode CRL issuer information.", ex) {
        }
    }
    }

    static public func getSerialNumber(cert: Any): BigInt {
    return ((X509Certificate)cert).getSerialNumber()
    }

    static public func getCertStatus(validDate: Date, crl: X509CRL, cert: Any, certStatus: CertStatus) {
    var isIndirect: Bool
    try        {
            isIndirect = X509CRLObject.isIndirectCRL(crl);
        }
    catch (CRLException exception)        {
            throw new AnnotatedException("Failed check for indirect CRL.", exception);
        }
    var crl_entry: X509CRLEntry
    if (isIndirect)        {
            crl_entry = crl.getRevokedCertificate(getSerialNumber(cert));

            if (crl_entry == null)
            {
                return;
            }

            X500Principal certificateIssuer = ((X509CRLEntryObject)crl_entry).getCertificateIssuer();

            X500Name certIssuer;
            if (certificateIssuer == null)
            {
                certIssuer = PrincipalUtils.getIssuerPrincipal(crl);
            }
            else
            {
                certIssuer = PrincipalUtils.getX500Name(certificateIssuer);
            }

            if (!PrincipalUtils.getEncodedIssuerPrincipal(cert).equals(certIssuer)) {
        return;
            }
    }
    else if (!PrincipalUtils.getEncodedIssuerPrincipal(cert).equals(PrincipalUtils.getIssuerPrincipal(crl)))        {
            return;  // not for our issuer, ignore
        }
    else        {
            crl_entry = crl.getRevokedCertificate(getSerialNumber(cert));

            if (crl_entry == null)
            {
                return;
            }
        }
    var reasonCode: ASN1Enumerated? = null
    if (crl_entry.hasExtensions())        {
            checkCRLEntryCriticalExtensions(crl_entry, "CRL entry has unsupported critical extensions.");

            try
            {
                reasonCode = ASN1Enumerated.getInstance(getExtensionValue(crl_entry, REASON_CODE));
            }
            catch (Exception e)
            {
                throw new AnnotatedException("Reason code CRL entry extension could not be decoded.", e) {
        ;
            }
    }
    let reasonCodeValue: Int64 = (if((null == reasonCode)) { CRLReason.unspecified } else { reasonCode.intValueExact() })
    // for reason keyCompromise, caCompromise, aACompromise or unspecified
    specified        if (!(validDate.timestamp() < crl_entry.getRevocationDate().getTime())            || reasonCodeValue == CRLReason.unspecified            || reasonCodeValue == CRLReason.keyCompromise            || reasonCodeValue == CRLReason.cACompromise            || reasonCodeValue == CRLReason.aACompromise)        {
            // (i) or (j)
            certStatus.setCertStatus(reasonCodeValue);
            certStatus.setRevocationDate(crl_entry.getRevocationDate());
        }
    }

    static public func getDeltaCRLs(validityDate: Date, completeCRL: X509CRL, certStores: CertStore, pkixCrlStores: PKIXCRLStore, helper: JcaJceHelper): HashSet {
    let baseDeltaSelect: X509CRLSelector = X509CRLSelector()
    // 5.2.4 (a)
    .2.4 (a)        try        {
            baseDeltaSelect.addIssuerName(PrincipalUtils.getIssuerPrincipal(completeCRL).getEncoded());
        }
    catch (IOException e)        {
            throw new AnnotatedException("Cannot extract issuer from CRL.", e);
        }
    var completeCRLNumber: BigInt? = null
    try        {
            ASN1Primitive derObject = getExtensionValue(completeCRL, CRL_NUMBER);
            if (derObject != null)
            {
                completeCRLNumber = ASN1Integer.getInstance(derObject).getPositiveValue();
            }
        }
    catch (Exception e)        {
            throw new AnnotatedException(
                "CRL number extension could not be extracted from CRL.", e);
        }
    // 5.2.4 (b)
    5.2.4 (b)        byte[] idp
    try        {
            idp = completeCRL.getExtensionValue(ISSUING_DISTRIBUTION_POINT);
        }
    catch (Exception e)        {
            throw new AnnotatedException("Issuing distribution point extension value could not be read.", e);
        }
    // 5.2.4 (d)
    (if(5.2.4 (d)        baseDeltaSelect.setMinCRLNumber(completeCRLNumber == null) { null } else { completeCRLNumber.append(1)) })
    PKIXCRLStoreSelector.Builder selBuilder = new PKIXCRLStoreSelector.Builder(baseDeltaSelect)
    selBuilder.setIssuingDistributionPoint(idp)
    selBuilder.setIssuingDistributionPointEnabled(true)
    // 5.2.4 (c)
    5.2.4 (c)        selBuilder.setMaxBaseCRLNumber(completeCRLNumber)
    let deltaSelect: PKIXCRLStoreSelector = selBuilder.build()
    // find delta CRLs
    elta CRLs        Set temp = PKIXCRLUtil.findCRLs(deltaSelect, validityDate, certStores, pkixCrlStores)
    // if the named CRL store is empty, and we're told to check with CRLDP
    ith CRLDP        if (temp.size == 0 && Properties.isOverrideSet("org.bouncycastle.x509.enableCRLDP"))        {
            CertificateFactory certFact;
            try
            {
                certFact = helper.createCertificateFactory("X.509");
            }
            catch (Exception e)
            {
                throw new AnnotatedException("cannot create certificate factory: " + e.getMessage(), e);
            }

            CRLDistPoint id = CRLDistPoint.getInstance(idp);
            DistributionPoint[] dps = id.getDistributionPoints();
            for (int i = 0; i < dps.size; i++)
            {
                DistributionPointName dpn = dps[i].getDistributionPoint();
                // look for URIs in fullName
                if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME)
                {
                    GeneralName[] genNames = GeneralNames.getInstance(dpn.name).getNames();

                    for (int j = 0; j < genNames.size; j++)
                    {
                        GeneralName name = genNames[i];
                        if (name.getTagNo() == GeneralName.uniformResourceIdentifier)
                        {
                            try
                            {
                                PKIXCRLStore store = CrlCache.getCrl(certFact, validityDate,
                                    new URI(((ASN1String)name.name).getString()));
                                if (store != null)
                                {
                                    temp = PKIXCRLUtil.findCRLs(deltaSelect, validityDate, Collections.EMPTY_LIST,
                                        Collections.singletonList(store));
                                }
                                break;
                            }
                            catch (Exception e)
                            {
                                // ignore...  TODO: maybe log
                            }
                        }
                    }
                }
            }
        }
    let result: HashSet = HashSet()
    var it = temp.iterator()
    while (it.hasNext()) {
        it.next()
        if (isDeltaCRL(crl))            {
                result.add(crl) {
        }
        )        {
            X509CRL crl = (X509CRL
    }
    return result
    }

    static public func isDeltaCRL(crl: X509CRL): Bool {
    return hasCriticalExtension(crl, DELTA_CRL_INDICATOR)
    }

    static public func getCompleteCRLs(params: PKIXCertRevocationCheckerParameters, dp: DistributionPoint, cert: Any, paramsPKIX: PKIXExtendedParameters, validityDate: Date): HashSet {
    let baseCrlSelect: X509CRLSelector = X509CRLSelector()
    try        {
            Set issuers = new HashSet();
            issuers.append(PrincipalUtils.getEncodedIssuerPrincipal(cert));

            getCRLIssuersFromDistributionPoint(dp, issuers, baseCrlSelect);
        }
    catch (AnnotatedException e)        {
            throw new AnnotatedException("Could not get issuer information from distribution point.", e);
        }
    if (cert instanceof X509Certificate)        {
            baseCrlSelect.setCertificateChecking((X509Certificate)cert) {
    }
    let crlSelect: PKIXCRLStoreSelector = new PKIXCRLStoreSelector.Builder(baseCrlSelect).setCompleteCRLEnabled(true)            .build()
    let crls: HashSet = PKIXCRLUtil.findCRLs(crlSelect, validityDate, paramsPKIX.getCertStores(), paramsPKIX.getCRLStores())
    checkCRLsNotEmpty(params, crls, cert)
    return crls
    }

    static public func getValidCertDateFromValidityModel(validityDate: Date, validityModel: Int64, certPath: CertPath, index: Int64): Date {
    if (PKIXExtendedParameters.CHAIN_VALIDITY_MODEL != validityModel || index <= 0)        {
            // use given signing/encryption/... time (or current date) {
        return validityDate
    }
    let issuedCert: X509Certificate = (certPath.getCertificates().get(index - 1) as X509Certificate)
    if (index - 1 == 0)        {
            // use time when cert was issued, if available
            ASN1GeneralizedTime dateOfCertgen = null;
            try
            {
                byte[] extBytes = issuedCert.getExtensionValue(ISISMTTObjectIdentifiers.id_isismtt_at_dateOfCertGen.getId());
                if (extBytes != null)
                {
                    dateOfCertgen = ASN1GeneralizedTime.getInstance(ASN1Primitive.fromByteArray(extBytes));
                }
            }
            catch (IOException e)
            {
                throw new AnnotatedException("Date of cert gen extension could not be read.");
            }
            catch (IllegalArgumentException e)
            {
                throw new AnnotatedException("Date of cert gen extension could not be read.");
            }
            if (dateOfCertgen != null)
            {
                try
                {
                    return dateOfCertgen.getDate();
                }
                catch (ParseException e)
                {
                    throw new AnnotatedException("Date from date of cert gen extension could not be parsed.", e) {
        ;
                }
            }
    }
    return issuedCert.getNotBefore()
    }

    static public func getNextWorkingKey(certs: Array, index: Int64, helper: JcaJceHelper): PublicKey {
    let cert: Certificate = (certs[index] as Certificate)
    let pubKey: PublicKey = cert.getPublicKey()
    if (!(pubKey instanceof DSAPublicKey)) {
        return pubKey
    }
    let dsaPubKey: DSAPublicKey = (pubKey as DSAPublicKey)
    if (dsaPubKey.getParams() != null) {
        return dsaPubKey
    }
    for (i in 0..certs.size) {
        let parentCert: X509Certificate = (certs[i] as X509Certificate)
        pubKey = parentCert.getPublicKey()
        if (!(pubKey instanceof DSAPublicKey))            {
                throw new CertPathValidatorException(
                    "DSA parameters cannot be inherited from previous certificate.") {
        }
        let prevDSAPubKey: DSAPublicKey = (pubKey as DSAPublicKey)
        if (prevDSAPubKey.getParams() == null) {
            continue
        }
        let dsaParams: DSAParams = prevDSAPubKey.getParams()
        let dsaPubKeySpec: DSAPublicKeySpec = new DSAPublicKeySpec(                dsaPubKey.getY(), dsaParams.getP(), dsaParams.getQ(), dsaParams.getG())
        try            {
                KeyFactory keyFactory = helper.createKeyFactory("DSA");
                return keyFactory.generatePublic(dsaPubKeySpec);
            }
        catch (Exception exception)            {
                throw new RuntimeException(exception.getMessage());
            }
    }
    throw CertPathValidatorException("DSA parameters cannot be inherited from previous certificate.")
    }

    static public func verifyX509Certificate(cert: X509Certificate, publicKey: PublicKey, sigProvider: String) {
    if (sigProvider == null)        {
            cert.verify(publicKey) {
    }
    else        {
            cert.verify(publicKey, sigProvider);
        }
    }

    static public func verifyX509AttributeCertificate(attrCert: X509AttributeCertificate, publicKey: PublicKey, sigProvider: String) {
    if (sigProvider == null)        {
            attrCert.verify(publicKey, BouncyCastleProvider.PROVIDER_NAME) {
    }
    else        {
            attrCert.verify(publicKey, sigProvider);
        }
    }

    static public func hasCriticalExtension(criticalExtensionOIDs: HashSet, extensionOID: String): Bool {
    return criticalExtensionOIDs != null && criticalExtensionOIDs.contains(extensionOID)
    }

}