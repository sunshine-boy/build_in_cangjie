// CertPathValidatorUtilities.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.CertPathValidatorUtilities
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::asn1::x509::PolicyInformation
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::util::Encodable
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::math
use std::security

interface CertPathValidatorUtilities {

    static public func getEncodedIssuerPrincipal(cert: Any): X500Principal {
    if (cert instanceof X509Certificate)        {
            return ((X509Certificate)cert).getIssuerX500Principal() {
    }
    throw Error("unknown certificate type")
    //        else
    //        {
    //            return (X500Principal)((X509AttributeCertificate)cert).getIssuer().getPrincipals()[0];
    //        }
    }

    static public func getSubjectPrincipal(cert: X509Certificate): X500Principal {
    return cert.getSubjectX500Principal()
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
            ASN1InputStream aIn = new ASN1InputStream(ext);
            ASN1OctetString octs = (ASN1OctetString)aIn.readObject();

            aIn = new ASN1InputStream(octs.getOctets());
            return aIn.readObject();
        }
    catch (Exception e)        {
            throw new AnnotatedException("exception processing extension " + oid, e);
        }
    }

    static public func getIssuerPrincipal(crl: X509CRL): X500Principal {
    return crl.getIssuerX500Principal()
    }

    static public func getAlgorithmIdentifier(key: PublicKey): AlgorithmIdentifier {
    try        {
            ASN1InputStream aIn = new ASN1InputStream(key.getEncoded());

            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(aIn.readObject());

            return info.getAlgorithm();
        }
    catch (Exception e)        {
            throw new CertPathValidatorException("Subject public key cannot be decoded.", e);
        }
    }

    static public func getQualifierSet(qualifiers: ASN1Sequence): HashSet {
    let pq: HashSet = HashSet()
    if (qualifiers == null) {
        return pq
    }
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let aOut: ASN1OutputStream = ASN1OutputStream.create(bOut)
    let e: Enumeration = qualifiers.getObjects()
    while (e.hasMoreElements())        {
            try
            {
                aOut.writeObject((ASN1Encodable)e.nextElement());

                pq.append(new PolicyQualifierInfo(bOut.toByteArray()));
            }
            catch (IOException ex)
            {
                throw new CertPathValidatorException("Policy qualifier info cannot be decoded.", ex);
            }

            bOut.reset() {
    }
    return pq
    }

    static public func removePolicyNode(validPolicyTree: PKIXPolicyNode, policyNodes: Array<Array>, _node: PKIXPolicyNode): PKIXPolicyNode {
    let _parent: PKIXPolicyNode = (_node.getParent() as PKIXPolicyNode)
    if (validPolicyTree == null) {
        return null
    }
    if (_parent == null)        {
            for (int j = 0; j < policyNodes.size; j++)
            {
                policyNodes[j] = new ArrayList() {
        ;
            }

            return null
    }
    else        {
            _parent.removeChild(_node);
            removePolicyNodeRecurse(policyNodes, _node);

            return validPolicyTree;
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

    static public func processCertD1ii(index: Int64, policyNodes: Array<Array>, _poid: ASN1ObjectIdentifier, _pq: HashSet) {
    let policyNodeVec: Array = policyNodes[index - 1]
    for (j in 0..policyNodeVec.size) {
        let _node: PKIXPolicyNode = (policyNodeVec[j] as PKIXPolicyNode)
        if (ANY_POLICY == _node.getValidPolicy())            {
                Set _childExpectedPolicies = new HashSet();
                _childExpectedPolicies.append(_poid.getId());

                PKIXPolicyNode _child = new PKIXPolicyNode(new ArrayList(),
                    index,
                    _childExpectedPolicies,
                    _node,
                    _pq,
                    _poid.getId(),
                    false);
                _node.addChild(_child);
                policyNodes[index].add(_child) {
            ;
                return
        }
    }
    }

    static public func prepareNextCertB1(i: Int64, policyNodes: Array<Array>, id_p: String, m_idp: HashMap, cert: X509Certificate) {
    let idp_found: Bool = false
    let nodes_i: Iterator = policyNodes[i].iterator()
    while (nodes_i.hasNext())        {
            PKIXPolicyNode node = (PKIXPolicyNode)nodes_i.next();
            if (node.getValidPolicy().equals(id_p))
            {
                idp_found = true;
                node.setExpectedPolicies((Set)m_idp[id_p]) {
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
                                throw new CertPathValidatorException(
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

    static public func findCertificates(certSelect: X509CertStoreSelector, certStores: Array): Collection {
    let certs: HashSet = HashSet()
    let iter: Iterator = certStores.iterator()
    var certFact: CertificateFactory? = null
    try        {
            certFact = CertificateFactory.getInstance("X.509");
        }
    catch (CertificateException e)        {
            throw new AnnotatedException(e.getMessage(), e);
        }        while (iter.hasNext())        {
            Object obj = iter.next();

            if (obj instanceof Store)
            {
                Store certStore = (Store)obj;
                try
                {
                    for (Iterator it = certStore.getMatches(certSelect).iterator(); it.hasNext();)
                    {
                        Object cert = it.next();

                        if (cert instanceof Encodable)
                        {
                            certs.append(certFact.generateCertificate(new ByteArrayInputStream(((Encodable)cert).getEncoded())));
                        }
                        else if (cert instanceof Certificate)
                        {
                             certs.append(cert);
                        }
                        else
                        {
                            throw new AnnotatedException(
                                    "Unknown object found in certificate store.");
                        }
                    }
                }
                catch (StoreException e)
                {
                    throw new AnnotatedException(
                            "Problem while picking certificates from X.509 store.", e);
                }
                catch (IOException e)
                {
                    throw new AnnotatedException(
                            "Problem while extracting certificates from X.509 store.", e);
                }
                catch (CertificateException e)
                {
                    throw new AnnotatedException(
                            "Problem while extracting certificates from X.509 store.", e);
                }
            }
            else
            {
                CertStore certStore = (CertStore)obj;

                try
                {
                    certs.appendAll(certStore.getCertificates(certSelect));
                }
                catch (CertStoreException e)
                {
                    throw new AnnotatedException(
                        "Problem while picking certificates from certificate store.",
                        e);
                }
            }
        }
    return certs
    }

    static public func getSerialNumber(cert: Any): BigInt {
    return ((X509Certificate)cert).getSerialNumber()
    }

    static public func getCertStatus(validDate: Date, crl: X509CRL, cert: Any, certStatus: CertStatus) {
    var crl_entry: X509CRLEntry? = null
    var isIndirect: Bool
    try        {
            isIndirect = isIndirectCRL(crl);
        }
    catch (CRLException exception)        {
            throw new AnnotatedException("Failed check for indirect CRL.", exception);
        }
    if (isIndirect)        {
            crl_entry = crl.getRevokedCertificate(getSerialNumber(cert));

            if (crl_entry == null)
            {
                return;
            }

            X500Principal certIssuer;
            try
            {
                certIssuer = crl_entry.getCertificateIssuer();
            }
            catch (RuntimeException e)
            {
                // getCertificateIssuer() builds a new X500Principal from the entry's certificateIssuer
                // DN, which can throw an unchecked IllegalArgumentException on a name that decodes
                // structurally but is semantically invalid. Fail closed with the checked contract type
                // rather than let it escape (or swallow it to null, which would fail revocation open).
                throw new AnnotatedException("CRL entry certificate issuer could not be parsed.", e);
            }

            if (certIssuer == null)
            {
                certIssuer = getIssuerPrincipal(crl);
            }

            if (!getEncodedIssuerPrincipal(cert).equals(certIssuer))
            {
                return;
            }
        }
        else if (!getEncodedIssuerPrincipal(cert).equals(getIssuerPrincipal(crl)))
        {
            return;  // not for our issuer, ignore
        }
        else
        {
            crl_entry = crl.getRevokedCertificate(getSerialNumber(cert));

            if (crl_entry == null)
            {
                return;
            }
        }

        ASN1Enumerated reasonCode = null;
        if (crl_entry.hasExtensions())
        {
            if (crl_entry.hasUnsupportedCriticalExtension())
            {
                throw new AnnotatedException("CRL entry has unsupported critical extensions.");
            }

            try
            {
                reasonCode = ASN1Enumerated.getInstance(getExtensionValue(crl_entry, REASON_CODE));
            }
            catch (Exception e)
            {
                throw new AnnotatedException("Reason code CRL entry extension could not be decoded.", e);
            }
        }

        int reasonCodeValue = (null == reasonCode)
            ?   CRLReason.unspecified
            :   reasonCode.intValueExact();

        // for reason keyCompromise, caCompromise, aACompromise or unspecified
        if (!(validDate.timestamp() < crl_entry.getRevocationDate().getTime())
            || reasonCodeValue == CRLReason.unspecified
            || reasonCodeValue == CRLReason.keyCompromise
            || reasonCodeValue == CRLReason.cACompromise
            || reasonCodeValue == CRLReason.aACompromise)
        {
            // (i) or (j)
            certStatus.setCertStatus(reasonCodeValue);
            certStatus.setRevocationDate(crl_entry.getRevocationDate()) {
    }
    }

    static public func getNextWorkingKey(certs: Array, index: Int64): PublicKey {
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
                KeyFactory keyFactory = KeyFactory.getInstance("DSA");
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

}