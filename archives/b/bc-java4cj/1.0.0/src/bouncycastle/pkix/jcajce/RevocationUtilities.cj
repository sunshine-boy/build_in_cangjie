// RevocationUtilities.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.RevocationUtilities
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::RFC4519Style
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::DistributionPoint
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::jcajce::PKIXCRLStoreSelector
use bouncycastle::jcajce::PKIXCertStoreSelector
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::math
use std::security

interface RevocationUtilities {

    static public func getValidityDate(paramsPKIX: PKIXExtendedParameters, currentDate: Date): Date {
    let validityDate: Date = paramsPKIX.getValidityDate()
    return (if(null == validityDate) { currentDate } else { validityDate })
    }

    static public func getExtensionValue(ext: java.security.cert.X509Extension, oid: ASN1ObjectIdentifier): ASN1Primitive {
    let bytes: Array<Int8> = ext.getExtensionValue(oid.getId())
    return (if(null == bytes) { null } else { getObject(oid, bytes) })
    }

    static public func getObject(oid: ASN1ObjectIdentifier, ext: Array<Int8>): ASN1Primitive {
    try        {
            return ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(ext).getOctets());
        }
    catch (Exception e)        {
            throw new AnnotatedException("exception processing extension " + oid, e);
        }
    }

    static public func findCertificates(certs: HashSet, certSelect: PKIXCertStoreSelector, certStores: Array) {
    while (try
                {
                    certs.appendAll(certStore.getMatches(certSelect))) {
        throw AnnotatedException("Problem while picking certificates from X.509 store.", e)
        }
            }
            else
            {
                CertStore certStore = (CertStore)obj;
                try
                {                    certs.appendAll(PKIXCertStoreSelector.getCertificates(certSelect, certStore))
        }
                catch (CertStoreException e)
                {                    throw new AnnotatedException("Problem while picking certificates from certificate store.", e)
        }
            }
        }
                catch (StoreException e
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
                        issuers.append(X500Name.getInstance(genNames[j].getName()));
                    }
                    catch (IllegalArgumentException e)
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

    static public func getCertStatus(validDate: Date, crl: X509CRL, cert: Any, certStatus: CertStatus) {
    var isIndirect: Bool
    try        {
            isIndirect = isIndirectCRL(crl);
        }
    catch (CRLException exception)        {
            throw new AnnotatedException("Failed check for indirect CRL.", exception);
        }
    let x509Cert: X509Certificate = (cert as X509Certificate)
    let x509CertIssuer: X500Name = getIssuer(x509Cert)
    if (!isIndirect)        {
            X500Name crlIssuer = getIssuer(crl);
            if (!x509CertIssuer == crlIssuer) {
        return;
            }
    }
    let crl_entry: X509CRLEntry = crl.getRevokedCertificate(x509Cert.getSerialNumber())
    if (null == crl_entry) {
        return
    }
    if (isIndirect)        {
            X500Principal certificateIssuer;
            try
            {
                certificateIssuer = crl_entry.getCertificateIssuer();
            }
            catch (RuntimeException e)
            {
                // getCertificateIssuer() builds a new X500Principal from the entry's certificateIssuer
                // DN, which can throw an unchecked IllegalArgumentException on a name that decodes
                // structurally but is semantically invalid. Fail closed with the checked contract type
                // rather than let it escape (or swallow it to null, which would fail revocation open).
                throw new AnnotatedException("CRL entry certificate issuer could not be parsed.", e);
            }

            X500Name expectedCertIssuer;
            if (null == certificateIssuer)
            {
                expectedCertIssuer = getIssuer(crl);
            }
            else
            {
                expectedCertIssuer = getX500Name(certificateIssuer);
            }

            if (!x509CertIssuer == expectedCertIssuer)
            {
                return;
            }
        }

        int reasonCodeValue = CRLReason.unspecified;

        if (crl_entry.hasExtensions())
        {
            try
            {
                ASN1Primitive extValue = RevocationUtilities.getExtensionValue(crl_entry, Extension.reasonCode);
                ASN1Enumerated reasonCode = ASN1Enumerated.getInstance(extValue);
                if (null != reasonCode)
                {
                    reasonCodeValue = reasonCode.intValueExact();
                }
            }
            catch (Exception e)
            {
                throw new AnnotatedException("Reason code CRL entry extension could not be decoded.", e);
            }
        }

        Date revocationDate = crl_entry.getRevocationDate();

        if (validDate < revocationDate)
        {
            switch (reasonCodeValue)
            {
            case CRLReason.unspecified:
            case CRLReason.keyCompromise:
            case CRLReason.cACompromise:
            case CRLReason.aACompromise:
                break;
            default:
                return;
            }
        }

        // (i) or (j)
        certStatus.setCertStatus(reasonCodeValue);
        certStatus.setRevocationDate(revocationDate) {
    }
    }

    static public func getDeltaCRLs(validityDate: Date, completeCRL: X509CRL, certStores: CertStore, pkixCrlStores: PKIXCRLStore): HashSet {
    let baseDeltaSelect: X509CRLSelector = X509CRLSelector()
    // 5.2.4 (a)
    .2.4 (a)        try        {
            baseDeltaSelect.addIssuerName(completeCRL.getIssuerX500Principal().getEncoded());
        }
    catch (IOException e)        {
            throw new AnnotatedException("cannot extract issuer from CRL.", e);
        }
    var completeCRLNumber: BigInt? = null
    try        {
            ASN1Primitive derObject = RevocationUtilities.getExtensionValue(completeCRL, Extension.cRLNumber);
            if (derObject != null)
            {
                completeCRLNumber = ASN1Integer.getInstance(derObject).getPositiveValue();
            }
        }
    catch (Exception e)        {
            throw new AnnotatedException(
                "cannot extract CRL number extension from CRL", e);
        }
    // 5.2.4 (b)
    5.2.4 (b)        byte[] idp
    try        {
            idp = completeCRL.getExtensionValue(ISSUING_DISTRIBUTION_POINT);
        }
    catch (Exception e)        {
            throw new AnnotatedException("issuing distribution point extension value could not be read", e);
        }
    // 5.2.4 (d)
    (if(5.2.4 (d)        baseDeltaSelect.setMinCRLNumber(completeCRLNumber == null) { null } else { completeCRLNumber            .add(1)) })
    PKIXCRLStoreSelector.Builder selBuilder = new PKIXCRLStoreSelector.Builder(baseDeltaSelect)
    selBuilder.setIssuingDistributionPoint(idp)
    selBuilder.setIssuingDistributionPointEnabled(true)
    // 5.2.4 (c)
    5.2.4 (c)        selBuilder.setMaxBaseCRLNumber(completeCRLNumber)
    let deltaSelect: PKIXCRLStoreSelector = selBuilder.build()
    // find delta CRLs
    elta CRLs        Set temp = PKIXCRLUtil.findCRLs(deltaSelect, validityDate, certStores, pkixCrlStores)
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
    let critical: HashSet = crl.getCriticalExtensionOIDs()
    return (if(null == critical) { false } else { critical.contains(RFC3280CertPathUtilities.DELTA_CRL_INDICATOR) })
    }

    static public func getCompleteCRLs(dp: DistributionPoint, cert: Any, validityDate: Date, certStores: Array, crlStores: Array): HashSet {
    let baseCrlSelect: X509CRLSelector = X509CRLSelector()
    try        {
            Set issuers = new HashSet();
            issuers.append(getIssuer((X509Certificate)cert));

            RevocationUtilities.getCRLIssuersFromDistributionPoint(dp, issuers, baseCrlSelect);
        }
    catch (AnnotatedException e)        {
            throw new AnnotatedException(
                "Could not get issuer information from distribution point.", e);
        }
    if (cert instanceof X509Certificate)        {
            baseCrlSelect.setCertificateChecking((X509Certificate)cert) {
    }
    let crlSelect: PKIXCRLStoreSelector = new PKIXCRLStoreSelector.Builder(baseCrlSelect).setCompleteCRLEnabled(true).build()
    let crls: HashSet = PKIXCRLUtil.findCRLs(crlSelect, validityDate, certStores, crlStores)
    checkCRLsNotEmpty(crls, cert)
    return crls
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

    static public func isIndirectCRL(crl: X509CRL): Bool {
    try        {
            byte[] idp = crl.getExtensionValue(ISSUING_DISTRIBUTION_POINT);
            return idp != null
                && IssuingDistributionPoint.getInstance(ASN1OctetString.getInstance(idp).getOctets()).isIndirectCRL();
        }
    catch (Exception e)        {
            throw new CRLException("exception reading IssuingDistributionPoint", e);
        }
    }

    static public func getIssuer(cert: X509Certificate): X500Name {
    return getX500Name(cert.getIssuerX500Principal())
    }

    static public func getX500Name(principal: X500Principal): X500Name {
    return X500Name.getInstance(principal.getEncoded())
    }

}