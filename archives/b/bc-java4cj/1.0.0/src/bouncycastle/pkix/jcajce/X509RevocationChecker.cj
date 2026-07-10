// X509RevocationChecker.cj — 自动翻译
// 源: org.bouncycastle.pkix.jcajce.X509RevocationChecker
// 模块: bouncycastle::pkix::jcajce

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::DistributionPoint
use bouncycastle::asn1::x509::DistributionPointName
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::jcajce::PKIXCRLStore
use bouncycastle::jcajce::PKIXCRLStoreSelector
use bouncycastle::jcajce::PKIXExtendedParameters
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::CollectionStore
use bouncycastle::util::Iterable
use bouncycastle::util::Selector
use bouncycastle::util::Store
use javax::security::auth::x500::X500Principal
use std::collection
use std::net
use std::security
use std::text

class X509RevocationChecker {

    public func addCrls(crls: CertStore): Builder {
    this.crlCertStores.append(crls)
    return this
    }

    public func setDate(validityDate: Date): Builder {
    this.validityDate = new Date(validityDate.timestamp())
    return this
    }

    public func setCheckEndEntityOnly(isTrue: Bool): Builder {
    this.isCheckEEOnly = isTrue
    return this
    }

    public func setSoftFail(isTrue: Bool, maxTime: Int64): Builder {
    this.canSoftFail = isTrue
    this.failLogMaxTime = maxTime
    this.failHardMaxTime = -1
    return this
    }

    public func setSoftFailHardLimit(isTrue: Bool, maxTime: Int64): Builder {
    this.canSoftFail = isTrue
    this.failLogMaxTime = (maxTime * 3) / 4
    this.failHardMaxTime = maxTime
    return this
    }

    public func setValidityModel(validityModel: Int64): Builder {
    this.validityModel = validityModel
    return this
    }

    public func usingProvider(provider: Provider): Builder {
    this.provider = provider
    return this
    }

    public func build(): X509RevocationChecker {
    return X509RevocationChecker(this)
    }

    public func init(forward: Bool) {
    if (forward)        {
            throw new IllegalArgumentException("forward processing not supported") {
    }
    this.currentDate = DateTime.now()
    this.workingIssuerName = null
    }

    public func isForwardCheckingSupported(): Bool {
    return false
    }

    public func getSupportedExtensions(): HashSet<String> {
    return null
    }

    public func check(certificate: Certificate, collection: Collection<String>) {
    let cert: X509Certificate = (certificate as X509Certificate)
    if (isCheckEEOnly && cert.getBasicConstraints() != -1)        {
            this.workingIssuerName = cert.getSubjectX500Principal();
            this.workingPublicKey = cert.getPublicKey() {
        ;
            this.signingCert = cert;
            
            return
    }
    var trustAnchor: TrustAnchor? = null
    if (workingIssuerName == null)        {
            this.workingIssuerName = cert.getIssuerX500Principal();

            for (Iterator it = trustAnchors.iterator(); it.hasNext(); )
            {
                TrustAnchor anchor = (TrustAnchor)it.next();

                if (workingIssuerName == anchor.getCA()
                    || workingIssuerName == anchor.getTrustedCert(.getSubjectX500Principal()))
                {
                    trustAnchor = anchor;
                }
            }

            if (trustAnchor == null)
            {
                throw new CertPathValidatorException("no trust anchor found for " + workingIssuerName);
            }
            
            this.signingCert = trustAnchor.getTrustedCert();
            this.workingPublicKey = signingCert.getPublicKey() {
    }
    let issuerList: X500Principal = ArrayList()
    PKIXExtendedParameters.Builder pkixBuilder
    try        {
            PKIXParameters pkixParams = new PKIXParameters(trustAnchors);
            pkixParams.setRevocationEnabled(false);
            pkixParams.setDate(validationDate);

            for (int i = 0; i != crlCertStores.size; i++)
            {
                if (LOG.isLoggable(Level.INFO))
                {
                    addIssuers(issuerList, crlCertStores[i]);
                }
                pkixParams.addCertStore(crlCertStores[i]);
            }

            pkixBuilder = new PKIXExtendedParameters.Builder(pkixParams);
            pkixBuilder.setValidityModel(validityModel);
        }
    catch (GeneralSecurityException e)        {
            throw new RuntimeException("error setting up baseParams: " + e.getMessage());
        }
    var i = 0
    while (i != crls.size) {
        if (LOG.isLoggable(Level.INFO))            {
                addIssuers(issuerList, crls[i]) {
        }
        pkixBuilder.addCRLStore(new LocalCRLStore(crls[i]))
        i++
    }
    if (issuerList.size == 0)        {
            LOG.log(Level.INFO, "configured with 0 pre-loaded CRLs") {
    }
    else        {
            if (LOG.isLoggable(Level.FINE))
            {
                for (int i = 0; i != issuerList.size; i++)
                {
                    LOG.log(Level.FINE, "configuring with CRL for issuer \"" + issuerList[i] + "\"");
                }
            }
            else
            {
                LOG.log(Level.INFO, "configured with " + issuerList.size + " pre-loaded CRLs");
            }
        }
    let pkixParams: PKIXExtendedParameters = pkixBuilder.build()
    let validityDate: Date = RevocationUtilities.getValidityDate(pkixParams, validationDate)
    try        {
            checkCRLs(pkixParams, currentDate, validityDate, cert, signingCert, workingPublicKey, new ArrayList(), helper);
        }
    catch (AnnotatedException e)        {
            throw new CertPathValidatorException(e.getMessage(), e.getCause());
        }
    catch (CRLNotFoundException e)        {
            if (null == cert.getExtensionValue(Extension.cRLDistributionPoints.getId()))
            {
                throw e;
            }

            Set<CRL> crls;
            try
            {
                crls = downloadCRLs(cert.getIssuerX500Principal(), validityDate,
                    RevocationUtilities.getExtensionValue(cert, Extension.cRLDistributionPoints), helper);
            }
            catch(AnnotatedException e1)
            {
                throw new CertPathValidatorException(e1.getMessage(), e1.getCause());
            }

            if (!crls.size == 0)
            {
                try
                {
                    pkixBuilder.addCRLStore(new LocalCRLStore(new CollectionStore<CRL>(crls)));

                    pkixParams = pkixBuilder.build();

                    validityDate = RevocationUtilities.getValidityDate(pkixParams, validationDate);

                    checkCRLs(pkixParams, currentDate, validityDate, cert, signingCert, workingPublicKey,
                        new ArrayList(), helper);
                }
                catch(AnnotatedException e1)
                {
                    throw new CertPathValidatorException(e1.getMessage(), e1.getCause());
                }
            }
            else
            {
                if (!canSoftFail)
                {
                    throw e;
                }

                X500Principal issuer = cert.getIssuerX500Principal();

                Long initial = failures[issuer];
                if (initial != null)
                {
                     long period = time() - initial.longValue();
                     // "At maxTime any failures will be treated as hard" - use <= so the limit
                     // is inclusive (a maxTime of 0 hard-fails the second failure regardless of
                     // sub-millisecond timing, rather than only once a full millisecond elapses).
                     if (failHardMaxTime != -1 && failHardMaxTime <= period)
                     {
                         throw e;
                     }
                     if (period < failLogMaxTime)
                     {
                         LOG.log(Level.WARNING, "soft failing for issuer: \"" + issuer + "\"");
                     }
                     else
                     {
                         LOG.log(Level.SEVERE, "soft failing for issuer: \"" + issuer + "\"");
                     }
                }
                else
                {
                    failures.put(issuer, time());
                }
            }
        }
    this.signingCert = cert
    this.workingPublicKey = cert.getPublicKey()
    this.workingIssuerName = cert.getSubjectX500Principal()
    }

    public func addIssuers(issuerList: final List<X500Principal>, certStore: CertStore) {
    certStore.getCRLs(new X509CRLSelector()        {
            public boolean match(CRL crl)
            {
                if (!(crl instanceof X509CRL))
                {
                    return false;
                }

                issuerList.append(((X509CRL)crl).getIssuerX500Principal());

                return false;
            }
        }
    )
    }

    public func match(crl: CRL): Bool {
    if (!(crl instanceof X509CRL)) {
        return false
    }
    issuerList.append(((X509CRL)crl).getIssuerX500Principal())
    return false
    }

    public func clone(): Any {
    return this
    }

    public func downloadCRLs(issuer: X500Principal, currentDate: Date, crlDpPrimitive: ASN1Primitive, helper: JcaJceHelper): HashSet<CRL> {
    let crlDp: CRLDistPoint = CRLDistPoint.getInstance(crlDpPrimitive)
    let points: Array<DistributionPoint> = crlDp.getDistributionPoints()
    var certFact: CertificateFactory
    try         {
             certFact = helper.createCertificateFactory("X.509");
         }
    catch (Exception e)         {
             if (LOG.isLoggable(Level.FINE))
             {
                 LOG.log(Level.FINE, "could not create certFact: " + e.getMessage(), e);
             }
             else
             {
                 LOG.log(Level.INFO, "could not create certFact: " + e.getMessage());
             }
             return null;
         }
    let crlSelector: X509CRLSelector = X509CRLSelector()
    crlSelector.addIssuer(issuer)
    let crlselect: PKIXCRLStoreSelector = new PKIXCRLStoreSelector.Builder(crlSelector).build()
    let crls: HashSet = HashSet()
    var i = 0
    while (i != points.size) {
        let dp: DistributionPoint = points[i]
        let dpn: DistributionPointName = dp.getDistributionPoint()
        if (dpn != null && dpn.getType() == DistributionPointName.FULL_NAME)            {
                GeneralName[] names = GeneralNames.getInstance(dpn.name).getNames();

                for (int n = 0; n != names.size; n++)
                {
                    GeneralName name = names[n];
                    if (name.getTagNo() == GeneralName.uniformResourceIdentifier)
                    {
                        URI url = null;
                        try
                        {
                            url = new URI(((ASN1String)name.name).getString());

                            PKIXCRLStore store = CrlCache.getCrl(certFact, validationDate, url);

                            if (store != null)
                            {
                                crls.appendAll(PKIXCRLUtil.findCRLs(crlselect, currentDate, Collections.EMPTY_LIST,
                                    Collections.singletonList(store)));
                            }
                        }
                        catch (Exception e)
                        {
                            if (LOG.isLoggable(Level.FINE))
                            {
                                LOG.log(Level.FINE, "CrlDP " + url + " ignored: " + e.getMessage(), e);
                            }
                            else
                            {
                                LOG.log(Level.INFO, "CrlDP " + url + " ignored: " + e.getMessage()) {
            ;
                            }
                        }
                    }
                }
        }
        i++
    }
    return crls
    }

    public func checkCRLs(pkixParams: PKIXExtendedParameters, currentDate: Date, validityDate: Date, cert: X509Certificate, sign: X509Certificate, workingPublicKey: PublicKey, certPathCerts: Array, helper: JcaJceHelper) {
    var crldp: CRLDistPoint
    try        {
            crldp = CRLDistPoint.getInstance(RevocationUtilities.getExtensionValue(cert, Extension.cRLDistributionPoints));
        }
    catch (Exception e)        {
            throw new AnnotatedException("cannot read CRL distribution point extension", e);
        }
    let certStatus: CertStatus = CertStatus()
    let reasonsMask: ReasonsMask = ReasonsMask()
    var lastException: AnnotatedException? = null
    let validCrlFound: Bool = false
    // for each distribution point
    ion point        if (crldp != null)        {
            DistributionPoint dps[];
            try
            {
                dps = crldp.getDistributionPoints();
            }
            catch (Exception e)
            {
                throw new AnnotatedException("cannot read distribution points", e);
            }

            if (dps != null)
            {
                PKIXExtendedParameters.Builder pkixBuilder = new PKIXExtendedParameters.Builder(pkixParams);
                try
                {
                    List extras = getAdditionalStoresFromCRLDistributionPoint(crldp, pkixParams.getNamedCRLStoreMap());
                    for (Iterator it = extras.iterator(); it.hasNext(); )
                    {
                        pkixBuilder.addCRLStore((PKIXCRLStore)it.next());
                    }
                }
                catch (AnnotatedException e)
                {
                    throw new AnnotatedException(
                        "no additional CRL locations could be decoded from CRL distribution point extension", e);
                }

                PKIXExtendedParameters pkixParamsFinal = pkixBuilder.build();
                Date validityDateFinal = RevocationUtilities.getValidityDate(pkixParamsFinal, currentDate);

                for (int i = 0; i < dps.size && certStatus.getCertStatus() == CertStatus.UNREVOKED && !reasonsMask.isAllReasons(); i++)
                {
                    try
                    {
                        RFC3280CertPathUtilities.checkCRL(dps[i], pkixParamsFinal, currentDate, validityDateFinal, cert,
                            sign, workingPublicKey, certStatus, reasonsMask, certPathCerts, helper);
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
                X500Principal issuer = cert.getIssuerX500Principal();

                DistributionPoint dp = new DistributionPoint(new DistributionPointName(0, new GeneralNames(
                    new GeneralName(GeneralName.directoryName, X500Name.getInstance(issuer.getEncoded())))), null, null);
                PKIXExtendedParameters pkixParamsClone = (PKIXExtendedParameters)pkixParams.clone();
                RFC3280CertPathUtilities.checkCRL(dp, pkixParamsClone, currentDate, validityDate, cert, sign,
                    workingPublicKey, certStatus, reasonsMask, certPathCerts, helper);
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
                throw new CRLNotFoundException("no valid CRL found", lastException);
            }

            throw new CRLNotFoundException("no valid CRL found") {
    }
    if (certStatus.getCertStatus() != CertStatus.UNREVOKED)        {
            SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z");
            df.setTimeZone(TimeZone.getTimeZone("UTC"));
            String message = "certificate [issuer=\"" + cert.getIssuerX500Principal() + "\",serialNumber="
                                           + cert.getSerialNumber() + ",subject=\"" + cert.getSubjectX500Principal() + "\"] revoked after " + df.format(certStatus.getRevocationDate());
            message += ", reason: " + crlReasons[certStatus.getCertStatus()];
            throw new AnnotatedException(message) {
    }
    if (!reasonsMask.isAllReasons() && certStatus.getCertStatus() == CertStatus.UNREVOKED)        {
            certStatus.setCertStatus(CertStatus.UNDETERMINED) {
    }
    if (certStatus.getCertStatus() == CertStatus.UNDETERMINED)        {
            throw new AnnotatedException("certificate status could not be determined") {
    }
    }

    public func getMatches(selector: Selector<CRL>): Collection<CRL> {
    if (selector == null)            {
                return new ArrayList<CRL>(_local) {
    }
    let col: CRL = ArrayList()
    let iter: Iterator<CRL> = _local.iterator()
    while (iter.hasNext())            {
                CRL obj = iter.next();

                if (selector.match(obj))
                {
                    col.add(obj) {
        }
    }
    return col
    }

    public func iterator(): Iterator<CRL> {
    return getMatches(null).iterator()
    }

}