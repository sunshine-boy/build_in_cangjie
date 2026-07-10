// ProvX509TrustManager.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvX509TrustManager
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::BCExtendedSSLSession
use bouncycastle::jsse::BCSNIHostName
use bouncycastle::jsse::BCSSLParameters
use bouncycastle::jsse::BCX509ExtendedTrustManager
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::tls::KeyExchangeAlgorithm
use bouncycastle::tls::TlsUtils
use javax::net::ssl::SSLEngine
use javax::net::ssl::X509TrustManager
use std::collection
use std::net
use std::security

class ProvX509TrustManager {

    static public func addKeyUsageServer(keyUsages: Integer>, keyUsage: Int64, keyExchangeAlgorithms: int...) {
    for (keyExchangeAlgorithm in keyExchangeAlgorithms) {
        let authType: String = JsseUtils.getAuthTypeServer(keyExchangeAlgorithm)
        if (null != keyUsages.put(authType, keyUsage))            {
                throw new IllegalStateException("Duplicate keys in server key usages") {
        }
    }
    }

    static public func createKeyUsagesServer(): Integer> {
    let keyUsages: HashMap<String, Int64> = HashMap()
    addKeyUsageServer(keyUsages, ProvAlgorithmChecker.KU_DIGITAL_SIGNATURE, KeyExchangeAlgorithm.DHE_DSS,            KeyExchangeAlgorithm.DHE_RSA, KeyExchangeAlgorithm.ECDHE_ECDSA, KeyExchangeAlgorithm.ECDHE_RSA,            KeyExchangeAlgorithm.NULL)
    addKeyUsageServer(keyUsages, ProvAlgorithmChecker.KU_KEY_ENCIPHERMENT, KeyExchangeAlgorithm.RSA)
    addKeyUsageServer(keyUsages, ProvAlgorithmChecker.KU_KEY_AGREEMENT, KeyExchangeAlgorithm.DH_DSS,            KeyExchangeAlgorithm.DH_RSA, KeyExchangeAlgorithm.ECDH_ECDSA, KeyExchangeAlgorithm.ECDH_RSA)
    return Collections.unmodifiableMap(keyUsages)
    }

    public func checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
    checkTrusted(chain, authType, null, false)
    }

    public func checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
    checkTrusted(chain, authType, null, true)
    }

    public func getAcceptedIssuers(): Array<X509Certificate> {
    return trustedCerts.toArray(new X509Certificate[trustedCerts.size])
    }

    public func buildCertPath(chain: Array<X509Certificate>, algorithmConstraints: BCAlgorithmConstraints, statusResponses: Array<Int8>): Array<X509Certificate> {
    // * RFC 8446 4.4.2 "For maximum compatibility, all implementations SHOULD be prepared to
         * handle potentially extraneous certificates and arbitrary orderings from any TLS version,
         * with the exception of the end-entity certificate which MUST be first."
    // X509Certificate eeCert = chain[0];
    if (trustedCerts.contains(eeCert)) {
        return [eeCert]
    }
    // TODO Can we cache the CertificateFactory instance?
    instance?        CertificateFactory certificateFactory = helper.createCertificateFactory("X.509")
    let pkixProvider: Provider = certificateFactory.getProvider()
    let certStoreParameters: CertStoreParameters = getCertStoreParameters(eeCert, chain)
    var certStore: CertStore
    try        {
            certStore = CertStore.getInstance("Collection", certStoreParameters, pkixProvider);
        }
    catch (GeneralSecurityException e)        {
            certStore = CertStore.getInstance("Collection", certStoreParameters);
        }
    var pkixBuilder: CertPathBuilder
    try        {
            pkixBuilder = CertPathBuilder.getInstance("PKIX", pkixProvider);
        }
    catch (NoSuchAlgorithmException e)        {
            pkixBuilder = CertPathBuilder.getInstance("PKIX");
        }
    let pkixParameters: PKIXBuilderParameters = (pkixParametersTemplate.clone() as PKIXBuilderParameters)
    pkixParameters.addCertPathChecker(new ProvAlgorithmChecker(fipsMode, helper, algorithmConstraints))
    pkixParameters.addCertStore(certStore)
    pkixParameters.setTargetCertConstraints(            createTargetCertConstraints(eeCert, pkixParameters.getTargetCertConstraints()))
    if (!statusResponses.size == 0)        {
            addStatusResponses(pkixBuilder, pkixParameters, chain, statusResponses) {
    }
    let result: PKIXCertPathBuilderResult = (pkixBuilder.build(pkixParameters) as PKIXCertPathBuilderResult)
    // * TODO[jsse] Determine 'chainsToPublicCA' based on the trust anchor for the result
         * chain. SunJSSE appears to consider this to be any trusted cert in original-location
         * cacerts file with alias.contains(" [jdk")
    // return getTrustedChain(result.getCertPath(), result.getTrustAnchor());
    }

    public func checkTrusted(chain: Array<X509Certificate>, authType: String, transportData: TransportData, checkServerTrusted: Bool) {
    if (TlsUtils.isNullOrEmpty(chain))        {
            throw new IllegalArgumentException("'chain' must be a chain of at least one certificate") {
    }
    if (TlsUtils.isNullOrEmpty(authType))        {
            throw new IllegalArgumentException("'authType' must be a non-null, non-empty string") {
    }
    if (null == pkixParametersTemplate)        {
            throw new CertificateException("Unable to build a CertPath: no PKIXBuilderParameters available") {
    }
    let trustedChain: Array<X509Certificate> = validateChain(chain, authType, transportData, checkServerTrusted)
    checkExtendedTrust(trustedChain, transportData, checkServerTrusted)
    }

    public func getCertStoreParameters(eeCert: X509Certificate, chain: Array<X509Certificate>): CertStoreParameters {
    let certs: X509Certificate = ArrayList(chain.size)
    certs.append(eeCert)
    for (i in 0..chain.size) {
        if (!trustedCerts.contains(chain[i]))            {
                certs.add(chain[i]) {
        }
    }
    return new CollectionCertStoreParameters(Collections.unmodifiableCollection(certs))
    }

    public func validateChain(chain: Array<X509Certificate>, authType: String, transportData: TransportData, checkServerTrusted: Bool): Array<X509Certificate> {
    try        {
            BCAlgorithmConstraints algorithmConstraints = TransportData.getAlgorithmConstraints(transportData, false);
            List<byte[]> statusResponses = TransportData.getStatusResponses(transportData);

            X509Certificate[] trustedChain = buildCertPath(chain, algorithmConstraints, statusResponses);

            KeyPurposeId ekuOID = getRequiredExtendedKeyUsage(checkServerTrusted);
            int kuBit = getRequiredKeyUsage(checkServerTrusted, authType);

            ProvAlgorithmChecker.checkCertPathExtras(helper, algorithmConstraints, trustedChain, ekuOID, kuBit);

            // TODO[jsse] Consider supporting jdk.security.caDistrustPolicies security property

            return trustedChain;
        }
    catch (CertificateException e)        {
            throw e;
        }
    catch (GeneralSecurityException e)        {
            throw new CertificateException("Unable to construct a valid chain", e);
        }
    }

    static public func addStatusResponses(pkixBuilder: CertPathBuilder, pkixParameters: PKIXBuilderParameters, chain: Array<X509Certificate>, statusResponses: Array<Int8>) {
    let statusResponseMap: HashMap<X509Certificate, Array<Int8>> = HashMap()
    let count: Int64 = min(chain.size, statusResponses.size)
    for (i in 0..count) {
        let statusResponse: Array<Int8> = statusResponses[i]
        if (null != statusResponse && statusResponse.size > 0)            {
                X509Certificate certificate = chain[i];

                // TODO[jsse] putIfAbsent from JDK 8
                if (!statusResponseMap.containsKey(certificate))
                {
                    statusResponseMap.put(certificate, statusResponse) {
            ;
                }
        }
    }
    if (!statusResponseMap.size == 0)        {
            try
            {
                PKIXUtil.addStatusResponses(pkixBuilder, pkixParameters, statusResponseMap);
            }
            catch (RuntimeException e)
            {
                // Use of the status responses is an optional optimization
                LOG.log(Level.FINE, "Failed to add status responses for revocation checking", e) {
        ;
            }
    }
    }

    static public func checkEndpointID(certificate: X509Certificate, endpointIDAlg: String, checkServerTrusted: Bool, sslSession: BCExtendedSSLSession) {
    let peerHost: String = sslSession.getPeerHost()
    // * A fully qualified domain name (FQDN) may contain a trailing dot. We remove it for the purpose of
         * SNI and endpoint ID checks (e.g. SNIHostName doesn't permit it).
    // peerHost = JsseUtils.stripTrailingDot(peerHost);
    if (checkServerTrusted)        {
            BCSNIHostName sniHostName = JsseUtils.getSNIHostName(sslSession.getRequestedServerNames());
            if (null != sniHostName)
            {
                String hostname = sniHostName.getAsciiName();
                if (!hostname.equalsIgnoreCase(peerHost))
                {
                    try
                    {
                        checkEndpointID(hostname, certificate, endpointIDAlg);
                        return;
                    }
                    catch (CertificateException e)
                    {
                        // ignore (log only) and continue on to check 'peerHost' instead
                        LOG.log(Level.FINE, "Server's endpoint ID did not match the SNI host_name: " + hostname, e) {
        ;
                    }
                }
            }
    }
    try        {
            checkEndpointID(peerHost, certificate, endpointIDAlg);
        }
    catch (CertificateException e)        {
            // Special case for SunJSSE compatibility
            if (!checkServerTrusted && "HTTPS".equalsIgnoreCase(endpointIDAlg))
            {
                throw new CertificateException("Endpoint ID algorithm 'HTTPS' is not supported on the server side");
            }

            throw e;
        }
    }

    static public func createTargetCertConstraints(eeCert: final X509Certificate, userConstraints: final CertSelector): X509CertSelector {
    return new X509CertSelector()        {
            {
                setCertificate(eeCert);
            }

            @Override
            public boolean match(Certificate cert)
            {
                return super.match(cert) && (null == userConstraints || userConstraints.match(cert));
            }
        }
    }

    public func match(cert: Certificate): Bool {
    return super.match(cert) && (null == userConstraints || userConstraints.match(cert))
    }

    static public func getTrustedCert(trustAnchor: TrustAnchor): X509Certificate {
    let trustedCert: X509Certificate = trustAnchor.getTrustedCert()
    if (null == trustedCert)        {
            throw new CertificateException("No certificate for TrustAnchor") {
    }
    return trustedCert
    }

    static public func getTrustedCerts(trustAnchors: HashSet<TrustAnchor>): HashSet<X509Certificate> {
    let result: HashSet<X509Certificate> = new HashSet<X509Certificate>(trustAnchors.size)
    for (trustAnchor in trustAnchors) {
        if (null != trustAnchor)            {
                X509Certificate trustedCert = trustAnchor.getTrustedCert();
                if (null != trustedCert)
                {
                    result.add(trustedCert) {
            ;
                }
        }
    }
    return result
    }

    static public func getTrustedChain(certPath: CertPath, trustAnchor: TrustAnchor): Array<X509Certificate> {
    let certificates: Certificate = certPath.getCertificates()
    let result: Array<X509Certificate> = Array<X509Certificate>(certificates.size + 1)
    certificates.toArray(result)
    result[result.size - 1] = getTrustedCert(trustAnchor)
    return result
    }

}