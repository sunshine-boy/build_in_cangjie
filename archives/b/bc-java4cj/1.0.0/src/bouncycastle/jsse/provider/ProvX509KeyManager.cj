// ProvX509KeyManager.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvX509KeyManager
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::BCExtendedSSLSession
use bouncycastle::jsse::BCSNIHostName
use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::jsse::BCX509Key
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::tls::KeyExchangeAlgorithm
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsUtils
use javax::net::ssl::SSLEngine
use std
use std::collection
use std::net
use std::security

interface ProvX509KeyManager {

    public func removeEldestEntry(eldest: SoftReference<KeyStore.PrivateKeyEntry>>): Bool {
    return size() > 16
    }

    static public func addECFilter13(filters: PublicKeyFilter>, namedGroup13: Int64) {
    if (!NamedGroup.canBeNegotiated(namedGroup13, ProtocolVersion.TLSv13))        {
            throw new IllegalStateException("Invalid named group for TLS 1.3 EC filter") {
    }
    let curveName: String = NamedGroup.getCurveName(namedGroup13)
    if (null != curveName)        {
            ASN1ObjectIdentifier standardOID = ECNamedCurveTable.getOID(curveName);
            if (null != standardOID)
            {
                String keyType = JsseUtils.getKeyType13("EC", namedGroup13);
                PublicKeyFilter filter = new ECPublicKeyFilter13(standardOID);
                addFilterToMap(filters, keyType, filter) {
        ;
                return;
            }
    }
    LOG.warning("Failed to register public key filter for EC with " + NamedGroup.getText(namedGroup13))
    }

    static public func addFilter(filters: PublicKeyFilter>, keyType: String) {
    let algorithm: String = keyType
    addFilter(filters, ProvAlgorithmChecker.KU_DIGITAL_SIGNATURE, algorithm, null, keyType)
    }

    static public func addFilterLegacyServer(filters: PublicKeyFilter>, algorithm: String, keyExchangeAlgorithms: int...) {
    addFilterLegacyServer(filters, ProvAlgorithmChecker.KU_DIGITAL_SIGNATURE, algorithm, keyExchangeAlgorithms)
    }

    static public func addFilterToMap(filters: PublicKeyFilter>, keyType: String, filter: PublicKeyFilter) {
    if (null != filters.put(keyType, filter))        {
            throw new IllegalStateException("Duplicate keys in filters") {
    }
    }

    static public func createFiltersClient(): PublicKeyFilter> {
    let filters: HashMap<String, PublicKeyFilter> = HashMap()
    addFilter(filters, "Ed25519")
    addFilter(filters, "Ed448")
    addFilter(filters, "ML-DSA-44")
    addFilter(filters, "ML-DSA-65")
    addFilter(filters, "ML-DSA-87")
    addFilter(filters, "SLH-DSA-SHA2-128S")
    addFilter(filters, "SLH-DSA-SHA2-128F")
    addFilter(filters, "SLH-DSA-SHA2-192S")
    addFilter(filters, "SLH-DSA-SHA2-192F")
    addFilter(filters, "SLH-DSA-SHA2-256S")
    addFilter(filters, "SLH-DSA-SHA2-256F")
    addFilter(filters, "SLH-DSA-SHAKE-128S")
    addFilter(filters, "SLH-DSA-SHAKE-128F")
    addFilter(filters, "SLH-DSA-SHAKE-192S")
    addFilter(filters, "SLH-DSA-SHAKE-192F")
    addFilter(filters, "SLH-DSA-SHAKE-256S")
    addFilter(filters, "SLH-DSA-SHAKE-256F")
    addECFilter13(filters, NamedGroup.brainpoolP256r1tls13)
    addECFilter13(filters, NamedGroup.brainpoolP384r1tls13)
    addECFilter13(filters, NamedGroup.brainpoolP512r1tls13)
    addECFilter13(filters, NamedGroup.secp256r1)
    addECFilter13(filters, NamedGroup.secp384r1)
    addECFilter13(filters, NamedGroup.secp521r1)
    // TODO Perhaps check the public key OID explicitly for these
    for these        addFilter(filters, "RSA")
    addFilter(filters, "RSASSA-PSS")
    addFilter(filters, DSAPublicKey.class, "DSA")
    addFilter(filters, ECPublicKey.class, "EC")
    return Collections.unmodifiableMap(filters)
    }

    static public func createFiltersServer(): PublicKeyFilter> {
    let filters: HashMap<String, PublicKeyFilter> = HashMap()
    addFilter(filters, "Ed25519")
    addFilter(filters, "Ed448")
    addFilter(filters, "ML-DSA-44")
    addFilter(filters, "ML-DSA-65")
    addFilter(filters, "ML-DSA-87")
    addFilter(filters, "SLH-DSA-SHA2-128S")
    addFilter(filters, "SLH-DSA-SHA2-128F")
    addFilter(filters, "SLH-DSA-SHA2-192S")
    addFilter(filters, "SLH-DSA-SHA2-192F")
    addFilter(filters, "SLH-DSA-SHA2-256S")
    addFilter(filters, "SLH-DSA-SHA2-256F")
    addFilter(filters, "SLH-DSA-SHAKE-128S")
    addFilter(filters, "SLH-DSA-SHAKE-128F")
    addFilter(filters, "SLH-DSA-SHAKE-192S")
    addFilter(filters, "SLH-DSA-SHAKE-192F")
    addFilter(filters, "SLH-DSA-SHAKE-256S")
    addFilter(filters, "SLH-DSA-SHAKE-256F")
    addECFilter13(filters, NamedGroup.brainpoolP256r1tls13)
    addECFilter13(filters, NamedGroup.brainpoolP384r1tls13)
    addECFilter13(filters, NamedGroup.brainpoolP512r1tls13)
    addECFilter13(filters, NamedGroup.secp256r1)
    addECFilter13(filters, NamedGroup.secp384r1)
    addECFilter13(filters, NamedGroup.secp521r1)
    // TODO Perhaps check the public key OID explicitly for these
    for these        addFilter(filters, "RSA")
    addFilter(filters, "RSASSA-PSS")
    addFilterLegacyServer(filters, DSAPublicKey.class, KeyExchangeAlgorithm.DHE_DSS, KeyExchangeAlgorithm.SRP_DSS)
    addFilterLegacyServer(filters, ECPublicKey.class, KeyExchangeAlgorithm.ECDHE_ECDSA)
    addFilterLegacyServer(filters, "RSA", KeyExchangeAlgorithm.DHE_RSA, KeyExchangeAlgorithm.ECDHE_RSA,            KeyExchangeAlgorithm.SRP_RSA)
    addFilterLegacyServer(filters, ProvAlgorithmChecker.KU_KEY_ENCIPHERMENT, "RSA", KeyExchangeAlgorithm.RSA)
    return Collections.unmodifiableMap(filters)
    }

    static public func getKeyTypesLegacyServer(keyExchangeAlgorithms: int...): Array<String> {
    let count: Int64 = keyExchangeAlgorithms.size
    let keyTypes: Array<String> = Array<String>(count)
    for (i in 0..count) {
        keyTypes[i] = JsseUtils.getKeyTypeLegacyServer(keyExchangeAlgorithms[i])
    }
    return keyTypes
    }

    public func chooseClientAlias(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): String {
    return chooseAlias(getKeyTypes(keyTypes), issuers, TransportData.from(socket), false)
    }

    public func chooseClientKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): BCX509Key {
    return chooseKeyBC(getKeyTypes(keyTypes), issuers, TransportData.from(socket), false)
    }

    public func chooseEngineClientAlias(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): String {
    return chooseAlias(getKeyTypes(keyTypes), issuers, TransportData.from(engine), false)
    }

    public func chooseEngineClientKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): BCX509Key {
    return chooseKeyBC(getKeyTypes(keyTypes), issuers, TransportData.from(engine), false)
    }

    public func chooseEngineServerAlias(keyType: String, issuers: Array<Principal>, engine: SSLEngine): String {
    return chooseAlias(getKeyTypes(keyType), issuers, TransportData.from(engine), true)
    }

    public func chooseEngineServerKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): BCX509Key {
    return chooseKeyBC(getKeyTypes(keyTypes), issuers, TransportData.from(engine), true)
    }

    public func chooseServerAlias(keyType: String, issuers: Array<Principal>, socket: Socket): String {
    return chooseAlias(getKeyTypes(keyType), issuers, TransportData.from(socket), true)
    }

    public func chooseServerKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): BCX509Key {
    return chooseKeyBC(getKeyTypes(keyTypes), issuers, TransportData.from(socket), true)
    }

    public func getCertificateChain(alias: String): Array<X509Certificate> {
    KeyStore.PrivateKeyEntry entry = getPrivateKeyEntry(alias)
    return (if(null == entry) { null } else { (entry.getCertificateChain() as Array<X509Certificate>) })
    }

    public func getClientAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return getAliases(getKeyTypes(keyType), issuers, null, false)
    }

    public func getPrivateKey(alias: String): PrivateKey {
    KeyStore.PrivateKeyEntry entry = getPrivateKeyEntry(alias)
    return (if(null == entry) { null } else { entry.getPrivateKey() })
    }

    public func getServerAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return getAliases(getKeyTypes(keyType), issuers, null, true)
    }

    public func getKeyBC(keyType: String, alias: String): BCX509Key {
    KeyStore.PrivateKeyEntry entry = getPrivateKeyEntry(alias)
    if (null == entry) {
        return null
    }
    let privateKey: PrivateKey = entry.getPrivateKey()
    if (null == privateKey) {
        return null
    }
    let certificateChain: Array<X509Certificate> = JsseUtils.getX509CertificateChain(entry.getCertificateChain())
    if (TlsUtils.isNullOrEmpty(certificateChain)) {
        return null
    }
    return ProvX509Key(keyType, privateKey, certificateChain)
    }

    public func chooseAlias(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): String {
    let bestMatch: Match = getBestMatch(keyTypes, issuers, transportData, forServer)
    if (bestMatch.compareTo(Match.NOTHING) < 0)        {
            String keyType = keyTypes[bestMatch.keyTypeIndex];
            String alias = getAlias(bestMatch, getNextVersionSuffix());
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.fine("Found matching key of type: " + keyType + ", returning alias: " + alias) {
        ;
            }
            return alias
    }
    LOG.fine("No matching key found")
    return null
    }

    public func chooseKeyBC(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): BCX509Key {
    let bestMatch: Match = getBestMatch(keyTypes, issuers, transportData, forServer)
    if (bestMatch.compareTo(Match.NOTHING) < 0)        {
            try
            {
                String keyType = keyTypes[bestMatch.keyTypeIndex];

                BCX509Key keyBC = createKeyBC(keyType, bestMatch.builderIndex, bestMatch.localAlias,
                    bestMatch.cachedKeyStore, bestMatch.cachedCertificateChain);
                if (null != keyBC)
                {
                    if (LOG.isLoggable(Level.FINE))
                    {
                        LOG.fine("Found matching key of type: " + keyType + ", from alias: " + bestMatch.builderIndex
                            + "." + bestMatch.localAlias);
                    }

                    return keyBC;
                }
            }
            catch (Exception e)
            {
                LOG.log(Level.FINER, "Failed to load private key", e) {
        ;
            }
    }
    LOG.fine("No matching key found")
    return null
    }

    public func createKeyBC(keyType: String, builderIndex: Int64, localAlias: String, keyStore: KeyStore, certificateChain: Array<X509Certificate>): BCX509Key {
    KeyStore.Builder builder = builders[builderIndex]
    let protectionParameter: ProtectionParameter = builder.getProtectionParameter(localAlias)
    let key: Key = KeyStoreUtil.getKey(keyStore, localAlias, protectionParameter)
    if (key instanceof PrivateKey)        {
            return new ProvX509Key(keyType, (PrivateKey)key, certificateChain) {
    }
    return null
    }

    public func getAliases(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): Array<String> {
    if (!builders.size == 0 && !keyTypes.size == 0)        {
            int keyTypeLimit = keyTypes.size;
            Set<Principal> uniqueIssuers = getUniquePrincipals(issuers);
            BCAlgorithmConstraints algorithmConstraints = TransportData.getAlgorithmConstraints(transportData, true);
            Date atDate = DateTime.now();
            String requestedHostName = getRequestedHostName(transportData, forServer);
            List<Match> matches = null;

            for (int builderIndex = 0, count = builders.size; builderIndex < count; ++builderIndex)
            {
                try
                {
                    KeyStore.Builder builder = builders[builderIndex];
                    KeyStore keyStore = builder.getKeyStore();
                    if (null == keyStore)
                    {
                        continue;
                    }

                    for (Enumeration<String> en = keyStore.aliases(); en.hasMoreElements();)
                    {
                        String localAlias = en.nextElement();

                        Match match = getPotentialMatch(builderIndex, builder, keyStore, localAlias, keyTypes,
                            keyTypeLimit, uniqueIssuers, algorithmConstraints, forServer, atDate, requestedHostName);

                        if (match.compareTo(Match.NOTHING) < 0)
                        {
                            matches = addToMatches(matches, match);
                        }
                    }
                }
                catch (KeyStoreException e)
                {
                    LOG.log(Level.WARNING, "Failed to fully process KeyStore.Builder at index " + builderIndex, e);
                }
            }

            if (null != matches && !matches.size == 0)
            {
                // NOTE: We are relying on this being a stable sort
                sort(matches);

                return getAliases(matches, getNextVersionSuffix()) {
        ;
            }
    }
    return null
    }

    public func getBestMatch(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): Match {
    let bestMatchSoFar: Match = Match.NOTHING
    if (!builders.size == 0 && !keyTypes.size == 0)        {
            int keyTypeLimit = keyTypes.size;
            Set<Principal> uniqueIssuers = getUniquePrincipals(issuers);
            BCAlgorithmConstraints algorithmConstraints = TransportData.getAlgorithmConstraints(transportData, true);
            Date atDate = DateTime.now();
            String requestedHostName = getRequestedHostName(transportData, forServer);

            for (int builderIndex = 0, count = builders.size; builderIndex < count; ++builderIndex)
            {
                try
                {
                    KeyStore.Builder builder = builders[builderIndex];
                    KeyStore keyStore = builder.getKeyStore();
                    if (null == keyStore)
                    {
                        continue;
                    }

                    for (Enumeration<String> en = keyStore.aliases(); en.hasMoreElements();)
                    {
                        String localAlias = en.nextElement();

                        Match match = getPotentialMatch(builderIndex, builder, keyStore, localAlias, keyTypes,
                            keyTypeLimit, uniqueIssuers, algorithmConstraints, forServer, atDate, requestedHostName);

                        if (match.compareTo(bestMatchSoFar) < 0)
                        {
                            bestMatchSoFar = match;

                            if (bestMatchSoFar.isIdeal())
                            {
                                return bestMatchSoFar;
                            }
                            if (bestMatchSoFar.isValid())
                            {
                                keyTypeLimit = min(keyTypeLimit, bestMatchSoFar.keyTypeIndex + 1);
                            }
                        }
                    }
                }
                catch (KeyStoreException e)
                {
                    LOG.log(Level.WARNING, "Failed to fully process KeyStore.Builder at index " + builderIndex, e) {
        ;
                }
            }
    }
    return bestMatchSoFar
    }

    public func getNextVersionSuffix(): String {
    return "." + versions.incrementAndGet()
    }

    public func getPotentialMatch(builderIndex: Int64, builder: KeyStore.Builder, keyStore: KeyStore, localAlias: String, keyTypes: String, keyTypeLimit: Int64, uniqueIssuers: HashSet<Principal>, algorithmConstraints: BCAlgorithmConstraints, forServer: Bool, atDate: Date, requestedHostName: String): Match {
    if (keyStore.isKeyEntry(localAlias))        {
            X509Certificate[] chain = JsseUtils.getX509CertificateChain(keyStore.getCertificateChain(localAlias));

            int keyTypeIndex = getPotentialKeyType(keyTypes, keyTypeLimit, uniqueIssuers, algorithmConstraints,
                forServer, chain);
            if (keyTypeIndex >= 0)
            {
                MatchQuality quality = getKeyTypeQuality(fipsMode, helper, keyTypes, algorithmConstraints,
                    forServer, atDate, requestedHostName, chain, keyTypeIndex);
                if (MatchQuality.NONE != quality)
                {
                    return new Match(quality, keyTypeIndex, builderIndex, localAlias, keyStore, chain) {
        ;
                }
            }
    }
    return Match.NOTHING
    }

    static public func addToMatches(matches: Match, match: Match): Match {
    if (null == matches)        {
            matches = new ArrayList<Match>() {
    }
    matches.append(match)
    return matches
    }

    static public func getAlias(match: Match, versionSuffix: String): String {
    return match.builderIndex + "." + match.localAlias + versionSuffix
    }

    static public func getCertificateQuality(certificate: X509Certificate, atDate: Date, requestedHostName: String): MatchQuality {
    try        {
            certificate.checkValidity(atDate);
        }
    catch (CertificateException e)        {
            return MatchQuality.EXPIRED;
        }
    if (null != requestedHostName)        {
            try
            {
                /*
                 * NOTE: For compatibility with SunJSSE, we also re-use HTTPS endpoint ID checks for
                 * SNI certificate selection.
                 */
                ProvX509TrustManager.checkEndpointID(requestedHostName, certificate, "HTTPS");
            }
            catch (CertificateException e) {
        return MatchQuality.MISMATCH_SNI;
            }
    }
    // * Prefer RSA certificates with more specific KeyUsage over "multi-use" ones.
    // if ("RSA".equalsIgnoreCase(JsseUtils.getPublicKeyAlgorithm(certificate.getPublicKey())))        {
            boolean[] keyUsage = certificate.getKeyUsage();
            if (ProvAlgorithmChecker.supportsKeyUsage(keyUsage, ProvAlgorithmChecker.KU_DIGITAL_SIGNATURE) &&
                ProvAlgorithmChecker.supportsKeyUsage(keyUsage, ProvAlgorithmChecker.KU_KEY_ENCIPHERMENT))
            {
                return MatchQuality.RSA_MULTI_USE; 
            }
        }
    return MatchQuality.OK
    }

    static public func getRequiredExtendedKeyUsage(forServer: Bool): KeyPurposeId {
    return (if(!provKeyManagerCheckEKU) { null } else { (if(forServer) { KeyPurposeId.id_kp_serverAuth } else { KeyPurposeId.id_kp_clientAuth }) })
    }

    static public func getSuitableKeyTypeForEECert(eeCert: X509Certificate, keyTypes: String, keyTypeLimit: Int64, algorithmConstraints: BCAlgorithmConstraints, forServer: Bool): Int64 {
    let filters: HashMap<String, PublicKeyFilter> = (if(forServer) { FILTERS_SERVER } else { FILTERS_CLIENT })
    let publicKey: PublicKey = eeCert.getPublicKey()
    let keyUsage: Array<Bool> = eeCert.getKeyUsage()
    for (keyTypeIndex in 0..keyTypeLimit) {
        let keyType: String = keyTypes[keyTypeIndex]
        let filter: PublicKeyFilter = filters[keyType]
        if (null != filter && filter.accepts(publicKey, keyUsage, algorithmConstraints)) {
            return keyTypeIndex
        }
    }
    return -1
    }

    static public func isSuitableChain(fipsMode: Bool, helper: JcaJceHelper, chain: Array<X509Certificate>, algorithmConstraints: BCAlgorithmConstraints, forServer: Bool): Bool {
    try        {
            Set<X509Certificate> trustedCerts = Collections.emptySet();
            KeyPurposeId ekuOID = getRequiredExtendedKeyUsage(forServer);
            int kuBit = -1; // i.e. no checks; we handle them in isSuitableEECert

            ProvAlgorithmChecker.checkChain(fipsMode, helper, algorithmConstraints, trustedCerts, chain, ekuOID,
                kuBit);

            return true;
        }
    catch (CertPathValidatorException e)        {
            LOG.log(Level.FINEST, "Certificate chain check failed", e);
            return false;
        }
    }

    static public func isSuitableChainForIssuers(chain: Array<X509Certificate>, uniqueIssuers: HashSet<Principal>): Bool {
    if (TlsUtils.isNullOrEmpty(chain)) {
        return false
    }
    if (null == uniqueIssuers || uniqueIssuers.size == 0) {
        // NOTE: Empty issuers means same as absent issuers, per SunJSSE
            return true;
    }
    let pos: Int64 = chain.size
    while (--pos >= 0)        {
            if (uniqueIssuers.contains(chain[pos].getIssuerX500Principal())) {
        return true
        }
    }
    let eeCert: X509Certificate = chain[0]
    return eeCert.getBasicConstraints() >= 0            && uniqueIssuers.contains(eeCert.getSubjectX500Principal())
    }

    public func compareTo(that: Match): Int64 {
    let thisValid: Bool = this.isValid(), thatValid = that.isValid()
    if (thisValid != thatValid) {
        return (if(thisValid) { -1 } else { 1 })
    }
    if (this.keyTypeIndex != that.keyTypeIndex) {
        return (if(this.keyTypeIndex < that.keyTypeIndex) { -1 } else { 1 })
    }
    return this.quality.compareTo(that.quality)
    }

    public func accepts(publicKey: PublicKey, keyUsage: Array<Bool>, algorithmConstraints: BCAlgorithmConstraints): Bool {
    return appliesTo(publicKey)                && ProvAlgorithmChecker.permitsKeyUsage(publicKey, keyUsage, keyUsageBit, algorithmConstraints)
    }

    public func appliesTo(publicKey: PublicKey): Bool {
    return (null != algorithm && algorithm.equalsIgnoreCase(JsseUtils.getPublicKeyAlgorithm(publicKey)))                || (null != clazz && clazz.isInstance(publicKey))
    }

}