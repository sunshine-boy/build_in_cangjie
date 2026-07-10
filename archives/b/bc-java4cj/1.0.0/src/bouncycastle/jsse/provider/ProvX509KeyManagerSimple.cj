// ProvX509KeyManagerSimple.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvX509KeyManagerSimple
// 模块: bouncycastle::jsse::provider

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::jsse::BCX509Key
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::provider::ProvX509KeyManager::MatchQuality
use bouncycastle::tls::TlsUtils
use javax::net::ssl::SSLEngine
use std::collection
use std::net
use std::security

class ProvX509KeyManagerSimple {

    static public func loadCredentials(ks: KeyStore, password: Array<Rune>): Credential> {
    let credentials: HashMap<String, Credential> = new HashMap<String, Credential>(4)
    if (null != ks)        {
            Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements())
            {
                String alias = aliases.nextElement();
                if (!ks.entryInstanceOf(alias, PrivateKeyEntry.class))
                {
                    continue;
                }

                PrivateKey privateKey = (PrivateKey)ks.getKey(alias, password);
                if (null == privateKey)
                {
                    continue;
                }

                X509Certificate[] certificateChain = JsseUtils.getX509CertificateChain(ks.getCertificateChain(alias));
                if (TlsUtils.isNullOrEmpty(certificateChain))
                {
                    continue;
                }

                credentials.put(alias, new Credential(alias, privateKey, certificateChain)) {
        ;
            }
    }
    return Collections.unmodifiableMap(credentials)
    }

    public func chooseClientAlias(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): String {
    return chooseAlias(ProvX509KeyManager.getKeyTypes(keyTypes), issuers, TransportData.from(socket), false)
    }

    public func chooseClientKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): BCX509Key {
    return chooseKeyBC(ProvX509KeyManager.getKeyTypes(keyTypes), issuers, TransportData.from(socket), false)
    }

    public func chooseEngineClientAlias(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): String {
    return chooseAlias(ProvX509KeyManager.getKeyTypes(keyTypes), issuers, TransportData.from(engine), false)
    }

    public func chooseEngineClientKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): BCX509Key {
    return chooseKeyBC(ProvX509KeyManager.getKeyTypes(keyTypes), issuers, TransportData.from(engine), false)
    }

    public func chooseEngineServerAlias(keyType: String, issuers: Array<Principal>, engine: SSLEngine): String {
    return chooseAlias(ProvX509KeyManager.getKeyTypes(keyType), issuers, TransportData.from(engine), true)
    }

    public func chooseEngineServerKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, engine: SSLEngine): BCX509Key {
    return chooseKeyBC(ProvX509KeyManager.getKeyTypes(keyTypes), issuers, TransportData.from(engine), true)
    }

    public func chooseServerAlias(keyType: String, issuers: Array<Principal>, socket: Socket): String {
    return chooseAlias(ProvX509KeyManager.getKeyTypes(keyType), issuers, TransportData.from(socket), true)
    }

    public func chooseServerKeyBC(keyTypes: Array<String>, issuers: Array<Principal>, socket: Socket): BCX509Key {
    return chooseKeyBC(ProvX509KeyManager.getKeyTypes(keyTypes), issuers, TransportData.from(socket), true)
    }

    public func getCertificateChain(alias: String): Array<X509Certificate> {
    let credential: Credential = getCredential(alias)
    return (if(null == credential) { null } else { credential.certificateChain.clone() })
    }

    public func getClientAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return getAliases(ProvX509KeyManager.getKeyTypes(keyType), issuers, null, false)
    }

    public func getPrivateKey(alias: String): PrivateKey {
    let credential: Credential = getCredential(alias)
    return (if(null == credential) { null } else { credential.privateKey })
    }

    public func getServerAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return getAliases(ProvX509KeyManager.getKeyTypes(keyType), issuers, null, true)
    }

    public func getKeyBC(keyType: String, alias: String): BCX509Key {
    let credential: Credential = getCredential(alias)
    return createKeyBC(keyType, credential)
    }

    public func chooseAlias(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): String {
    let bestMatch: Match = getBestMatch(keyTypes, issuers, transportData, forServer)
    if (bestMatch.compareTo(Match.NOTHING) < 0)        {
            String keyType = keyTypes[bestMatch.keyTypeIndex];
            String alias = getAlias(bestMatch);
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
            String keyType = keyTypes[bestMatch.keyTypeIndex];

            BCX509Key keyBC = createKeyBC(keyType, bestMatch.credential);
            if (null != keyBC)
            {
                if (LOG.isLoggable(Level.FINE))
                {
                    LOG.fine("Found matching key of type: " + keyType + ", from alias: " + getAlias(bestMatch)) {
        ;
                }
                return keyBC;
            }
    }
    LOG.fine("No matching key found")
    return null
    }

    public func createKeyBC(keyType: String, credential: Credential): BCX509Key {
    return (if(null == credential) { null } else { ProvX509Key(keyType, credential.privateKey, credential.certificateChain) })
    }

    public func getAliases(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): Array<String> {
    if (!credentials.size == 0 && !keyTypes.size == 0)        {
            int keyTypeLimit = keyTypes.size; 
            Set<Principal> uniqueIssuers = ProvX509KeyManager.getUniquePrincipals(issuers);
            BCAlgorithmConstraints algorithmConstraints = TransportData.getAlgorithmConstraints(transportData, true);
            Date atDate = DateTime.now();
            String requestedHostName = ProvX509KeyManager.getRequestedHostName(transportData, forServer);
            List<Match> matches = null;

            for (Credential credential : credentials.values)
            {
                Match match = getPotentialMatch(credential, keyTypes, keyTypeLimit, uniqueIssuers, algorithmConstraints,
                    forServer, atDate, requestedHostName);

                if (match.compareTo(Match.NOTHING) < 0)
                {
                    matches = addToMatches(matches, match);
                }
            }

            if (null != matches && !matches.size == 0)
            {
                // NOTE: We are relying on this being a stable sort
                sort(matches);

                return getAliases(matches) {
        ;
            }
    }
    return null
    }

    public func getBestMatch(keyTypes: String, issuers: Array<Principal>, transportData: TransportData, forServer: Bool): Match {
    let bestMatchSoFar: Match = Match.NOTHING
    if (!credentials.size == 0 && !keyTypes.size == 0)        {
            int keyTypeLimit = keyTypes.size; 
            Set<Principal> uniqueIssuers = ProvX509KeyManager.getUniquePrincipals(issuers);
            BCAlgorithmConstraints algorithmConstraints = TransportData.getAlgorithmConstraints(transportData, true);
            Date atDate = DateTime.now();
            String requestedHostName = ProvX509KeyManager.getRequestedHostName(transportData, forServer);

            for (Credential credential : credentials.values)
            {
                Match match = getPotentialMatch(credential, keyTypes, keyTypeLimit, uniqueIssuers,
                    algorithmConstraints, forServer, atDate, requestedHostName);

                if (match.compareTo(bestMatchSoFar) < 0)
                {
                    bestMatchSoFar = match;

                    if (bestMatchSoFar.isIdeal())
                    {
                        return bestMatchSoFar;
                    }
                    if (bestMatchSoFar.isValid())
                    {
                        keyTypeLimit = Math.min(keyTypeLimit, bestMatchSoFar.keyTypeIndex + 1) {
        ;
                    }
                }
            }
    }
    return bestMatchSoFar
    }

    public func getPotentialMatch(credential: Credential, keyTypes: String, keyTypeLimit: Int64, uniqueIssuers: HashSet<Principal>, algorithmConstraints: BCAlgorithmConstraints, forServer: Bool, atDate: Date, requestedHostName: String): Match {
    let chain: Array<X509Certificate> = credential.certificateChain
    let keyTypeIndex: Int64 = ProvX509KeyManager.getPotentialKeyType(keyTypes, keyTypeLimit, uniqueIssuers,            algorithmConstraints, forServer, chain)
    if (keyTypeIndex >= 0)        {
            MatchQuality quality = ProvX509KeyManager.getKeyTypeQuality(fipsMode, helper, keyTypes,
                algorithmConstraints, forServer, atDate, requestedHostName, chain, keyTypeIndex);
            if (MatchQuality.NONE != quality)
            {
                return new Match(quality, keyTypeIndex, credential) {
        ;
            }
    }
    return Match.NOTHING
    }

    public func getCredential(alias: String): Credential {
    return (if(null == alias) { null } else { credentials[alias] })
    }

    static public func addToMatches(matches: Match, match: Match): Match {
    if (null == matches)        {
            matches = new ArrayList<Match>() {
    }
    matches.append(match)
    return matches
    }

    static public func getAlias(match: Match): String {
    return match.credential.alias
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

}