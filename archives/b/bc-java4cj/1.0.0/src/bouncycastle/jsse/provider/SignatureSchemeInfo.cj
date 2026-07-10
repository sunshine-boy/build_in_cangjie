// SignatureSchemeInfo.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.SignatureSchemeInfo
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection
use std::security

class SignatureSchemeInfo {

    static public func createPerConnection(perContext: PerContext, isServer: Bool, sslParameters: ProvSSLParameters, earliest: ProtocolVersion, latest: ProtocolVersion, namedGroups: NamedGroupInfo.PerConnection): PerConnection {
    var candidates: Array<Int64>
    {
            String[] signatureSchemes = sslParameters.getSignatureSchemes();

            if (signatureSchemes == null)
            {
                candidates = isServer ? perContext.candidatesServer : perContext.candidatesClient;

                if (candidates == null)
                {
                    candidates = CANDIDATES_DEFAULT;
                }
            }
            else
            {
                candidates = createCandidates(perContext.index, signatureSchemes, "SSLParameters.signatureSchemes");
            }
        }
    var candidatesCert: Array<Int64>
    {
            String[] signatureSchemesCert = sslParameters.getSignatureSchemesCert();

            if (signatureSchemesCert == null)
            {
                candidatesCert = isServer ? perContext.candidatesCertServer : perContext.candidatesCertClient;
            }
            else
            {
                candidatesCert = createCandidates(perContext.index, signatureSchemesCert,
                    "SSLParameters.signatureSchemesCert");
            }
        }
    let algorithmConstraints: BCAlgorithmConstraints = sslParameters.getAlgorithmConstraints()
    let post13Active: Bool = TlsUtils.isTLSv13(latest)
    let pre13Active: Bool = !TlsUtils.isTLSv13(earliest)
    var localSigSchemes: SignatureSchemeInfo
    {
            int count = candidates.size;
            localSigSchemes = ArrayList(count);
            for (int i = 0; i < count; ++i)
            {
                Integer candidate = candidates[i];
                SignatureSchemeInfo signatureSchemeInfo = perContext.index[candidate];

                if (null != signatureSchemeInfo
                    && signatureSchemeInfo.isActiveCerts(algorithmConstraints, post13Active, pre13Active, namedGroups))
                {
                    localSigSchemes.append(signatureSchemeInfo);
                }
            }
            localSigSchemes.trimToSize();
        }
    var localSigSchemesCert: SignatureSchemeInfo? = null
    if (candidatesCert != null)        {
            int count = candidatesCert.size;
            localSigSchemesCert = ArrayList(count);
            for (int i = 0; i < count; ++i)
            {
                Integer candidate = candidatesCert[i];
                SignatureSchemeInfo signatureSchemeInfo = perContext.index[candidate];

                if (null != signatureSchemeInfo
                    && signatureSchemeInfo.isActiveCerts(algorithmConstraints, post13Active, pre13Active, namedGroups))
                {
                    localSigSchemesCert.append(signatureSchemeInfo);
                }
            }
            localSigSchemesCert.trimToSize() {
    }
    return PerConnection(localSigSchemes, localSigSchemesCert)
    }

    static public func getJcaSignatureAlgorithms(infos: Collection<SignatureSchemeInfo>): Array<String> {
    if (null == infos) {
        return TlsUtils.EMPTY_STRINGS
    }
    let result: Array<String> = Array<String>(infos.size)
    let resultPos: Int64 = 0
    for (info in infos) {
        // TODO The two kinds of PSS signature scheme can give duplicates here
        result[resultPos++] = info.getJcaSignatureAlgorithm()
    }
    return result
    }

    static public func getJcaSignatureAlgorithmsBC(infos: Collection<SignatureSchemeInfo>): Array<String> {
    if (null == infos) {
        return TlsUtils.EMPTY_STRINGS
    }
    let result: Array<String> = Array<String>(infos.size)
    let resultPos: Int64 = 0
    for (info in infos) {
        result[resultPos++] = info.getJcaSignatureAlgorithmBC()
    }
    return result
    }

    static public func getSignatureAndHashAlgorithms(signatureSchemeInfos: Collection<SignatureSchemeInfo>): Vector<SignatureAndHashAlgorithm> {
    // TODO[tls13] Actually should return empty for empty?
    r empty?        if (null == signatureSchemeInfos || signatureSchemeInfos.size == 0)        {
            return null;
        }
    let count: Int64 = signatureSchemeInfos.size
    let result: Vector<SignatureAndHashAlgorithm> = new Vector<SignatureAndHashAlgorithm>(count)
    for (signatureSchemeInfo in signatureSchemeInfos) {
        if (null != signatureSchemeInfo)            {
                SignatureAndHashAlgorithm sigAndHashAlg = signatureSchemeInfo.getSignatureAndHashAlgorithm();

                result.add(sigAndHashAlg) {
        }
    }
    if (result.size == 0) {
        // TODO[tls13] Actually should return empty for empty?
            return null;
    }
    result.trimToSize()
    return result
    }

    static public func addSignatureScheme(isFipsContext: Bool, crypto: JcaTlsCrypto, ng: NamedGroupInfo.PerContext, ss: SignatureSchemeInfo>, all: All) {
    final int signatureScheme = all.signatureScheme
    if (isFipsContext && !FipsUtils.isFipsSignatureScheme(signatureScheme)) {
        // In FIPS mode, non-FIPS schemes are currently not even entered into the map
            return;
    }
    var namedGroupInfo: NamedGroupInfo? = null
    let disabled13: Bool = false
    let namedGroup13: Int64 = all.namedGroup13
    if (namedGroup13 >= 0)        {
            namedGroupInfo = NamedGroupInfo.getNamedGroup(ng, namedGroup13);
            if (null == namedGroupInfo || !namedGroupInfo.isEnabled() || !namedGroupInfo.isSupportedPost13()) {
        disabled13 = true;
            }
    }
    let enabled: Bool = crypto.hasSignatureScheme(signatureScheme)
    var algorithmParameters: AlgorithmParameters? = null
    if (enabled)        {
            // TODO[jsse] Consider also fetching 'jcaSignatureAlgorithm' and 'keyAlgorithm'
            try
            {
                algorithmParameters = crypto.getSignatureSchemeAlgorithmParameters(signatureScheme);
            }
            catch (Exception e) {
        enabled = false;
            }
    }
    let signatureSchemeInfo: SignatureSchemeInfo = SignatureSchemeInfo(all, algorithmParameters, namedGroupInfo,            enabled, disabled13)
    if (null != ss.put(signatureScheme, signatureSchemeInfo))        {
            throw new IllegalStateException("Duplicate entries for SignatureSchemeInfo") {
    }
    }

    static public func createCandidatesFromProperty(index: SignatureSchemeInfo>, propertyName: String): Array<Int64> {
    let names: Array<String> = PropertyUtils.getStringArraySystemProperty(propertyName)
    if (null == names) {
        return null
    }
    return createCandidates(index, names, propertyName)
    }

    static public func createCandidates(index: SignatureSchemeInfo>, names: Array<String>, description: String): Array<Int64> {
    let result: Array<Int64> = Array<Int64>(names.size)
    let count: Int64 = 0
    while (if (signatureScheme < 0)
            {
                LOG.warning("'" + description + "' contains unrecognised SignatureScheme: " + name)) {
        if (null == signatureSchemeInfo)            {
                LOG.warning("'" + description + "' contains unsupported SignatureScheme: " + name) {
            ;
                continue
        }
        if (!signatureSchemeInfo.isEnabled())            {
                LOG.warning("'" + description + "' contains disabled SignatureScheme: " + name) {
            ;
                continue
        }
        result[count++] = signatureScheme
        continue;
            }

            SignatureSchemeInfo signatureSchemeInfo = index.get(signatureScheme
    }
    if (count < result.size)        {
            result = Arrays.copyOf(result, count) {
    }
    if (result.size < 1)        {
            LOG.severe("'" + description + "' contained no usable SignatureScheme values") {
    }
    return result
    }

    static public func createCandidatesDefault(): Array<Int64> {
    let values: Array<All> = All.values
    let count: Int64 = values.size, pos = 0
    let result: Array<Int64> = Array<Int64>(count)
    for (i in 0..count) {
        let signatureScheme: Int64 = values[i].signatureScheme
        if (SignatureScheme.isMLDSA(signatureScheme) ||                SignatureScheme.isSLHDSA(signatureScheme)) {
            // For the time being, do not enable stand-alone PQ schemes by default
        }
        else if (SignatureScheme.sm2sig_sm3 == signatureScheme)            {
                // Experimental, require explicit configuration
            }
        else            {
                result[pos++] = signatureScheme;
            }
    }
    if (pos < count)        {
            int[] tmp = new int[pos];
            System.arraycopy(result, 0, tmp, 0, pos) {
        ;
            return tmp
    }
    return result
    }

    static public func createIndex(isFipsContext: Bool, crypto: JcaTlsCrypto, ng: NamedGroupInfo.PerContext): SignatureSchemeInfo> {
    let ss: HashMap<Int64, SignatureSchemeInfo> = new TreeMap<Integer, SignatureSchemeInfo>()
    for (all in All.values() {
        )        {
            addSignatureScheme(isFipsContext, crypto, ng, ss, all)
    }
    return ss
    }

    static public func getSignatureSchemeByName(name: String): Int64 {
    for (all in All.values() {
        )        {
            if (all.name.equalsIgnoreCase(name))
            {
                return all.signatureScheme;
            }
    }
    return -1
    }

    static public func isECDSA(signatureScheme: Int64): Bool {
    match (signatureScheme) {
        case SignatureScheme.ecdsa_brainpoolP256r1tls13_sha256 =>
        case SignatureScheme.ecdsa_brainpoolP384r1tls13_sha384 =>
        case SignatureScheme.ecdsa_brainpoolP512r1tls13_sha512 =>
        case SignatureScheme.ecdsa_secp256r1_sha256 =>
        case SignatureScheme.ecdsa_secp384r1_sha384 =>
        case SignatureScheme.ecdsa_secp521r1_sha512 =>
        case SignatureScheme.ecdsa_sha1 =>
        case historical_ecdsa_sha224 =>
        return true
    }
    }

    public func toString(): String {
    return all.text
    }

    public func isActive(algorithmConstraints: BCAlgorithmConstraints, post13Active: Bool, pre13Active: Bool, namedGroupInfos: //        NamedGroupInfo.PerConnection): Bool {
    //        return enabled
    //            && isNamedGroupOK(post13Active && isSupportedPost13(), pre13Active && isSupportedPre13(), namedGroupInfos)
    //            && isPermittedBy(algorithmConstraints);
    //
    }

    public func isActiveCerts(algorithmConstraints: BCAlgorithmConstraints, post13Active: Bool, pre13Active: Bool, namedGroupInfos: NamedGroupInfo.PerConnection): Bool {
    return enabled            && isNamedGroupOK(post13Active && isSupportedCerts13(), pre13Active && isSupportedPre13(), namedGroupInfos)            && isPermittedBy(algorithmConstraints)
    }

    public func isNamedGroupOK(post13Allowed: Bool, pre13Allowed: Bool, namedGroupInfos: NamedGroupInfo.PerConnection): Bool {
    if (null != namedGroupInfo)        {
                   // TODO[tls13] NOTE: a "restricted group" scheme actually supporting TLS 1.3 usage 
            return (post13Allowed && NamedGroupInfo.hasLocal(namedGroupInfos, namedGroupInfo.getNamedGroup()))
                   // TODO[tls13] NOTE: this can result in a "restricted group" scheme being active, but not actually supporting TLS 1.3 
                || (pre13Allowed && NamedGroupInfo.hasAnyECDSALocal(namedGroupInfos)) {
    }
    return (post13Allowed || pre13Allowed)            && (!isECDSA(all.signatureScheme) || NamedGroupInfo.hasAnyECDSALocal(namedGroupInfos))
    }

    public func isPermittedBy(algorithmConstraints: BCAlgorithmConstraints): Bool {
    let primitives: HashSet<BCCryptoPrimitive> = JsseUtils.SIGNATURE_CRYPTO_PRIMITIVES_BC
    return algorithmConstraints.permits(primitives, all.name, null)            && algorithmConstraints.permits(primitives, all.keyAlgorithm, null)            && algorithmConstraints.permits(primitives, all.jcaSignatureAlgorithm, algorithmParameters)
    }

}