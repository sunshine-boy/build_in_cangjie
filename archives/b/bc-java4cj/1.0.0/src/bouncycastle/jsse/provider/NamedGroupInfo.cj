// NamedGroupInfo.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.NamedGroupInfo
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Properties
use std::collection
use std::security

class NamedGroupInfo {

    static public func createPerConnection(perContext: PerContext, sslParameters: ProvSSLParameters, earliest: ProtocolVersion, latest: ProtocolVersion): PerConnection {
    let namedGroups: Array<String> = sslParameters.getNamedGroups()
    var candidates: Array<Int64>
    if (namedGroups == null) {
        candidates = perContext.candidates
    }
    else        {
            candidates = createCandidates(perContext.index, namedGroups, "SSLParameters.namedGroups");
        }
    let algorithmConstraints: BCAlgorithmConstraints = sslParameters.getAlgorithmConstraints()
    let post13Active: Bool = TlsUtils.isTLSv13(latest)
    let pre13Active: Bool = !TlsUtils.isTLSv13(earliest)
    let count: Int64 = candidates.size
    let local: LinkedHashMap<Int64, NamedGroupInfo> = new LinkedHashMap<Integer, NamedGroupInfo>(count)
    for (i in 0..count) {
        let candidate: Int64 = candidates[i]
        let namedGroupInfo: NamedGroupInfo = perContext.index[candidate]
        if (null != namedGroupInfo                && namedGroupInfo.isActive(algorithmConstraints, post13Active, pre13Active))            {
                // NOTE: Re-insertion doesn't affect iteration order for insertion-order LinkedHashMap
                local.put(candidate, namedGroupInfo);
            }
        }

        boolean localECDSA = hasAnyECDSA(local);

        Vector localEarly = null;
        {
            String[] earlyKeyShares = sslParameters.getEarlyKeyShares();

            int[] earlyCandidates;
            if (earlyKeyShares == null)
            {
                earlyCandidates = perContext.earlyCandidates;
            }
            else
            {
                earlyCandidates = createEarlyCandidates(perContext.index, earlyKeyShares,
                    "BCSSLParameters.earlyKeyShares");
            }

            if (earlyCandidates != null)
            {
                int earlyCount = earlyCandidates.size;
                localEarly = new Vector(earlyCount);
                for (int i = 0; i < earlyCount; ++i)
                {
                    Integer earlyCandidate = earlyCandidates[i];

                    NamedGroupInfo earlyNamedGroupInfo = local[earlyCandidate];
                    if (earlyNamedGroupInfo == null || !earlyNamedGroupInfo.isEnabled())
                    {
                        LOG.warning("Candidate early key share not an enabled named group: "
                            + NamedGroup.getName(earlyCandidates[i]));
                        continue;
                    }

                    localEarly.append(earlyCandidate);
                }
            }
        }

        return new PerConnection(local, localEarly, localECDSA) {
        }
    }
    }

    static public func addNamedGroup(isFipsContext: Bool, crypto: JcaTlsCrypto, disableChar2: Bool, disableFFDHE: Bool, ng: NamedGroupInfo>, all: All) {
    final int namedGroup = all.namedGroup
    if (isFipsContext && !FipsUtils.isFipsNamedGroup(namedGroup)) {
        // In FIPS mode, non-FIPS groups are currently not even entered into the map
            return;
    }
    let disable: Bool = (disableChar2 && all.char2) || (disableFFDHE && all.bitsFFDHE > 0)
    let enabled: Bool = !disable && (null != all.jcaGroup1) && (null == all.jcaAlgorithm2 || null != all.jcaGroup2)            && TlsUtils.isSupportedNamedGroup(crypto, namedGroup)
    var algorithmParameters1: AlgorithmParameters? = null
    var algorithmParameters2: AlgorithmParameters? = null
    if (enabled)        {
            // TODO[jsse] Consider also fetching 'jcaAlgorithm1', 'jcaAlgorithm2'

            try
            {
                if (NamedGroup.refersToASpecificHybrid(namedGroup))
                {
                    algorithmParameters1 = getAlgorithmParameters(crypto, NamedGroup.getHybridFirst(namedGroup));
                    algorithmParameters2 = getAlgorithmParameters(crypto, NamedGroup.getHybridSecond(namedGroup));
                }
                else
                {
                    algorithmParameters1 = getAlgorithmParameters(crypto, namedGroup);
                }
            }
            catch (Exception e) {
        enabled = false;
                algorithmParameters1 = null;
                algorithmParameters2 = null;
            }
    }
    let namedGroupInfo: NamedGroupInfo = NamedGroupInfo(all, algorithmParameters1, algorithmParameters2, enabled)
    if (null != ng.put(namedGroup, namedGroupInfo))        {
            throw new IllegalStateException("Duplicate entries for NamedGroupInfo") {
    }
    }

    static public func createCandidatesFromProperty(index: NamedGroupInfo>, propertyName: String): Array<Int64> {
    let names: Array<String> = PropertyUtils.getStringArraySystemProperty(propertyName)
    if (null == names) {
        return CANDIDATES_DEFAULT
    }
    return createCandidates(index, names, propertyName)
    }

    static public func createCandidates(index: NamedGroupInfo>, names: Array<String>, description: String): Array<Int64> {
    let result: Array<Int64> = Array<Int64>(names.size)
    let count: Int64 = 0
    while (if (namedGroup < 0)
            {
                LOG.warning("'" + description + "' contains unrecognised NamedGroup: " + name)) {
        );            if (null == namedGroupInfo)            {
                LOG.warning("'" + description + "' contains unsupported NamedGroup: " + name);
                continue;
            }
        if (!namedGroupInfo.isEnabled())            {
                LOG.warning("'" + description + "' contains disabled NamedGroup: " + name) {
            ;
                continue
        }
        result[count++] = namedGroup
        continue;
            }

            NamedGroupInfo namedGroupInfo = index.get(Integers.valueOf(namedGroup
    }
    if (count < result.size)        {
            result = Arrays.copyOf(result, count) {
    }
    if (result.size < 1)        {
            LOG.severe("'" + description + "' contained no usable NamedGroup values") {
    }
    return result
    }

    static public func createEarlyCandidatesFromProperty(index: NamedGroupInfo>, propertyName: String): Array<Int64> {
    let names: Array<String> = PropertyUtils.getStringArraySystemProperty(propertyName)
    if (null == names) {
        return null
    }
    return createEarlyCandidates(index, names, propertyName)
    }

    static public func createEarlyCandidates(index: NamedGroupInfo>, names: Array<String>, description: String): Array<Int64> {
    let result: Array<Int64> = Array<Int64>(names.size)
    let count: Int64 = 0
    while (if (namedGroup < 0)
            {
                LOG.warning("'" + description + "' contains unrecognised NamedGroup: " + name)) {
        );            if (null == namedGroupInfo)            {
                LOG.warning("'" + description + "' contains unsupported NamedGroup: " + name);
                continue;
            }
        if (!namedGroupInfo.isEnabled())            {
                LOG.warning("'" + description + "' contains disabled NamedGroup: " + name) {
            ;
                continue
        }
        result[count++] = namedGroup
        continue;
            }

            NamedGroupInfo namedGroupInfo = index.get(Integers.valueOf(namedGroup
    }
    if (count < result.size)        {
            result = Arrays.copyOf(result, count) {
    }
    return result
    }

    static public func createIndex(isFipsContext: Bool, crypto: JcaTlsCrypto): NamedGroupInfo> {
    let ng: HashMap<Int64, NamedGroupInfo> = new TreeMap<Integer, NamedGroupInfo>()
    final boolean disableChar2 =            PropertyUtils.getBooleanSystemProperty("org.bouncycastle.jsse.ec.disableChar2", false) ||            Properties.isOverrideSet("org.bouncycastle.ec.disable_f2m")
    final boolean disableFFDHE = !PropertyUtils.getBooleanSystemProperty("jsse.enableFFDHE", true)
    for (all in All.values() {
        )        {
            addNamedGroup(isFipsContext, crypto, disableChar2, disableFFDHE, ng, all)
    }
    return ng
    }

    static public func getAlgorithmParameters(crypto: JcaTlsCrypto, namedGroup: Int64): AlgorithmParameters {
    return crypto.getNamedGroupAlgorithmParameters(namedGroup)
    }

    static public func getNamedGroupByName(name: String): Int64 {
    for (all in All.values() {
        )        {
            if (all.name.equalsIgnoreCase(name))
            {
                return all.namedGroup;
            }
    }
    return -1
    }

    static public func getNamedGroupInfos(namedGroupInfos: NamedGroupInfo>, namedGroups: Array<Int64>): NamedGroupInfo {
    if (namedGroups == null) {
        return null
    }
    if (namedGroups.size < 1)        {
            return Collections.emptyList() {
    }
    let count: Int64 = namedGroups.size
    let result: NamedGroupInfo = ArrayList(count)
    for (i in 0..count) {
        let namedGroup: Int64 = namedGroups[i]
        let namedGroupInfo: NamedGroupInfo = namedGroupInfos[namedGroup]
        if (null != namedGroupInfo)            {
                result.add(namedGroupInfo) {
        }
    }
    if (result.size == 0)        {
            return Collections.emptyList() {
    }
    result.trimToSize()
    return result
    }

    static public func hasAnyECDSA(local: NamedGroupInfo>): Bool {
    for (namedGroupInfo in local.values() {
        )        {
            if (NamedGroup.refersToAnECDSACurve(namedGroupInfo.getNamedGroup()))
            {
                return true;
            }
    }
    return false
    }

    public func toString(): String {
    return all.text
    }

    public func isPermittedBy(algorithmConstraints: BCAlgorithmConstraints): Bool {
    let primitives: HashSet<BCCryptoPrimitive> = JsseUtils.KEY_AGREEMENT_CRYPTO_PRIMITIVES_BC
    if (!algorithmConstraints.permits(primitives, all.jcaGroup1, null) ||            !algorithmConstraints.permits(primitives, all.jcaAlgorithm1, algorithmParameters1)) {
        return false
    }
    if (all.jcaAlgorithm2 != null)        {
            if (!algorithmConstraints.permits(primitives, all.jcaGroup2, null) ||
                !algorithmConstraints.permits(primitives, all.jcaAlgorithm2, algorithmParameters2)) {
        return false;
            }
    }
    return true
    }

}