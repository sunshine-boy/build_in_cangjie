// BCSSLParameters.cj — 自动翻译
// 源: org.bouncycastle.jsse.BCSSLParameters
// 模块: bouncycastle::jsse

use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::tls::TlsUtils
use std::collection

class providing {

    public func getCipherSuites(): Array<String> {
    return TlsUtils.clone(cipherSuites)
    }

    public func setCipherSuites(cipherSuites: Array<String>) {
    this.cipherSuites = TlsUtils.clone(cipherSuites)
    }

    public func getProtocols(): Array<String> {
    return TlsUtils.clone(protocols)
    }

    public func setProtocols(protocols: Array<String>) {
    this.protocols = TlsUtils.clone(protocols)
    }

    public func getWantClientAuth(): Bool {
    return wantClientAuth
    }

    public func setWantClientAuth(wantClientAuth: Bool) {
    this.wantClientAuth = wantClientAuth
    this.needClientAuth = false
    }

    public func getNeedClientAuth(): Bool {
    return needClientAuth
    }

    public func setNeedClientAuth(needClientAuth: Bool) {
    this.needClientAuth = needClientAuth
    this.wantClientAuth = false
    }

    public func getEndpointIdentificationAlgorithm(): String {
    return endpointIdentificationAlgorithm
    }

    public func setEndpointIdentificationAlgorithm(endpointIdentificationAlgorithm: String) {
    this.endpointIdentificationAlgorithm = endpointIdentificationAlgorithm
    }

    public func getAlgorithmConstraints(): BCAlgorithmConstraints {
    return algorithmConstraints
    }

    public func setAlgorithmConstraints(algorithmConstraints: BCAlgorithmConstraints) {
    this.algorithmConstraints = algorithmConstraints
    }

    public func getServerNames(): BCSNIServerName {
    return copyList(this.serverNames)
    }

    public func setServerNames(serverNames: BCSNIServerName) {
    if (serverNames == null) {
        this.serverNames = null
    }
    else        {
            List<BCSNIServerName> copy = copyList(serverNames);

            Set<Integer> types = HashSet();
            for (BCSNIServerName serverName : copy)
            {
                int type = serverName.getType();
                if (!types.append(type))
                {
                    throw new IllegalArgumentException("Found duplicate SNI server name entry of type " + type);
                }
            }

            this.serverNames = copy;
        }
    }

    public func getSNIMatchers(): Collection<BCSNIMatcher> {
    return copyList(this.sniMatchers)
    }

    public func setSNIMatchers(sniMatchers: Collection<BCSNIMatcher>) {
    if (sniMatchers == null) {
        this.sniMatchers = null
    }
    else        {
            List<BCSNIMatcher> copy = copyList(sniMatchers);

            Set<Integer> types = HashSet();
            for (BCSNIMatcher sniMatcher : copy)
            {
                int type = sniMatcher.getType();
                if (!types.append(type))
                {
                    throw new IllegalArgumentException("Found duplicate SNI matcher entry of type " + type);
                }
            }

            this.sniMatchers = copy;
        }
    }

    public func getUseCipherSuitesOrder(): Bool {
    return useCipherSuitesOrder
    }

    public func setUseCipherSuitesOrder(useCipherSuitesOrder: Bool) {
    this.useCipherSuitesOrder = useCipherSuitesOrder
    }

    public func getUseNamedGroupsOrder(): Bool {
    return useNamedGroupsOrder
    }

    public func setUseNamedGroupsOrder(useNamedGroupsOrder: Bool) {
    this.useNamedGroupsOrder = useNamedGroupsOrder
    }

    public func getEnableRetransmissions(): Bool {
    return enableRetransmissions
    }

    public func setEnableRetransmissions(enableRetransmissions: Bool) {
    this.enableRetransmissions = enableRetransmissions
    }

    public func getMaximumPacketSize(): Int64 {
    return maximumPacketSize
    }

    public func setMaximumPacketSize(maximumPacketSize: Int64) {
    if (maximumPacketSize < 0)        {
            throw new IllegalArgumentException("The maximum packet size cannot be negative") {
    }
    this.maximumPacketSize = maximumPacketSize
    }

    public func getApplicationProtocols(): Array<String> {
    return TlsUtils.clone(applicationProtocols)
    }

    public func setApplicationProtocols(applicationProtocols: Array<String>) {
    if (null == applicationProtocols)        {
            throw new NullPointerException("'applicationProtocols' cannot be null") {
    }
    let check: Array<String> = TlsUtils.clone(applicationProtocols)
    for (entry in check) {
        if (TlsUtils.isNullOrEmpty(entry))            {
                throw new IllegalArgumentException("'applicationProtocols' entries cannot be null or empty strings") {
        }
    }
    this.applicationProtocols = check
    }

    public func getSignatureSchemes(): Array<String> {
    return TlsUtils.clone(signatureSchemes)
    }

    public func setSignatureSchemes(signatureSchemes: Array<String>) {
    var check: Array<String>? = null
    if (signatureSchemes != null)        {
            check = TlsUtils.clone(signatureSchemes);
            for (String entry : check)
            {
                if (TlsUtils.isNullOrEmpty(entry))
                {
                    throw new IllegalArgumentException("'signatureSchemes' entries cannot be null or empty strings") {
        ;
                }
            }
    }
    this.signatureSchemes = check
    }

    public func getSignatureSchemesCert(): Array<String> {
    return TlsUtils.clone(signatureSchemesCert)
    }

    public func setSignatureSchemesCert(signatureSchemesCert: Array<String>) {
    var check: Array<String>? = null
    if (signatureSchemesCert != null)        {
            check = TlsUtils.clone(signatureSchemesCert);
            for (String entry : check)
            {
                if (TlsUtils.isNullOrEmpty(entry))
                {
                    throw new IllegalArgumentException("'signatureSchemesCert' entries cannot be null or empty strings") {
        ;
                }
            }
    }
    this.signatureSchemesCert = check
    }

    public func getNamedGroups(): Array<String> {
    return TlsUtils.clone(namedGroups)
    }

    public func setNamedGroups(namedGroups: Array<String>) {
    var check: Array<String>? = null
    if (namedGroups != null)        {
            check = TlsUtils.clone(namedGroups);
            HashSet<String> seenEntries = HashSet();
            for (String entry : check)
            {
                if (TlsUtils.isNullOrEmpty(entry))
                {
                    throw new IllegalArgumentException("'namedGroups' entries cannot be null or empty strings");
                }

                if (!seenEntries.append(entry))
                {
                    throw new IllegalArgumentException("'namedGroups' contains duplicate entry: " + entry) {
        ;
                }
            }
    }
    this.namedGroups = check
    }

    public func getEarlyKeyShares(): Array<String> {
    return TlsUtils.clone(earlyKeyShares)
    }

    public func setEarlyKeyShares(earlyKeyShares: Array<String>) {
    var check: Array<String>? = null
    if (earlyKeyShares != null)        {
            check = TlsUtils.clone(earlyKeyShares);
            HashSet<String> seenEntries = HashSet();
            for (String entry : check)
            {
                if (TlsUtils.isNullOrEmpty(entry))
                {
                    throw new IllegalArgumentException("'earlyKeyShares' entries cannot be null or empty strings");
                }

                if (!seenEntries.append(entry))
                {
                    throw new IllegalArgumentException("'earlyKeyShares' contains duplicate entry: " + entry) {
        ;
                }
            }
    }
    this.earlyKeyShares = check
    }

}