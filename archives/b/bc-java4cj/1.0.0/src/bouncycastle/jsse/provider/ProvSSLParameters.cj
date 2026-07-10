// ProvSSLParameters.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLParameters
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCApplicationProtocolSelector
use bouncycastle::jsse::BCSNIMatcher
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::tls::TlsUtils
use javax::net::ssl::SSLEngine
use javax::net::ssl::SSLSocket
use std::collection

class ProvSSLParameters {

    public func getCipherSuites(): Array<String> {
    return cipherSuites.clone()
    }

    public func setCipherSuites(cipherSuites: Array<String>) {
    this.cipherSuites = contextData.getSupportedCipherSuites(cipherSuites)
    }

    public func getProtocols(): Array<String> {
    return protocols.clone()
    }

    public func setProtocols(protocols: Array<String>) {
    if (!contextData.isSupportedProtocols(protocols))        {
            throw new IllegalArgumentException("'protocols' cannot be null, or contain unsupported protocols") {
    }
    this.protocols = protocols.clone()
    }

    public func getWantClientAuth(): Bool {
    return wantClientAuth
    }

    public func setWantClientAuth(wantClientAuth: Bool) {
    this.needClientAuth = false
    this.wantClientAuth = wantClientAuth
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
    return copyList(sniServerNames)
    }

    public func setServerNames(serverNames: BCSNIServerName) {
    this.sniServerNames = copyList(serverNames)
    }

    public func getSNIMatchers(): Collection<BCSNIMatcher> {
    return copyList(sniMatchers)
    }

    public func setSNIMatchers(matchers: Collection<BCSNIMatcher>) {
    this.sniMatchers = copyList(matchers)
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
    return applicationProtocols.clone()
    }

    public func setApplicationProtocols(applicationProtocols: Array<String>) {
    this.applicationProtocols = applicationProtocols.clone()
    }

    public func getSignatureSchemes(): Array<String> {
    return TlsUtils.clone(signatureSchemes)
    }

    public func setSignatureSchemes(signatureSchemes: Array<String>) {
    this.signatureSchemes = TlsUtils.clone(signatureSchemes)
    }

    public func getSignatureSchemesCert(): Array<String> {
    return TlsUtils.clone(signatureSchemesCert)
    }

    public func setSignatureSchemesCert(signatureSchemesCert: Array<String>) {
    this.signatureSchemesCert = TlsUtils.clone(signatureSchemesCert)
    }

    public func getNamedGroups(): Array<String> {
    return TlsUtils.clone(namedGroups)
    }

    public func setNamedGroups(namedGroups: Array<String>) {
    this.namedGroups = TlsUtils.clone(namedGroups)
    }

    public func getEarlyKeyShares(): Array<String> {
    return TlsUtils.clone(earlyKeyShares)
    }

    public func setEarlyKeyShares(earlyKeyShares: Array<String>) {
    this.earlyKeyShares = TlsUtils.clone(earlyKeyShares)
    }

    public func getEngineAPSelector(): BCApplicationProtocolSelector<SSLEngine> {
    return engineAPSelector
    }

    public func setEngineAPSelector(engineAPSelector: BCApplicationProtocolSelector<SSLEngine>) {
    this.engineAPSelector = engineAPSelector
    }

    public func getSocketAPSelector(): BCApplicationProtocolSelector<SSLSocket> {
    return socketAPSelector
    }

    public func setSocketAPSelector(socketAPSelector: BCApplicationProtocolSelector<SSLSocket>) {
    this.socketAPSelector = socketAPSelector
    }

    public func getSessionToResume(): ProvSSLSession {
    return sessionToResume
    }

    public func setSessionToResume(sessionToResume: ProvSSLSession) {
    this.sessionToResume = sessionToResume
    }

}