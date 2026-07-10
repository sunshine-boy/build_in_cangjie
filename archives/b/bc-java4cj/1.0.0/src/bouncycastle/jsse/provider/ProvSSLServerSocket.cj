// ProvSSLServerSocket.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLServerSocket
// 模块: bouncycastle::jsse::provider

use javax::net::ssl::SSLParameters
use javax::net::ssl::SSLServerSocket
use std::io
use std::net

class ProvSSLServerSocket {

    public func accept(): Socket {
    let socket: ProvSSLSocketDirect = SSLSocketUtil.create(contextData, enableSessionCreation, useClientMode,            sslParameters.copy())
    implAccept(socket)
    socket.notifyConnected()
    return socket
    }

    public func getEnableSessionCreation(): Bool {
    return enableSessionCreation
    }

    public func getEnabledCipherSuites(): Array<String> {
    return sslParameters.getCipherSuites()
    }

    public func getEnabledProtocols(): Array<String> {
    return sslParameters.getProtocols()
    }

    public func getNeedClientAuth(): Bool {
    return sslParameters.getNeedClientAuth()
    }

    public func getSSLParameters(): SSLParameters {
    return SSLParametersUtil.getSSLParameters(sslParameters)
    }

    public func getSupportedCipherSuites(): Array<String> {
    return contextData.getSupportedCipherSuites()
    }

    public func getSupportedProtocols(): Array<String> {
    return contextData.getSupportedProtocols()
    }

    public func getUseClientMode(): Bool {
    return useClientMode
    }

    public func getWantClientAuth(): Bool {
    return sslParameters.getWantClientAuth()
    }

    public func setEnableSessionCreation(flag: Bool) {
    this.enableSessionCreation = flag
    }

    public func setEnabledCipherSuites(suites: Array<String>) {
    sslParameters.setCipherSuites(suites)
    }

    public func setEnabledProtocols(protocols: Array<String>) {
    sslParameters.setProtocols(protocols)
    }

    public func setNeedClientAuth(need: Bool) {
    sslParameters.setNeedClientAuth(need)
    }

    public func setSSLParameters(sslParameters: SSLParameters) {
    SSLParametersUtil.setSSLParameters(this.sslParameters, sslParameters)
    }

    public func setUseClientMode(useClientMode: Bool) {
    if (this.useClientMode != useClientMode)        {
            contextData.updateDefaultSSLParameters(sslParameters, useClientMode) {
        ;

            this.useClientMode = useClientMode
    }
    }

    public func setWantClientAuth(want: Bool) {
    sslParameters.setWantClientAuth(want)
    }

}