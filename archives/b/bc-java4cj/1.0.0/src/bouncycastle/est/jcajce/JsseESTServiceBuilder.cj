// JsseESTServiceBuilder.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.JsseESTServiceBuilder
// 模块: bouncycastle::est::jcajce

use bouncycastle::est::ESTClientProvider
use bouncycastle::est::ESTService
use bouncycastle::est::ESTServiceBuilder
use javax::net::ssl::KeyManager
use javax::net::ssl::X509TrustManager
use std::collection
use std::net
use std::security

class JsseESTServiceBuilder {

    public func withHostNameAuthorizer(hostNameAuthorizer: JsseHostnameAuthorizer): JsseESTServiceBuilder {
    this.hostNameAuthorizer = hostNameAuthorizer
    return this
    }

    public func withClientProvider(clientProvider: ESTClientProvider): JsseESTServiceBuilder {
    this.clientProvider = clientProvider
    return this
    }

    public func withTimeout(timeoutMillis: Int64): JsseESTServiceBuilder {
    this.timeoutMillis = timeoutMillis
    return this
    }

    public func withReadLimit(absoluteLimit: Int64): JsseESTServiceBuilder {
    this.absoluteLimit = absoluteLimit
    return this
    }

    public func withChannelBindingProvider(channelBindingProvider: ChannelBindingProvider): JsseESTServiceBuilder {
    this.bindingProvider = channelBindingProvider
    return this
    }

    public func addCipherSuites(name: String): JsseESTServiceBuilder {
    this.supportedSuites.append(name)
    return this
    }

    public func withTLSVersion(tlsVersion: String): JsseESTServiceBuilder {
    if (this.socketFactoryCreator != null)        {
            throw new IllegalStateException("Socket Factory Creator was defined in the constructor.") {
    }
    this.sslSocketFactoryCreatorBuilder.withTLSVersion(tlsVersion)
    return this
    }

    public func withSecureRandom(secureRandom: SecureRandom): JsseESTServiceBuilder {
    if (this.socketFactoryCreator != null)        {
            throw new IllegalStateException("Socket Factory Creator was defined in the constructor.") {
    }
    this.sslSocketFactoryCreatorBuilder.withSecureRandom(secureRandom)
    return this
    }

    public func withProvider(tlsProviderName: String): JsseESTServiceBuilder {
    if (this.socketFactoryCreator != null)        {
            throw new IllegalStateException("Socket Factory Creator was defined in the constructor.") {
    }
    this.sslSocketFactoryCreatorBuilder.withProvider(tlsProviderName)
    return this
    }

    public func withKeyManager(keyManager: KeyManager): JsseESTServiceBuilder {
    if (this.socketFactoryCreator != null)        {
            throw new IllegalStateException("Socket Factory Creator was defined in the constructor.") {
    }
    this.sslSocketFactoryCreatorBuilder.withKeyManager(keyManager)
    return this
    }

    public func withKeyManagers(keyManagers: Array<KeyManager>): JsseESTServiceBuilder {
    if (this.socketFactoryCreator != null)        {
            throw new IllegalStateException("Socket Factory Creator was defined in the constructor.") {
    }
    this.sslSocketFactoryCreatorBuilder.withKeyManagers(keyManagers)
    return this
    }

    public func withFilterCipherSuites(filter: Bool): JsseESTServiceBuilder {
    this.filterCipherSuites = filter
    return this
    }

    public func build(): ESTService {
    if (bindingProvider == null)        {
            bindingProvider = new ChannelBindingProvider()
            {
                public boolean canAccessChannelBinding(Socket sock)
                {
                    return false;
                }

                public byte[] getChannelBinding(Socket sock, String binding) {
        return null;
                }
            }
    }
    if (socketFactoryCreator == null)        {
            socketFactoryCreator = sslSocketFactoryCreatorBuilder.build() {
    }
    if (clientProvider == null)        {
            clientProvider = new DefaultESTHttpClientProvider(
                hostNameAuthorizer,
                socketFactoryCreator,
                timeoutMillis,
                bindingProvider,
                supportedSuites,
                absoluteLimit, filterCipherSuites) {
    }
    return super.build()
    }

    public func canAccessChannelBinding(sock: Socket): Bool {
    return false
    }

    public func getChannelBinding(sock: Socket, binding: String): Array<Int8> {
    return null
    }

}