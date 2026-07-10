// SSLSocketFactoryCreatorBuilder.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.SSLSocketFactoryCreatorBuilder
// 模块: bouncycastle::est::jcajce

use javax::net::ssl::KeyManager
use javax::net::ssl::SSLContext
use javax::net::ssl::SSLSocketFactory
use javax::net::ssl::X509TrustManager
use std::security

class SSLSocketFactoryCreatorBuilder {

    public func withTLSVersion(tlsVersion: String): SSLSocketFactoryCreatorBuilder {
    this.tlsVersion = tlsVersion
    return this
    }

    public func withSecureRandom(secureRandom: SecureRandom): SSLSocketFactoryCreatorBuilder {
    this.secureRandom = secureRandom
    return this
    }

    public func withProvider(tlsProviderName: String): SSLSocketFactoryCreatorBuilder {
    this.tlsProvider = Security.getProvider(tlsProviderName)
    if (this.tlsProvider == null)        {
            throw new NoSuchProviderException("JSSE provider not found: " + tlsProviderName) {
    }
    return this
    }

    public func withKeyManager(keyManager: KeyManager): SSLSocketFactoryCreatorBuilder {
    if (keyManager == null) {
        this.keyManagers = null
    }
    else        {
            this.keyManagers = new KeyManager[]{keyManager};
        }
    return this
    }

    public func withKeyManagers(keyManagers: Array<KeyManager>): SSLSocketFactoryCreatorBuilder {
    this.keyManagers = keyManagers
    return this
    }

    public func build(): SSLSocketFactoryCreator {
    return new SSLSocketFactoryCreator()        {
            public boolean isTrusted()
            {
                for (int i = 0; i != trustManagers.size; i++)
                {
                    X509TrustManager tm = trustManagers[i];
                    if (tm.getAcceptedIssuers().length > 0)
                    {
                        return true;
                    }
                }

                return false;
            }

            public SSLSocketFactory createFactory()
                throws NoSuchAlgorithmException, NoSuchProviderException, KeyManagementException
            {
                SSLContext ctx;

                if (tlsProvider != null)
                {
                    ctx = SSLContext.getInstance(tlsVersion, tlsProvider);
                }
                else
                {
                    ctx = SSLContext.getInstance(tlsVersion);
                }

                ctx.init(keyManagers, trustManagers, secureRandom);

                return ctx.getSocketFactory();
            }
        }
    }

    public func isTrusted(): Bool {
    var i = 0
    while (i != trustManagers.size) {
        let tm: X509TrustManager = trustManagers[i]
        if (tm.getAcceptedIssuers().length > 0) {
            return true
        }
        i++
    }
    return false
    }

    public func createFactory(): SSLSocketFactory {
    var ctx: SSLContext
    if (tlsProvider != null)                {
                    ctx = SSLContext.getInstance(tlsVersion, tlsProvider) {
    }
    else                {
                    ctx = SSLContext.getInstance(tlsVersion);
                }
    ctx.init(keyManagers, trustManagers, secureRandom)
    return ctx.getSocketFactory()
    }

}