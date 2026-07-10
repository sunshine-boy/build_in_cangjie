// DefaultESTHttpClientProvider.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.DefaultESTHttpClientProvider
// 模块: bouncycastle::est::jcajce

use bouncycastle::est::ESTClient
use bouncycastle::est::ESTClientProvider
use bouncycastle::est::ESTException
use javax::net::ssl::SSLSocketFactory
use std::collection

class DefaultESTHttpClientProvider {

    public func makeClient(): ESTClient {
    try        {
            SSLSocketFactory socketFactory = socketFactoryCreator.createFactory();
            return new DefaultESTClient(
                new DefaultESTClientSourceProvider(socketFactory, hostNameAuthorizer, timeout, bindingProvider, cipherSuites, absoluteLimit, filterCipherSuites));
        }
    catch (Exception e)        {
            throw new ESTException(e.getMessage(), e.getCause());
        }
    }

    public func isTrusted(): Bool {
    return socketFactoryCreator.isTrusted()
    }

}