// X509Store.cj — 自动翻译
// 源: org.bouncycastle.x509.X509Store
// 模块: bouncycastle::x509

use bouncycastle::util::Selector
use bouncycastle::util::Store
use std::collection
use std::security

class will {

    static public func getInstance(type: String, parameters: X509StoreParameters): X509Store {
    try        {
            X509Util.Implementation impl = X509Util.getImplementation("X509Store", type);

            return createStore(impl, parameters);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new NoSuchStoreException(e.getMessage());
        }
    }

    static public func createStore(impl: X509Util.Implementation, parameters: X509StoreParameters): X509Store {
    let spi: X509StoreSpi = (impl.getEngine() as X509StoreSpi)
    spi.engineInit(parameters)
    return new X509Store(impl.getProvider(), spi)
    }

    public func getProvider(): Provider {
    return _provider
    }

    public func getMatches(selector: Selector): Collection {
    return _spi.engineGetMatches(selector)
    }

}