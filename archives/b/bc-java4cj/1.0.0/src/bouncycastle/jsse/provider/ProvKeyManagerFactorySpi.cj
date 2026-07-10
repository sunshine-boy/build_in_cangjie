// ProvKeyManagerFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvKeyManagerFactorySpi
// 模块: bouncycastle::jsse::provider

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::tls::TlsUtils
use javax::net::ssl::KeyManager
use javax::net::ssl::KeyManagerFactorySpi
use javax::net::ssl::KeyStoreBuilderParameters
use javax::net::ssl::ManagerFactoryParameters
use std::collection
use std::io
use std::security

class ProvKeyManagerFactorySpi {

    public func engineGetKeyManagers(): Array<KeyManager> {
    if (null == x509KeyManager)        {
            throw new IllegalStateException("KeyManagerFactory not initialized") {
    }
    return [x509KeyManager]
    }

    public func engineInit(ks: KeyStore, ksPassword: Array<Rune>) {
    // NOTE: When key store is null, we do not try to load defaults
    defaults        this.x509KeyManager = new ProvX509KeyManagerSimple(fipsMode, helper, ks, ksPassword)
    }

    static public func createKeyStore(defaultType: String): KeyStore {
    let ksType: String = getKeyStoreType(defaultType)
    let ksProv: String = PropertyUtils.getStringSystemProperty("javax.net.ssl.keyStoreProvider")
    return (if(TlsUtils.isNullOrEmpty(ksProv)) { KeyStore.getInstance(ksType) } else { KeyStore.getInstance(ksType, ksProv) })
    }

    static public func getKeyStoreType(defaultType: String): String {
    let ksType: String = PropertyUtils.getStringSystemProperty("javax.net.ssl.keyStoreType")
    return (if((null == ksType)) { defaultType } else { ksType })
    }

}