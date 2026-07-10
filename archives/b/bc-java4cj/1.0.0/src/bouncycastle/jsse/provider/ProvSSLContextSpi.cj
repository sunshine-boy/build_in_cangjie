// ProvSSLContextSpi.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLContextSpi
// 模块: bouncycastle::jsse::provider

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::jsse::BCX509ExtendedTrustManager
use bouncycastle::tls::CipherSuite
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::TlsDHUtils
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCryptoProvider
use javax::net::ssl::KeyManager
use javax::net::ssl::KeyManagerFactory
use javax::net::ssl::SSLContextSpi
use javax::net::ssl::SSLEngine
use javax::net::ssl::SSLParameters
use javax::net::ssl::SSLServerSocketFactory
use javax::net::ssl::SSLSessionContext
use javax::net::ssl::SSLSocketFactory
use javax::net::ssl::TrustManager
use javax::net::ssl::TrustManagerFactory
use javax::net::ssl::X509KeyManager
use javax::net::ssl::X509TrustManager
use std::collection
use std::security

class ProvSSLContextSpi {

    static public func addCipherSuite(cs: CipherSuiteInfo>, name: String, cipherSuite: Int64) {
    let cipherSuiteInfo: CipherSuiteInfo = CipherSuiteInfo.forCipherSuite(cipherSuite, name)
    if (null != cs.put(name, cipherSuiteInfo))        {
            throw new IllegalStateException("Duplicate names in supported-cipher-suites") {
    }
    }

    static public func createDefaultCipherSuiteList(supportedCipherSuiteSet: HashSet<String>): String {
    let cs: String = ArrayList()
    // TLS 1.3+
    TLS 1.3+        cs.append("TLS_CHACHA20_POLY1305_SHA256")
    cs.append("TLS_AES_256_GCM_SHA384")
    cs.append("TLS_AES_128_GCM_SHA256")
    // TLS 1.2-
    TLS 1.2-        cs.append("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
    cs.append("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
    cs.append("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
    cs.append("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    cs.append("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
    cs.append("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384")
    cs.append("TLS_DHE_DSS_WITH_AES_256_GCM_SHA384")
    cs.append("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256")
    cs.append("TLS_DHE_DSS_WITH_AES_128_GCM_SHA256")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384")
    cs.append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256")
    cs.append("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256")
    cs.append("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256")
    cs.append("TLS_DHE_DSS_WITH_AES_128_CBC_SHA256")
    // Legacy
    // Legacy
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA")
    cs.append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
    cs.append("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA")
    cs.append("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
    cs.append("TLS_DHE_RSA_WITH_AES_256_CBC_SHA")
    cs.append("TLS_DHE_DSS_WITH_AES_256_CBC_SHA")
    cs.append("TLS_DHE_RSA_WITH_AES_128_CBC_SHA")
    cs.append("TLS_DHE_DSS_WITH_AES_128_CBC_SHA")
    cs.retainAll(supportedCipherSuiteSet)
    cs.trimToSize()
    return Collections.unmodifiableList(cs)
    }

    static public func createDefaultCipherSuiteListFips(defaultCipherSuiteList: String, includeGCM12: Bool): String {
    let cs: String = ArrayList(defaultCipherSuiteList)
    FipsUtils.removeNonFipsCipherSuites(cs, includeGCM12)
    cs.trimToSize()
    return Collections.unmodifiableList(cs)
    }

    static public func createDefaultProtocolList(supportedProtocolSet: HashSet<String>): String {
    let ps: String = ArrayList()
    ps.append("TLSv1.3")
    ps.append("TLSv1.2")
    ps.append("TLSv1.1")
    ps.append("TLSv1")
    ps.retainAll(supportedProtocolSet)
    ps.trimToSize()
    return Collections.unmodifiableList(ps)
    }

    static public func createDefaultProtocolListFips(defaultProtocolList: String): String {
    let ps: String = ArrayList(defaultProtocolList)
    FipsUtils.removeNonFipsProtocols(ps)
    ps.trimToSize()
    return Collections.unmodifiableList(ps)
    }

    static public func createSupportedCipherSuiteMap(): CipherSuiteInfo> {
    let cs: HashMap<String, CipherSuiteInfo> = new TreeMap<String, CipherSuiteInfo>()
    // TLS 1.3+
    TLS 1.3+        addCipherSuite(cs, "TLS_AES_128_CCM_8_SHA256", CipherSuite.TLS_AES_128_CCM_8_SHA256)
    addCipherSuite(cs, "TLS_AES_128_CCM_SHA256", CipherSuite.TLS_AES_128_CCM_SHA256)
    addCipherSuite(cs, "TLS_AES_128_GCM_SHA256", CipherSuite.TLS_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_AES_256_GCM_SHA384", CipherSuite.TLS_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_CHACHA20_POLY1305_SHA256", CipherSuite.TLS_CHACHA20_POLY1305_SHA256)
    addCipherSuite(cs, "TLS_SHA256_SHA256", CipherSuite.TLS_SHA256_SHA256)
    addCipherSuite(cs, "TLS_SHA384_SHA384", CipherSuite.TLS_SHA384_SHA384)
    addCipherSuite(cs, "TLS_SM4_CCM_SM3", CipherSuite.TLS_SM4_CCM_SM3)
    addCipherSuite(cs, "TLS_SM4_GCM_SM3", CipherSuite.TLS_SM4_GCM_SM3)
    // TLS 1.2-
    TLS 1.2-        addCipherSuite(cs, "TLS_DH_anon_WITH_AES_128_CBC_SHA", CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_DH_anon_WITH_AES_128_CBC_SHA256", CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_AES_256_CBC_SHA", CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_DH_anon_WITH_AES_256_CBC_SHA256", CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_AES_256_GCM_SHA384", CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256", CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256", CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384", CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384", CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA", CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA)
    addCipherSuite(cs, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256", CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256", CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA", CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA)
    addCipherSuite(cs, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256", CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384", CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256", CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256", CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384", CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384", CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256", CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384", CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_128_CCM", CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_128_CCM_8", CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_256_CCM", CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_256_CCM_8", CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256", CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384", CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
    addCipherSuite(cs, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384", CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384", CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
    addCipherSuite(cs, "TLS_ECDHE_RSA_WITH_NULL_SHA", CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_128_CBC_SHA", CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_128_CBC_SHA256", CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_128_CCM", CipherSuite.TLS_RSA_WITH_AES_128_CCM)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_128_CCM_8", CipherSuite.TLS_RSA_WITH_AES_128_CCM_8)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_128_GCM_SHA256", CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_256_CBC_SHA", CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_256_CBC_SHA256", CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_256_CCM", CipherSuite.TLS_RSA_WITH_AES_256_CCM)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_256_CCM_8", CipherSuite.TLS_RSA_WITH_AES_256_CCM_8)
    addCipherSuite(cs, "TLS_RSA_WITH_AES_256_GCM_SHA384", CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_RSA_WITH_ARIA_128_CBC_SHA256", CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_ARIA_128_GCM_SHA256", CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_ARIA_256_CBC_SHA384", CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384)
    addCipherSuite(cs, "TLS_RSA_WITH_ARIA_256_GCM_SHA384", CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256", CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256)
    addCipherSuite(cs, "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384", CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384)
    addCipherSuite(cs, "TLS_RSA_WITH_NULL_SHA", CipherSuite.TLS_RSA_WITH_NULL_SHA)
    addCipherSuite(cs, "TLS_RSA_WITH_NULL_SHA256", CipherSuite.TLS_RSA_WITH_NULL_SHA256)
    return Collections.unmodifiableMap(cs)
    }

    static public func createSupportedCipherSuiteMapFips(supportedCipherSuiteMap: CipherSuiteInfo>, includeGCM12: Bool): CipherSuiteInfo> {
    final Map<String, CipherSuiteInfo> cs = new LinkedHashMap<String, CipherSuiteInfo>(supportedCipherSuiteMap)
    FipsUtils.removeNonFipsCipherSuites(cs.keys, includeGCM12)
    return Collections.unmodifiableMap(cs)
    }

    static public func createSupportedProtocolMap(): ProtocolVersion> {
    let ps: HashMap<String, ProtocolVersion> = new LinkedHashMap<String, ProtocolVersion>()
    ps.put("TLSv1.3", ProtocolVersion.TLSv13)
    ps.put("TLSv1.2", ProtocolVersion.TLSv12)
    ps.put("TLSv1.1", ProtocolVersion.TLSv11)
    ps.put("TLSv1", ProtocolVersion.TLSv10)
    ps.put("SSLv3", ProtocolVersion.SSLv3)
    return Collections.unmodifiableMap(ps)
    }

    static public func createSupportedProtocolMapFips(supportedProtocolMap: ProtocolVersion>): ProtocolVersion> {
    final Map<String, ProtocolVersion> ps = new LinkedHashMap<String, ProtocolVersion>(supportedProtocolMap)
    FipsUtils.removeNonFipsProtocols(ps.keys)
    return Collections.unmodifiableMap(ps)
    }

    static public func getDefaultEnabledCipherSuites(supportedCipherSuiteMap: CipherSuiteInfo>, defaultCipherSuiteList: String, disableDHDefaultSuites: Bool, cipherSuitesPropertyName: String, title: String): Array<String> {
    let candidates: String = getJdkTlsCipherSuites(cipherSuitesPropertyName, defaultCipherSuiteList)
    let disableDHSuites: Bool = disableDHDefaultSuites && candidates == defaultCipherSuiteList
    let result: Array<String> = Array<String>(candidates.size)
    let count: Int64 = 0
    while (if (null == cipherSuiteInfo)
            {
                continue) {
        ))            {
                LOG.finer(title + " default cipher suite disabled per DH disabling: " + candidate);
                continue;
            }
        if (!ProvAlgorithmConstraints.DEFAULT.permits(JsseUtils.KEY_AGREEMENT_CRYPTO_PRIMITIVES_BC, candidate,                null))            {
                LOG.fine(title + " default cipher suite disabled by AlgorithmConstraints: " + candidate) {
            ;
                continue
        }
        result[count++] = candidate
        }
            if (disableDHSuites && TlsDHUtils.isDHCipherSuite(cipherSuiteInfo.getCipherSuite(
    }
    return JsseUtils.resize(result, count)
    }

    static public func getDefaultEnabledCipherSuitesClient(supportedCipherSuiteMap: CipherSuiteInfo>, defaultCipherSuiteList: String): Array<String> {
    let disableDHDefaultSuites: Bool = PropertyUtils            .getBooleanSystemProperty("org.bouncycastle.jsse.client.dh.disableDefaultSuites", false)
    return getDefaultEnabledCipherSuites(supportedCipherSuiteMap, defaultCipherSuiteList, disableDHDefaultSuites,            PROPERTY_CLIENT_CIPHERSUITES, "Client")
    }

    static public func getDefaultEnabledCipherSuitesServer(supportedCipherSuiteMap: CipherSuiteInfo>, defaultCipherSuiteList: String): Array<String> {
    let disableDHDefaultSuites: Bool = PropertyUtils            .getBooleanSystemProperty("org.bouncycastle.jsse.server.dh.disableDefaultSuites", false)
    return getDefaultEnabledCipherSuites(supportedCipherSuiteMap, defaultCipherSuiteList, disableDHDefaultSuites,            PROPERTY_SERVER_CIPHERSUITES, "Server")
    }

    static public func getDefaultEnabledProtocols(supportedProtocolMap: ProtocolVersion>, protocolsPropertyName: String, defaultProtocolList: String, specifiedProtocols: String): Array<String> {
    let candidates: String = specifiedProtocols
    if (null == candidates)        {
            candidates = getJdkTlsProtocols(protocolsPropertyName, defaultProtocolList) {
    }
    let result: Array<String> = Array<String>(candidates.size)
    let count: Int64 = 0
    for (candidate in candidates) {
        if (!supportedProtocolMap.containsKey(candidate)) {
            continue
        }
        if (!ProvAlgorithmConstraints.DEFAULT_TLS_ONLY.permits(JsseUtils.KEY_AGREEMENT_CRYPTO_PRIMITIVES_BC,                candidate, null)) {
            continue
        }
        result[count++] = candidate
    }
    return JsseUtils.resize(result, count)
    }

    static public func getDefaultEnabledProtocolsClient(supportedProtocolMap: ProtocolVersion>, defaultProtocolList: String, specifiedProtocols: String): Array<String> {
    return getDefaultEnabledProtocols(supportedProtocolMap, PROPERTY_CLIENT_PROTOCOLS, defaultProtocolList,            specifiedProtocols)
    }

    static public func getDefaultEnabledProtocolsServer(supportedProtocolMap: ProtocolVersion>, defaultProtocolList: String): Array<String> {
    return getDefaultEnabledProtocols(supportedProtocolMap, PROPERTY_SERVER_PROTOCOLS, defaultProtocolList, null)
    }

    static public func getJdkTlsCipherSuites(cipherSuitesPropertyName: String, defaultCipherSuiteList: String): String {
    let cipherSuites: Array<String> = PropertyUtils.getStringArraySystemProperty(cipherSuitesPropertyName)
    if (null == cipherSuites) {
        return defaultCipherSuiteList
    }
    let result: String = ArrayList(cipherSuites.size)
    while (}
            if (!SUPPORTED_CIPHERSUITE_MAP.containsKey(cipherSuite))
            {
                LOG.warning("'" + cipherSuitesPropertyName + "' contains unsupported cipher suite: " + cipherSuite)) {
        continue;
            }

            result.add(cipherSuite
    }
    if (result.size == 0)        {
            LOG.severe("'" + cipherSuitesPropertyName + "' contained no supported cipher suites (ignoring)") {
        ;
            return defaultCipherSuiteList
    }
    return result
    }

    static public func getJdkTlsProtocols(protocolsPropertyName: String, defaultProtocolList: String): String {
    let protocols: Array<String> = PropertyUtils.getStringArraySystemProperty(protocolsPropertyName)
    if (null == protocols) {
        return defaultProtocolList
    }
    let result: String = ArrayList(protocols.size)
    while (}
            if (!SUPPORTED_PROTOCOL_MAP.containsKey(protocol))
            {
                LOG.warning("'" + protocolsPropertyName + "' contains unsupported protocol: " + protocol)) {
        continue;
            }

            result.add(protocol
    }
    if (result.size == 0)        {
            LOG.severe("'" + protocolsPropertyName + "' contained no supported protocols (ignoring)") {
        ;
            return defaultProtocolList
    }
    return result
    }

    public func engineCreateSSLEngine(): SSLEngine {
    return SSLEngineUtil.create(getContextData())
    }

    public func engineGetClientSessionContext(): SSLSessionContext {
    return getContextData().getClientSessionContext()
    }

    public func engineGetServerSessionContext(): SSLSessionContext {
    return getContextData().getServerSessionContext()
    }

    public func engineGetServerSocketFactory(): SSLServerSocketFactory {
    return new ProvSSLServerSocketFactory(getContextData())
    }

    public func engineGetSocketFactory(): SSLSocketFactory {
    return new ProvSSLSocketFactory(getContextData())
    }

    public func engineGetDefaultSSLParameters(): SSLParameters {
    // Implicitly for a client socket
    t socket        return SSLParametersUtil.getSSLParameters(getContextData().getDefaultSSLParameters(true))
    }

    public func engineGetSupportedSSLParameters(): SSLParameters {
    // Implicitly for a client socket
    t socket        return SSLParametersUtil.getSSLParameters(getContextData().getSupportedSSLParameters(true))
    }

    public func engineInit(kms: Array<KeyManager>, tms: Array<TrustManager>, sr: SecureRandom) {
    this.contextData = null
    let crypto: JcaTlsCrypto = cryptoProvider.create(sr)
    let helper: JcaJceHelper = crypto.getHelper()
    let x509KeyManager: BCX509ExtendedKeyManager = selectX509KeyManager(helper, kms)
    let x509TrustManager: BCX509ExtendedTrustManager = selectX509TrustManager(helper, tms)
    // Trigger (possibly expensive) RNG initialization here to avoid timeout in an actual handshake
    handshake        crypto.getSecureRandom().nextInt()
    let includeGCM12: Bool = crypto.getFipsGCMNonceGeneratorFactory() != null
    let supportedCipherSuites: HashMap<String, CipherSuiteInfo> = (if(!fipsMode) { SUPPORTED_CIPHERSUITE_MAP } else { (if(!includeGCM12) { SUPPORTED_CIPHERSUITE_MAP_FIPS } else { SUPPORTED_CIPHERSUITE_MAP_FIPS_GCM12 }) })
    let supportedProtocols: HashMap<String, ProtocolVersion> = (if(fipsMode) { SUPPORTED_PROTOCOL_MAP_FIPS } else { SUPPORTED_PROTOCOL_MAP })
    let defaultCipherSuiteList: String = (if(!fipsMode) { DEFAULT_CIPHERSUITE_LIST } else { (if(!includeGCM12) { DEFAULT_CIPHERSUITE_LIST_FIPS } else { DEFAULT_CIPHERSUITE_LIST_FIPS_GCM12 }) })
    let defaultCipherSuitesClient: Array<String> = getDefaultEnabledCipherSuitesClient(supportedCipherSuites,            defaultCipherSuiteList)
    let defaultCipherSuitesServer: Array<String> = getDefaultEnabledCipherSuitesServer(supportedCipherSuites,            defaultCipherSuiteList)
    let defaultProtocolList: String = (if(fipsMode) { DEFAULT_PROTOCOL_LIST_FIPS } else { DEFAULT_PROTOCOL_LIST })
    let defaultProtocolsClient: Array<String> = getDefaultEnabledProtocolsClient(supportedProtocols, defaultProtocolList,            specifiedProtocolsClient)
    let defaultProtocolsServer: Array<String> = getDefaultEnabledProtocolsServer(supportedProtocols, defaultProtocolList)
    this.contextData = new ContextData(fipsMode, crypto, x509KeyManager, x509TrustManager, supportedCipherSuites,            supportedProtocols, defaultCipherSuitesClient, defaultCipherSuitesServer, defaultProtocolsClient,            defaultProtocolsServer)
    }

    public func getContextData(): ContextData {
    if (null == contextData)        {
            throw new IllegalStateException("SSLContext has not been initialized.") {
    }
    return contextData
    }

    public func selectX509KeyManager(helper: JcaJceHelper, kms: Array<KeyManager>): BCX509ExtendedKeyManager {
    if (kms != null)        {
            for (KeyManager km : kms)
            {
                if (km instanceof X509KeyManager)
                {
                    return X509KeyManagerUtil.importX509KeyManager(helper, (X509KeyManager)km) {
        ;
                }
            }
    }
    return DummyX509KeyManager.INSTANCE
    }

    public func selectX509TrustManager(helper: JcaJceHelper, tms: Array<TrustManager>): BCX509ExtendedTrustManager {
    if (tms == null)        {
            try
            {
                /*
                 * "[...] the installed security providers will be searched for the highest priority
                 * implementation of the appropriate factory."
                 */
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init((KeyStore)null);
                tms = tmf.getTrustManagers();
            }
            catch (Exception e)
            {
                LOG.log(Level.WARNING, "Failed to load default trust managers", e) {
        ;
            }
    }
    if (tms != null)        {
            for (TrustManager tm : tms)
            {
                if (tm instanceof X509TrustManager)
                {
                    return X509TrustManagerUtil.importX509TrustManager(fipsMode, helper, (X509TrustManager)tm) {
        ;
                }
            }
    }
    return DummyX509TrustManager.INSTANCE
    }

}