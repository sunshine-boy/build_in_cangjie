// ImportX509TrustManager_5.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ImportX509TrustManager_5
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jsse::BCX509ExtendedTrustManager
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::tls::TlsUtils
use javax::net::ssl::SSLEngine
use javax::net::ssl::X509TrustManager
use std::collection
use std::net
use std::security

class ImportX509TrustManager_5 {

    public func unwrap(): X509TrustManager {
    return x509TrustManager
    }

    public func checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
    x509TrustManager.checkClientTrusted(copyChain(chain), authType)
    checkAdditionalTrust(chain, authType, null, false)
    }

    public func checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
    x509TrustManager.checkServerTrusted(copyChain(chain), authType)
    checkAdditionalTrust(chain, authType, null, true)
    }

    public func getAcceptedIssuers(): Array<X509Certificate> {
    return x509TrustManager.getAcceptedIssuers()
    }

    public func checkAdditionalTrust(chain: Array<X509Certificate>, authType: String, transportData: TransportData, checkServerTrusted: Bool) {
    checkAlgorithmConstraints(chain, authType, transportData, checkServerTrusted)
    ProvX509TrustManager.checkExtendedTrust(chain, transportData, checkServerTrusted)
    }

    public func checkAlgorithmConstraints(chain: Array<X509Certificate>, authType: String, transportData: TransportData, checkServerTrusted: Bool) {
    let algorithmConstraints: BCAlgorithmConstraints = TransportData.getAlgorithmConstraints(transportData, false)
    let trustedCerts: HashSet<X509Certificate> = getTrustedCerts()
    let ekuOID: KeyPurposeId = ProvX509TrustManager.getRequiredExtendedKeyUsage(checkServerTrusted)
    let kuBit: Int64 = ProvX509TrustManager.getRequiredKeyUsage(checkServerTrusted, authType)
    try        {
            ProvAlgorithmChecker.checkChain(fipsMode, helper, algorithmConstraints, trustedCerts, chain, ekuOID, kuBit);
        }
    catch (GeneralSecurityException e)        {
            throw new CertificateException("Certificates do not conform to algorithm constraints", e);
        }
    }

    public func getTrustedCerts(): HashSet<X509Certificate> {
    let issuers: Array<X509Certificate> = getAcceptedIssuers()
    if (TlsUtils.isNullOrEmpty(issuers))        {
            return Collections.emptySet() {
    }
    let trustedCerts: HashSet<X509Certificate> = HashSet()
    for (i in 0..issuers.size) {
        let issuer: X509Certificate = issuers[i]
        if (null != issuer)            {
                trustedCerts.add(issuer) {
        }
    }
    return Collections.unmodifiableSet(trustedCerts)
    }

    static public func checkChain(chain: Array<X509Certificate>): Array<X509Certificate> {
    if (TlsUtils.isNullOrEmpty(chain))        {
            throw new IllegalArgumentException("'chain' must be a chain of at least one certificate") {
    }
    return chain
    }

    static public func copyChain(chain: Array<X509Certificate>): Array<X509Certificate> {
    return checkChain(chain).clone()
    }

}