// ProvAlgorithmDecomposer.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvAlgorithmDecomposer
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::CipherSuite
use std::collection

class ProvAlgorithmDecomposer {

    public func decompose(algorithm: String): HashSet<String> {
    if (algorithm.startsWith("TLS_"))        {
            CipherSuiteInfo cipherSuiteInfo = ProvSSLContextSpi.getCipherSuiteInfo(algorithm);

            if (null != cipherSuiteInfo && !CipherSuite.isSCSV(cipherSuiteInfo.getCipherSuite()))
            {
                return enableTLSAlgorithms
                    ?   cipherSuiteInfo.getDecompositionTLS()
                    :   cipherSuiteInfo.getDecompositionX509() {
        ;
            }
    }
    return super.decompose(algorithm)
    }

}