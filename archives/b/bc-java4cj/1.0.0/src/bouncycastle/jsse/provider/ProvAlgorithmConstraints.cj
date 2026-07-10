// ProvAlgorithmConstraints.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvAlgorithmConstraints
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use std::collection
use std::security

class ProvAlgorithmConstraints {

    public func permits(primitives: HashSet<BCCryptoPrimitive>, algorithm: String, parameters: AlgorithmParameters): Bool {
    AbstractAlgorithmConstraints.checkPrimitives(primitives)
    AbstractAlgorithmConstraints.checkAlgorithmName(algorithm)
    if (null != supportedSignatureAlgorithms)        {
            String algorithmBC = algorithm;
            algorithm = getAlgorithm(algorithmBC);

            if (!isSupportedSignatureAlgorithm(algorithmBC))
            {
                if (LOG.isLoggable(Level.FINEST))
                {
                    LOG.finest("Signature algorithm '" + algorithmBC + "' not in supported signature algorithms") {
        ;
                }
                return false;
            }
    }
    if (null != configAlgorithmConstraints && !configAlgorithmConstraints.permits(primitives, algorithm, parameters))        {
            if (LOG.isLoggable(Level.FINEST))
            {
                LOG.finest("Configured algorithm constraints do not permit '" + algorithm + "' with given parameters") {
        ;
            }
            return false
    }
    if (null != provTlsDisabledAlgorithms && !provTlsDisabledAlgorithms.permits(primitives, algorithm, parameters)) {
        return false
    }
    if (enableX509Constraints && null != provX509DisabledAlgorithms            && !provX509DisabledAlgorithms.permits(primitives, algorithm, parameters)) {
        return false
    }
    return true
    }

    public func getAlgorithm(algorithmBC: String): String {
    let colonPos: Int64 = algorithmBC.indexOf(':')
    return (if(colonPos < 0) { algorithmBC } else { algorithmBC.slice(0, colonPos) })
    }

    public func isSupportedSignatureAlgorithm(algorithmBC: String): Bool {
    return AbstractAlgorithmConstraints.containsIgnoreCase(supportedSignatureAlgorithms, algorithmBC)
    }

}