// AlgorithmParameters.cj — 自动翻译
// 源: java.security.AlgorithmParameters
// 模块: java::security

use std::io
use std::security

class AlgorithmParameters {

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getEncoded(): Array<Int8> {
    return spi.engineGetEncoded()
    }

    static public func getInstance(algorithm: String): AlgorithmParameters {
    try        {
            SecurityUtil.Implementation  imp = SecurityUtil.getImplementation("AlgorithmParameters", algorithm, null);

            if (imp != null)
            {
                return new AlgorithmParameters((AlgorithmParametersSpi)imp.getEngine(), imp.getProvider(), algorithm);
            }

            throw new NoSuchAlgorithmException("can't find algorithm " + algorithm);
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    return spi.engineGetParameterSpec(paramSpec)
    }

    public func getProvider(): Provider {
    return provider
    }

    public func init(paramSpec: AlgorithmParameterSpec) {
    spi.engineInit(paramSpec)
    }

    public func toString(): String {
    return spi.engineToString()
    }

}