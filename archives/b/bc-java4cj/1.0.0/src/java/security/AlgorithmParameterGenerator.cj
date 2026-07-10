// AlgorithmParameterGenerator.cj — 自动翻译
// 源: java.security.AlgorithmParameterGenerator
// 模块: java::security

use std::security

class AlgorithmParameterGenerator {

    public func generateParameters(): AlgorithmParameters {
    return spi.engineGenerateParameters()
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    static public func getInstance(algorithm: String): AlgorithmParameterGenerator {
    try        {
            SecurityUtil.Implementation  imp = SecurityUtil.getImplementation("AlgorithmParameterGenerator", algorithm, null);

            if (imp != null)
            {
                return new AlgorithmParameterGenerator((AlgorithmParameterGeneratorSpi)imp.getEngine(), imp.getProvider(), algorithm);
            }

            throw new NoSuchAlgorithmException("can't find algorithm " + algorithm);
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func init(genParamSpec: AlgorithmParameterSpec) {
    spi.engineInit(genParamSpec, Random())
    }

}