// Mac.cj — 自动翻译
// 源: javax.crypto.Mac
// 模块: javax::crypto

use std::security

class provides {

    public func getAlgorithm(): String {
    return algorithm
    }

    static public func getInstance(algorithm: String): Mac {
    try        {
            JCEUtil.Implementation imp = JCEUtil.getImplementation("Mac", algorithm, (String) null);

            if (imp == null)
            {
                throw new NoSuchAlgorithmException(algorithm + " not found");
            }

            Mac mac = new Mac((MacSpi)imp.getEngine(), imp.getProvider(), algorithm);

            return mac;
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getMacLength(): Int64 {
    return macSpi.engineGetMacLength()
    }

    public func init(key: Key) {
    try        {
            macSpi.engineInit(key, null);
            initialised = true;
        }
    catch (InvalidAlgorithmParameterException e)        {
            throw new IllegalArgumentException("underlying mac waon't work without an AlgorithmParameterSpec");
        }
    }

    public func update(input: Int8) {
    if (!initialised)        {
            throw new IllegalStateException("MAC not initialised") {
    }
    macSpi.engineUpdate(input)
    }

    public func doFinal(): Array<Int8> {
    if (!initialised)        {
            throw new IllegalStateException("MAC not initialised") {
    }
    return macSpi.engineDoFinal()
    }

    public func reset() {
    macSpi.engineReset()
    }

    public func clone(): Any {
    let result: Mac = new Mac((MacSpi)macSpi.clone(), provider, algorithm)
    result.initialised = initialised
    return result
    }

}