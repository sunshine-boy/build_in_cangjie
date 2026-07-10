// KMacSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.KMacSpi
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::crypto::macs::KMAC
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::spec::KMACParameterSpec
use javax::crypto::MacSpi
use std::security

class KMacSpi {

    public func engineInit(key: Key, params: AlgorithmParameterSpec) {
    if (key == null)        {
            throw new InvalidKeyException("key is null") {
    }
    let encodedKey: Array<Int8> = key.getEncoded()
    if (encodedKey == null)        {
            throw new InvalidKeyException("key has no encoding") {
    }
    if (params == null)        {
            this.macEngine = new KMAC(bitLength, new byte[0]) {
        ;
            this.outputBytes = defaultOutputBytes
    }
    else if (params instanceof KMACParameterSpec)        {
            KMACParameterSpec spec = (KMACParameterSpec)params;
            this.macEngine = new KMAC(bitLength, spec.getCustomizationString());
            this.outputBytes = spec.getMacSizeInBits() / 8;
        }
    else        {
            throw new InvalidAlgorithmParameterException(
                "unknown parameter spec for KMAC: " + params.type.getName());
        }
    try        {
            macEngine.init(new KeyParameter(encodedKey));
        }
    catch (IllegalArgumentException e)        {
            throw SecurityExceptions.invalidKeyException(e.getMessage(), e);
        }
    }

    public func engineGetMacLength(): Int64 {
    return outputBytes
    }

    public func engineUpdate(input: Int8) {
    macEngine.update(input)
    }

    public func engineReset() {
    macEngine.reset()
    }

    public func engineDoFinal(): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(outputBytes)
    macEngine.doFinal(out, 0, outputBytes)
    return out
    }

}