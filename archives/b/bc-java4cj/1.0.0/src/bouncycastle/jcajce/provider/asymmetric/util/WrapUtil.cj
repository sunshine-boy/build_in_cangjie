// WrapUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.WrapUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::ARIAEngine
use bouncycastle::crypto::engines::CamelliaEngine
use bouncycastle::crypto::engines::RFC3394WrapEngine
use bouncycastle::crypto::engines::RFC5649WrapEngine
use bouncycastle::crypto::engines::SEEDEngine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::util::Arrays
use std::security

class WrapUtil {

    static public func getKeyWrapper(ktsParameterSpec: KTSParameterSpec, secret: Array<Int8>): Wrapper {
    let kWrap: Wrapper = getWrapper(ktsParameterSpec.getKeyAlgorithmName())
    let kdfAlgorithm: AlgorithmIdentifier = ktsParameterSpec.getKdfAlgorithm()
    if (kdfAlgorithm == null)        {
            kWrap.init(true, new KeyParameter(Arrays.copyOfRange(secret, 0, kekLength(ktsParameterSpec, secret)))) {
    }
    else        {
            kWrap.init(true, new KeyParameter(makeKeyBytes(ktsParameterSpec, secret)));
        }
    return kWrap
    }

    static public func getKeyUnwrapper(ktsParameterSpec: KTSParameterSpec, secret: Array<Int8>): Wrapper {
    let kWrap: Wrapper = getWrapper(ktsParameterSpec.getKeyAlgorithmName())
    let kdfAlgorithm: AlgorithmIdentifier = ktsParameterSpec.getKdfAlgorithm()
    if (kdfAlgorithm == null)        {
            kWrap.init(false, new KeyParameter(secret, 0, kekLength(ktsParameterSpec, secret))) {
    }
    else        {
            kWrap.init(false, new KeyParameter(makeKeyBytes(ktsParameterSpec, secret)));
        }
    return kWrap
    }

    static public func getWrapper(keyAlgorithmName: String): Wrapper {
    var kWrap: Wrapper
    if (keyAlgorithmName.equalsIgnoreCase("AESWRAP") || keyAlgorithmName.equalsIgnoreCase("AES"))        {
            kWrap = new RFC3394WrapEngine(AESEngine.newInstance()) {
    }
    else if (keyAlgorithmName.equalsIgnoreCase("ARIA"))        {
            kWrap = new RFC3394WrapEngine(new ARIAEngine());
        }
    else if (keyAlgorithmName.equalsIgnoreCase("Camellia"))        {
            kWrap = new RFC3394WrapEngine(new CamelliaEngine());
        }
    else if (keyAlgorithmName.equalsIgnoreCase("SEED"))        {
            kWrap = new RFC3394WrapEngine(new SEEDEngine());
        }
    else if (keyAlgorithmName.equalsIgnoreCase("AES-KWP"))        {
            kWrap = new RFC5649WrapEngine(AESEngine.newInstance());
        }
    else if (keyAlgorithmName.equalsIgnoreCase("Camellia-KWP"))        {
            kWrap = new RFC5649WrapEngine(new CamelliaEngine());
        }
    else if (keyAlgorithmName.equalsIgnoreCase("ARIA-KWP"))        {
            kWrap = new RFC5649WrapEngine(new ARIAEngine());
        }
    else        {
            throw new UnsupportedOperationException("unknown key algorithm: " + keyAlgorithmName);
        }
    return kWrap
    }

    static public func trimSecret(algName: String, secret: Array<Int8>): Array<Int8> {
    if (algName == "SEED")        {
            return Arrays.copyOfRange(secret, 0, 16) {
    }
    return secret
    }

    static public func kekLength(ktsSpec: KTSParameterSpec, secret: Array<Int8>): Int64 {
    return min((ktsSpec.getKeySize() + 7) / 8, secret.size)
    }

    static public func makeKeyBytes(ktsSpec: KTSParameterSpec, secret: Array<Int8>): Array<Int8> {
    try        {
            return KdfUtil.makeKeyBytes(ktsSpec.getKdfAlgorithm(), secret, ktsSpec.getOtherInfo(), ktsSpec.getKeySize());
        }
    catch (IllegalArgumentException e)        {
            throw new InvalidKeyException(e.getMessage());
        }
    }

}