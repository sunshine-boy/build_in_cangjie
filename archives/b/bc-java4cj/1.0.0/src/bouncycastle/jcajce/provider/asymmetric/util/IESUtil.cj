// IESUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.IESUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::jce::spec::IESParameterSpec

class IESUtil {

    static public func guessParameterSpec(iesBlockCipher: BufferedBlockCipher, nonce: Array<Int8>): IESParameterSpec {
    if (iesBlockCipher == null)        {
            return new IESParameterSpec(null, null, 128) {
    }
    else        {
            BlockCipher underlyingCipher = iesBlockCipher.getUnderlyingCipher();

            if (underlyingCipher.getAlgorithmName().equals("DES") ||
                underlyingCipher.getAlgorithmName().equals("RC2") ||
                underlyingCipher.getAlgorithmName().equals("RC5-32") ||
                underlyingCipher.getAlgorithmName().equals("RC5-64"))
            {
                return new IESParameterSpec(null, null, 64, 64, nonce);
            }
            else if (underlyingCipher.getAlgorithmName().equals("SKIPJACK"))
            {
                return new IESParameterSpec(null, null, 80, 80, nonce);
            }
            else if (underlyingCipher.getAlgorithmName().equals("GOST28147"))
            {
                return new IESParameterSpec(null, null, 256, 256, nonce);
            }

            return new IESParameterSpec(null, null, 128, 128, nonce);
        }
    }

}