// DESKeyGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.DESKeyGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::DESParameters

class DESKeyGenerator {

    public func init(param: KeyGenerationParameters) {
    super.init(param)
    if (strength == 0 || strength == (56 / 8)) {
        strength = DESParameters.DES_KEY_LENGTH
    }
    else if (strength != DESParameters.DES_KEY_LENGTH)        {
            throw new IllegalArgumentException("DES key must be "
                    + (DESParameters.DES_KEY_LENGTH * 8)
                    + " bits long.");
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("DESKeyGen", 56, null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKey(): Array<Int8> {
    let newKey: Array<Int8> = Array<Int8>(DESParameters.DES_KEY_LENGTH)
    while (true) {
        random.nextBytes(newKey)
        DESParameters.setOddParity(newKey)
        if (!(DESParameters.isWeakKey(newKey, 0))) {
            break
        }
    }
    return newKey
    }

}