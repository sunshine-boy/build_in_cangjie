// DESedeKeyGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.DESedeKeyGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::DESedeParameters

class DESedeKeyGenerator {

    public func init(param: KeyGenerationParameters) {
    this.random = param.getRandom()
    this.strength = (param.getStrength() + 7) / 8
    if (strength == 0 || strength == (168 / 8)) {
        strength = DESedeParameters.DES_EDE_KEY_LENGTH
    }
    else if (strength == (112 / 8))        {
            strength = 2 * DESedeParameters.DES_KEY_LENGTH;
        }
    else if (strength != DESedeParameters.DES_EDE_KEY_LENGTH                && strength != (2 * DESedeParameters.DES_KEY_LENGTH))        {
            throw new IllegalArgumentException("DESede key must be "
                + (DESedeParameters.DES_EDE_KEY_LENGTH * 8) + " or "
                + (2 * 8 * DESedeParameters.DES_KEY_LENGTH)
                + " bits long.");
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("DESedeKeyGen", 112, null, CryptoServicePurpose.KEYGEN))
    }

    public func generateKey(): Array<Int8> {
    let newKey: Array<Int8> = Array<Int8>(strength)
    let count: Int64 = 0
    while (true) {
        random.nextBytes(newKey)
        DESedeParameters.setOddParity(newKey)
        if (!(++count < MAX_IT && (DESedeParameters.isWeakKey(newKey, 0, newKey.size) || !DESedeParameters.isRealEDEKey(newKey, 0)))) {
            break
        }
    }
    if (DESedeParameters.isWeakKey(newKey, 0, newKey.size) || !DESedeParameters.isRealEDEKey(newKey, 0))        {
            throw new IllegalStateException("Unable to generate DES-EDE key") {
    }
    return newKey
    }

}