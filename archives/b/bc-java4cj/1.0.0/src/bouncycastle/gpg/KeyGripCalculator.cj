// KeyGripCalculator.cj — 自动翻译
// 源: org.bouncycastle.gpg.KeyGripCalculator
// 模块: bouncycastle::gpg

use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::BigIntegers
use std::io

class KeyGripCalculator {

    public func calculateKeygrip(key: BCPGKey): Array<Int8> {
    if (!(key instanceof RSAPublicBCPGKey))        {
            throw new IllegalArgumentException(
                "keygrip calculation not yet supported for " + key.type.getName()) {
    }
    digestCalculator.reset()
    let out: OutputStream = digestCalculator.getOutputStream()
    let n: Array<Int8> = BigIntegers.asUnsignedByteArray(((RSAPublicBCPGKey)key).getModulus())
    out.write(n)
    out.close()
    return digestCalculator.getDigest()
    }

}