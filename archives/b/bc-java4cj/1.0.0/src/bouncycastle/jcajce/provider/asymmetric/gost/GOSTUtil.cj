// GOSTUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.GOSTUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use std::math

class GOSTUtil {

    static public func generateKeyFingerprint(y: BigInt, dhParams: GOST3410Parameters): String {
    return new Fingerprint(                Arrays.concatenate(                    y.toByteArray(),                    dhParams.getP().toByteArray(), dhParams.getA().toByteArray())).toString()
    }

}