// DHUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.DHUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::crypto::params::DHParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use std::math

class DHUtil {

    static public func generateKeyFingerprint(y: BigInt, dhParams: DHParameters): String {
    return new Fingerprint(                Arrays.concatenate(                    y.toByteArray(),                    dhParams.getP().toByteArray(), dhParams.getG().toByteArray())).toString()
    }

}