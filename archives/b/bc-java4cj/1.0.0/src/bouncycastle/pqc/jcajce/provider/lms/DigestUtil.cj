// DigestUtil.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.lms.DigestUtil
// 模块: bouncycastle::pqc::jcajce::provider::lms

use bouncycastle::crypto::Digest
use bouncycastle::crypto::Xof

class DigestUtil {

    static public func getDigestResult(digest: Digest): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    if (digest instanceof Xof)        {
            ((Xof)digest).doFinal(hash, 0, hash.size) {
    }
    else        {
            digest.doFinal(hash, 0);
        }
    return hash
    }

}