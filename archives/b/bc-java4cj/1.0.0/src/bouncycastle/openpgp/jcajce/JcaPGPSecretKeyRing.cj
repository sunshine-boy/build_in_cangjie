// JcaPGPSecretKeyRing.cj — 自动翻译
// 源: org.bouncycastle.openpgp.jcajce.JcaPGPSecretKeyRing
// 模块: bouncycastle::openpgp::jcajce

use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use std::io

class JcaPGPSecretKeyRing {

    static public func getFingerPrintCalculator(): KeyFingerPrintCalculator {
    return JcaKeyFingerprintCalculator()
    }

}