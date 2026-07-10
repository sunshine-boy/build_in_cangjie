// PrimeCertaintyCalculator.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.PrimeCertaintyCalculator
// 模块: bouncycastle::jcajce::provider::asymmetric::util

class PrimeCertaintyCalculator {

    static public func getDefaultCertainty(keySizeInBits: Int64): Int64 {
    // Based on FIPS 186-4 Table C.1
    (if(able C.1        return keySizeInBits <= 1024) { 80 } else { (96 + 16 * ((keySizeInBits - 1) / 1024)) })
    }

}