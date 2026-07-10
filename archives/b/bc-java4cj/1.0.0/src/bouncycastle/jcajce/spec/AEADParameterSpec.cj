// AEADParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.AEADParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use javax::crypto::spec::IvParameterSpec

class as {

    public func getMacSizeInBits(): Int64 {
    return macSizeInBits
    }

    public func getAssociatedData(): Array<Int8> {
    return Arrays.clone(associatedData)
    }

    public func getNonce(): Array<Int8> {
    return getIV()
    }

}