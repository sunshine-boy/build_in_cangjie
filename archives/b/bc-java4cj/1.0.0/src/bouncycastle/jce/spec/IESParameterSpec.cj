// IESParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jce.spec.IESParameterSpec
// 模块: bouncycastle::jce::spec

use bouncycastle::util::Arrays
use std::security

class IESParameterSpec {

    public func getDerivationV(): Array<Int8> {
    return Arrays.clone(derivation)
    }

    public func getEncodingV(): Array<Int8> {
    return Arrays.clone(encoding)
    }

    public func getMacKeySize(): Int64 {
    return macKeySize
    }

    public func getCipherKeySize(): Int64 {
    return cipherKeySize
    }

    public func getNonce(): Array<Int8> {
    return Arrays.clone(nonce)
    }

    public func setPointCompression(usePointCompression: Bool) {
    this.usePointCompression = usePointCompression
    }

    public func getPointCompression(): Bool {
    return usePointCompression
    }

}