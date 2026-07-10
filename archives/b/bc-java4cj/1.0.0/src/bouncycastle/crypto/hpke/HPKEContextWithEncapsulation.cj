// HPKEContextWithEncapsulation.cj — 自动翻译
// 源: org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation
// 模块: bouncycastle::crypto::hpke

use bouncycastle::util::Arrays

class HPKEContextWithEncapsulation {

    public func getEncapsulation(): Array<Int8> {
    return Arrays.clone(encapsulation)
    }

}