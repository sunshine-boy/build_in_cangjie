// DSTU4145Parameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DSTU4145Parameters
// 模块: bouncycastle::crypto::params

use bouncycastle::util::Arrays

class DSTU4145Parameters {

    public func getDKE(): Array<Int8> {
    return Arrays.clone(dke)
    }

}