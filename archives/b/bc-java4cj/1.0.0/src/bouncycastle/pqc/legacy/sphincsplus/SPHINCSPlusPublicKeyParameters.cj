// SPHINCSPlusPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPublicKeyParameters
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Arrays

class SPHINCSPlusPublicKeyParameters {

    public func getSeed(): Array<Int8> {
    return Arrays.clone(pk.seed)
    }

    public func getRoot(): Array<Int8> {
    return Arrays.clone(pk.root)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(pk.seed, pk.root)
    }

}