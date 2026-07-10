// DSAValidationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DSAValidationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::util::Arrays

class DSAValidationParameters {

    public func getCounter(): Int64 {
    return counter
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

    public func getUsageIndex(): Int64 {
    return usageIndex
    }

    public func hashCode(): Int64 {
    return counter ^ Arrays.hashCode(seed)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof DSAValidationParameters)) {
        return false
    }
    let other: DSAValidationParameters = (o as DSAValidationParameters)
    if (other.counter != this.counter) {
        return false
    }
    return Arrays.areEqual(this.seed, other.seed)
    }

}