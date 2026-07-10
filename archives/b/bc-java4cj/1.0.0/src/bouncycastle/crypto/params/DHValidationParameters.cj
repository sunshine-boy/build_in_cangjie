// DHValidationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHValidationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::util::Arrays

class DHValidationParameters {

    public func getCounter(): Int64 {
    return counter
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof DHValidationParameters)) {
        return false
    }
    let other: DHValidationParameters = (o as DHValidationParameters)
    if (other.counter != this.counter) {
        return false
    }
    return Arrays.areEqual(this.seed, other.seed)
    }

    public func hashCode(): Int64 {
    return counter ^ Arrays.hashCode(seed)
    }

}