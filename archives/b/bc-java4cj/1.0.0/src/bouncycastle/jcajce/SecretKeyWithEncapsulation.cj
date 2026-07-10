// SecretKeyWithEncapsulation.cj — 自动翻译
// 源: org.bouncycastle.jcajce.SecretKeyWithEncapsulation
// 模块: bouncycastle::jcajce

use bouncycastle::util::Arrays
use javax::crypto::SecretKey

class for {

    public func getAlgorithm(): String {
    return secretKey.getAlgorithm()
    }

    public func getFormat(): String {
    return secretKey.getFormat()
    }

    public func getEncoded(): Array<Int8> {
    return secretKey.getEncoded()
    }

    public func getEncapsulation(): Array<Int8> {
    return Arrays.clone(encapsulation)
    }

    public func equals(o: Any): Bool {
    return secretKey == o
    }

    public func hashCode(): Int64 {
    return secretKey.hash()
    }

}