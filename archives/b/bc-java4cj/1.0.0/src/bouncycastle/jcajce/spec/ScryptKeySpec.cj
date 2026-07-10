// ScryptKeySpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.ScryptKeySpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class ScryptKeySpec {

    public func getPassword(): Array<Rune> {
    return password
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getCostParameter(): Int64 {
    return costParameter
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func getParallelizationParameter(): Int64 {
    return parallelizationParameter
    }

    public func getKeyLength(): Int64 {
    return keySize
    }

}