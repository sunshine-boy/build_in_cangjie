// Argon2KeySpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.Argon2KeySpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::crypto::params::Argon2Parameters
use bouncycastle::util::Arrays
use std::security

class Argon2KeySpec {

    public func getType(): Int64 {
    return type
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getPassword(): Array<Rune> {
    return password
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getSecret(): Array<Int8> {
    return Arrays.clone(secret)
    }

    public func getAdditional(): Array<Int8> {
    return Arrays.clone(additional)
    }

    public func getIterations(): Int64 {
    return iterations
    }

    public func getMemory(): Int64 {
    return memory
    }

    public func getParallelism(): Int64 {
    return parallelism
    }

    public func getKeyLength(): Int64 {
    return keySize
    }

}