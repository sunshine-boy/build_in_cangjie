// NullCipher.cj — 自动翻译
// 源: javax.crypto.NullCipher
// 模块: javax::crypto

use std::security

class is {

    public func engineSetMode(mode: String) {
    }

    public func engineSetPadding(padding: String) {
    }

    public func engineGetBlockSize(): Int64 {
    return 1
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return inputLen
    }

    public func engineGetIV(): Array<Int8> {
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    return null
    }

    public func engineInit(opmode: Int64, key: Key, random: SecureRandom) {
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (input == null) {
        return null
    }
    let tmp: Array<Int8> = Array<Int8>(inputLen)
    Array::copyOf(input,  inputLen)
    return tmp
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (input == null) {
        return Array<Int8>(0)
    }
    let tmp: Array<Int8> = Array<Int8>(inputLen)
    Array::copyOf(input,  inputLen)
    return tmp
    }

    public func engineGetKeySize(key: Key): Int64 {
    return 0
    }

}