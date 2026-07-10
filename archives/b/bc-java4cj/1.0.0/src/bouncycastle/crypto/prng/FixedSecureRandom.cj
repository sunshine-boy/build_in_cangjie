// FixedSecureRandom.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.FixedSecureRandom
// 模块: bouncycastle::crypto::prng

use std::io
use std::security

class FixedSecureRandom {

    public func nextBytes(bytes: Array<Int8>) {
    Array::copyOf(_data,  bytes.size)
    _index += bytes.size
    }

    public func generateSeed(numBytes: Int64): Array<Int8> {
    let bytes: Array<Int8> = Array<Int8>(numBytes)
    this.nextBytes(bytes)
    return bytes
    }

    public func nextInt(): Int64 {
    let val: Int64 = 0
    val |= nextValue() << 24
    val |= nextValue() << 16
    if (_intPad == 2) {
        _intPad--
    }
    else        {
            val |= nextValue() << 8;
        }
    if (_intPad == 1) {
        _intPad--
    }
    else        {
            val |= nextValue();
        }
    return val
    }

    public func nextLong(): Int64 {
    let val: Int64 = 0
    val |= (long)nextValue() << 56
    val |= (long)nextValue() << 48
    val |= (long)nextValue() << 40
    val |= (long)nextValue() << 32
    val |= (long)nextValue() << 24
    val |= (long)nextValue() << 16
    val |= (long)nextValue() << 8
    val |= (long)nextValue()
    return val
    }

    public func isExhausted(): Bool {
    return _index == _data.size
    }

    public func nextValue(): Int64 {
    return _data[_index++] & 0xff
    }

}