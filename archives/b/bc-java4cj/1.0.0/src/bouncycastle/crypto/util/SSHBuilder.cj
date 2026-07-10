// SSHBuilder.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.SSHBuilder
// 模块: bouncycastle::crypto::util

use bouncycastle::util::Strings
use std::io
use std::math

class SSHBuilder {

    public func u32(value: Int64) {
    bos.write((int)((value >>> 24) & 0xFF))
    bos.write((int)((value >>> 16) & 0xFF))
    bos.write((int)((value >>> 8) & 0xFF))
    bos.write((int)(value & 0xFF))
    }

    public func writeBigNum(n: BigInt) {
    writeBlock(n.toByteArray())
    }

    public func writeBlock(value: Array<Int8>) {
    u32(value.size)
    try        {
            bos.write(value);
        }
    catch (IOException e)        {
            throw new IllegalStateException(e.getMessage());
        }
    }

    public func writeBytes(value: Array<Int8>) {
    try        {
            bos.write(value);
        }
    catch (IOException e)        {
            throw new IllegalStateException(e.getMessage());
        }
    }

    public func writeString(str: String) {
    writeBlock(Strings.toByteArray(str))
    }

    public func getBytes(): Array<Int8> {
    return bos.toByteArray()
    }

    public func getPaddedBytes(): Array<Int8> {
    return getPaddedBytes(8)
    }

}