// AEADEncDataPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.AEADEncDataPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class AEADEncDataPacket {

    public func getVersion(): Int8 {
    return version
    }

    public func getAlgorithm(): Int8 {
    return algorithm
    }

    public func getAEADAlgorithm(): Int8 {
    return aeadAlgorithm
    }

    public func getChunkSize(): Int64 {
    return chunkSize
    }

    public func getIV(): Array<Int8> {
    return iv
    }

    public func getAAData(): Array<Int8> {
    return createAAData(getVersion(), getAlgorithm(), getAEADAlgorithm(), getChunkSize())
    }

    static public func createAAData(version: Int64, symAlgorithm: Int64, aeadAlgorithm: Int64, chunkSize: Int64): Array<Int8> {
    let aaData: Array<Int8> = Array<Int8>(5)
    aaData[0] = (byte)(0xC0 | PacketTags.AEAD_ENC_DATA)
    aaData[1] = (byte)(version & 0xff)
    aaData[2] = (byte)(symAlgorithm & 0xff)
    aaData[3] = (byte)(aeadAlgorithm & 0xff)
    aaData[4] = (byte)(chunkSize & 0xff)
    return aaData
    }

    public func getType(): Int64 {
    return AEAD_ENC_DATA
    }

    public func encode(pgOut: BCPGOutputStream) {
    pgOut.write(1)
    // version
    pgOut.write(this.getAlgorithm())
    pgOut.write(this.getAEADAlgorithm())
    pgOut.write(this.getChunkSize())
    pgOut.write(iv)
    }

    static public func getIVLength(aeadAlgorithm: Int8): Int64 {
    return AEADUtils.getIVLength(aeadAlgorithm)
    }

}