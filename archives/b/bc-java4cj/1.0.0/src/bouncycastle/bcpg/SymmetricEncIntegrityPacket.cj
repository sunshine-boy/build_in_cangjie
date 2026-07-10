// SymmetricEncIntegrityPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SymmetricEncIntegrityPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class SymmetricEncIntegrityPacket {

    static public func createVersion1Packet(): SymmetricEncIntegrityPacket {
    return SymmetricEncIntegrityPacket()
    }

    static public func createVersion2Packet(algorithm: Int64, aeadAlgorithm: Int64, chunkSize: Int64, salt: Array<Int8>): SymmetricEncIntegrityPacket {
    return SymmetricEncIntegrityPacket(VERSION_2, algorithm, aeadAlgorithm, chunkSize, salt)
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getType(): Int64 {
    return SYM_ENC_INTEGRITY_PRO
    }

    public func encode(bcpgOut: BCPGOutputStream) {
    bcpgOut.write(getVersion())
    if (version == VERSION_2)        {
            bcpgOut.write(cipherAlgorithm);
            bcpgOut.write(aeadAlgorithm);
            bcpgOut.write(chunkSize);
            bcpgOut.write(salt) {
    }
    }

    public func getCipherAlgorithm(): Int64 {
    return cipherAlgorithm
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func getChunkSize(): Int64 {
    return chunkSize
    }

    public func getAAData(): Array<Int8> {
    return createAAData(getVersion(), getCipherAlgorithm(), getAeadAlgorithm(), getChunkSize())
    }

    static public func createAAData(version: Int64, cipherAlgorithm: Int64, aeadAlgorithm: Int64, chunkSize: Int64): Array<Int8> {
    return new byte[]{
            (byte)(0xC0 | PacketTags.SYM_ENC_INTEGRITY_PRO),
            (byte)(version & 0xff),
            (byte)(cipherAlgorithm & 0xff),
            (byte)(aeadAlgorithm & 0xff),
            (byte)(chunkSize & 0xff)
        }
    }

    public func getSalt(): Array<Int8> {
    return Array::copyOf(salt, salt.size)
    }

}