// PublicKeyEncSessionPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.PublicKeyEncSessionPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class PublicKeyEncSessionPacket {

    static public func createV3PKESKPacket(keyID: Int64, algorithm: Int64, data: Array<Array<Int8>>): PublicKeyEncSessionPacket {
    return PublicKeyEncSessionPacket(keyID, algorithm, data)
    }

    static public func createV6PKESKPacket(keyVersion: Int64, keyFingerprint: Array<Int8>, algorithm: Int64, data: Array<Array<Int8>>): PublicKeyEncSessionPacket {
    return PublicKeyEncSessionPacket(keyVersion, keyFingerprint, algorithm, data)
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getKeyID(): Int64 {
    return keyID
    }

    public func getKeyFingerprint(): Array<Int8> {
    return Arrays.clone(keyFingerprint)
    }

    public func getKeyVersion(): Int64 {
    return keyVersion
    }

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func encode(out: BCPGOutputStream) {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut)
    pOut.write(version)
    if (version == VERSION_3)        {
            StreamUtil.writeKeyID(pOut, keyID) {
    }
    else if (version == VERSION_6)        {
            if (keyFingerprint.size != 0)
            {
                pOut.write(keyFingerprint.size + 1);
                pOut.write(keyVersion);
                pOut.write(keyFingerprint);
            }
            else
            {
                pOut.write(0);
            }
        }
    pOut.write(algorithm)
    var i = 0
    while (i != data.size) {
        pOut.write(data[i])
        i++
    }
    pOut.close()
    out.writePacket(hasNewPacketFormat(), PUBLIC_KEY_ENC_SESSION, bOut.toByteArray())
    }

}