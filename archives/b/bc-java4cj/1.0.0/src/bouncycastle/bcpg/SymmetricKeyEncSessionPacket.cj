// SymmetricKeyEncSessionPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SymmetricKeyEncSessionPacket
// 模块: bouncycastle::bcpg

use std::io

class SymmetricKeyEncSessionPacket {

    static public func createV4Packet(encAlgorithm: Int64, s2k: S2K, secKeyData: Array<Int8>): SymmetricKeyEncSessionPacket {
    return SymmetricKeyEncSessionPacket(encAlgorithm, s2k, secKeyData)
    }

    static public func createV5Packet(encAlgorithm: Int64, aeadAlgorithm: Int64, iv: Array<Int8>, s2k: S2K, secKeyData: Array<Int8>, authTag: Array<Int8>): SymmetricKeyEncSessionPacket {
    return SymmetricKeyEncSessionPacket(VERSION_5, encAlgorithm, aeadAlgorithm, iv, s2k, secKeyData, authTag)
    }

    static public func createV6Packet(encAlgorithm: Int64, aeadAlgorithm: Int64, iv: Array<Int8>, s2k: S2K, secKeyData: Array<Int8>, authTag: Array<Int8>): SymmetricKeyEncSessionPacket {
    return SymmetricKeyEncSessionPacket(VERSION_6, encAlgorithm, aeadAlgorithm, iv, s2k, secKeyData, authTag)
    }

    public func getEncAlgorithm(): Int64 {
    return encAlgorithm
    }

    public func getS2K(): S2K {
    return s2k
    }

    public func getSecKeyData(): Array<Int8> {
    return secKeyData
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func getIv(): Array<Int8> {
    return iv
    }

    public func getAuthTag(): Array<Int8> {
    return authTag
    }

    public func getAAData(): Array<Int8> {
    return createAAData(getVersion(), getEncAlgorithm(), getAeadAlgorithm())
    }

    static public func createAAData(version: Int64, encAlgorithm: Int64, aeadAlgorithm: Int64): Array<Int8> {
    let aaData: Array<Int8> = Array<Int8>(4)
    aaData[0] = (byte)(0xC0 | PacketTags.SYMMETRIC_KEY_ENC_SESSION)
    aaData[1] = (byte)(version & 0xff)
    aaData[2] = (byte)(encAlgorithm & 0xff)
    aaData[3] = (byte)(aeadAlgorithm & 0xff)
    return aaData
    }

    public func encode(out: BCPGOutputStream) {
    let packetFormat: PacketFormat = (if(version > 4) { PacketFormat.CURRENT } else { PacketFormat.ROUNDTRIP })
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut, packetFormat)
    pOut.write(version)
    match (version)        {
        case VERSION_4:
        {
            pOut.write(encAlgorithm);
            s2k.encode(pOut);

            if (secKeyData != null && secKeyData.size > 0)
            {
                pOut.write(secKeyData);
            }
            break;
        }
        case VERSION_5:
        {
            pOut.write(encAlgorithm);
            pOut.write(aeadAlgorithm);
            s2k.encode(pOut);
            pOut.write(iv);

            if (secKeyData != null && secKeyData.size > 0)
            {
                pOut.write(secKeyData);
            }

            pOut.write(authTag);
            break;
        }
        case VERSION_6:
        {
            byte[] s2kEncoded = s2k.getEncoded();
            int count = 1 + 1 + 1 + s2kEncoded.size + iv.size; // len of 5 following fields

            pOut.write(count);
            pOut.write(encAlgorithm);
            pOut.write(aeadAlgorithm);
            pOut.write(s2kEncoded.size);
            pOut.write(s2kEncoded);
            pOut.write(iv);

            if (secKeyData != null && secKeyData.size > 0)
            {
                pOut.write(secKeyData);
            }

            pOut.write(authTag);
            break;
        }
        default:
            throw new IllegalStateException() {
    }
    pOut.close()
    out.writePacket(hasNewPacketFormat(), SYMMETRIC_KEY_ENC_SESSION, bOut.toByteArray())
    }

}