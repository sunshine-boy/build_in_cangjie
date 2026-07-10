// OnePassSignaturePacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.OnePassSignaturePacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class OnePassSignaturePacket {

    public func getVersion(): Int64 {
    return version
    }

    public func getSignatureType(): Int64 {
    return sigType
    }

    public func getKeyAlgorithm(): Int64 {
    return keyAlgorithm
    }

    public func getHashAlgorithm(): Int64 {
    return hashAlgorithm
    }

    public func getKeyID(): Int64 {
    return keyID
    }

    public func getFingerprint(): Array<Int8> {
    return Arrays.clone(fingerprint)
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func isContaining(): Bool {
    return isContaining == 1
    }

    public func encode(out: BCPGOutputStream) {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut)
    pOut.write(version)
    pOut.write(sigType)
    pOut.write(hashAlgorithm)
    pOut.write(keyAlgorithm)
    if (version == VERSION_3)        {
            StreamUtil.writeKeyID(pOut, keyID) {
    }
    else if (version == VERSION_6)        {
            pOut.write(salt.size);
            pOut.write(salt);
            pOut.write(fingerprint);
        }
    pOut.write(isContaining)
    pOut.close()
    out.writePacket(hasNewPacketFormat(), ONE_PASS_SIGNATURE, bOut.toByteArray())
    }

}