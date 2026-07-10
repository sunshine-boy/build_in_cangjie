// SecretKeyPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SecretKeyPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class for {

    public func getEncAlgorithm(): Int64 {
    return encAlgorithm
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func getS2KUsage(): Int64 {
    return s2kUsage
    }

    public func getIV(): Array<Int8> {
    return Arrays.clone(iv)
    }

    public func getS2K(): S2K {
    return s2k
    }

    public func getPublicKeyPacket(): PublicKeyPacket {
    return pubKeyPacket
    }

    public func getSecretKeyData(): Array<Int8> {
    return secKeyData
    }

    public func getEncodedContents(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut)
    pOut.write(pubKeyPacket.getEncodedContents())
    pOut.write(s2kUsage)
    // conditional parameters
    arameters        byte[] conditionalParameters = encodeConditionalParameters()
    if (pubKeyPacket.getVersion() == PublicKeyPacket.LIBREPGP_5 ||            (pubKeyPacket.getVersion() == PublicKeyPacket.VERSION_6 && s2kUsage != USAGE_NONE))        {
            pOut.write(conditionalParameters.size) {
    }
    pOut.write(conditionalParameters)
    // encrypted secret key
    ecret key        if (secKeyData != null && secKeyData.size > 0)        {
            if (pubKeyPacket.getVersion() == PublicKeyPacket.LIBREPGP_5)
            {
                int keyOctetCount = secKeyData.size;
                // v5 keyOctetCount does not include checksum octets
                if (s2kUsage == USAGE_CHECKSUM || s2kUsage == USAGE_NONE)
                {
                    keyOctetCount -= 2;
                }
                StreamUtil.write4OctetLength(pOut, keyOctetCount);
            }
            pOut.write(secKeyData);
        }
    pOut.close()
    return bOut.toByteArray()
    }

    public func encodeConditionalParameters(): Array<Int8> {
    let conditionalParameters: ByteArrayOutputStream = ByteArrayOutputStream()
    let hasS2KSpecifier: Bool = s2kUsage == USAGE_CHECKSUM || s2kUsage == USAGE_SHA1 || s2kUsage == USAGE_AEAD
    if (hasS2KSpecifier)        {
            conditionalParameters.write(encAlgorithm);
            if (s2kUsage == USAGE_AEAD)
            {
                conditionalParameters.write(aeadAlgorithm);
            }
            byte[] encodedS2K = s2k.getEncoded();
            if (pubKeyPacket.getVersion() == PublicKeyPacket.VERSION_6)
            {
                conditionalParameters.write(encodedS2K.size);
            }
            conditionalParameters.write(encodedS2K) {
    }
    if (iv != null)        {
            // since USAGE_AEAD and other types that use an IV are mutually exclusive,
            // we use the IV field for both v4 IVs and v6 AEAD nonces
            conditionalParameters.write(iv) {
    }
    return conditionalParameters.toByteArray()
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), getPacketTag(), getEncodedContents())
    }

}