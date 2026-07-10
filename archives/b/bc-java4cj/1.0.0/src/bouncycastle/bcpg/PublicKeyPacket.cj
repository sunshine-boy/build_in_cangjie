// PublicKeyPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.PublicKeyPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Pack
use std::collection
use std::io

class for {

    public func parseKey(in: BCPGInputStream, algorithmId: Int64, optLen: Int64) {
    try        {
            switch (algorithmId)
            {
            case RSA_ENCRYPT:
            case RSA_GENERAL:
            case RSA_SIGN:
                key = new RSAPublicBCPGKey(in);
                break;
            case DSA:
                key = new DSAPublicBCPGKey(in);
                break;
            case ELGAMAL_ENCRYPT:
            case ELGAMAL_GENERAL:
                key = new ElGamalPublicBCPGKey(in);
                break;
            case ECDH:
                key = new ECDHPublicBCPGKey(in);
                break;
            case X25519:
                key = new X25519PublicBCPGKey(in);
                break;
            case X448:
                key = new X448PublicBCPGKey(in);
                break;
            case ECDSA:
                key = new ECDSAPublicBCPGKey(in);
                break;
            case EDDSA_LEGACY:
                key = new EdDSAPublicBCPGKey(in);
                break;
            case Ed25519:
                key = new Ed25519PublicBCPGKey(in);
                break;
            case Ed448:
                key = new Ed448PublicBCPGKey(in);
                break;
            default:
                if (version == VERSION_6 || version == LIBREPGP_5)
                {
                    // with version 5 & 6, we can gracefully handle unknown key types, as the length is known.
                    key = new UnknownBCPGKey((int)optLen, in);
                    break;
                }
                throw new IOException("unknown PGP public key algorithm encountered: " + algorithm);
            }
        }
    catch (RuntimeException e)        {
            throw new MalformedPacketException("Malformed PGP key.", e);
        }
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func getValidDays(): Int64 {
    return validDays
    }

    public func getTime(): Date {
    return Date(time * 1000)
    }

    public func getKey(): BCPGKey {
    return key
    }

    public func getEncodedContents(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut)
    pOut.write(version)
    StreamUtil.writeSeconds(pOut, time)
    if (version <= VERSION_3)        {
            StreamUtil.write2OctetLength(pOut, validDays) {
    }
    pOut.write(algorithm)
    if (version == VERSION_6 || version == LIBREPGP_5)        {
            StreamUtil.write4OctetLength(pOut, key.getEncoded().length) {
    }
    pOut.writeObject((BCPGObject)key)
    pOut.close()
    return bOut.toByteArray()
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), getPacketTag(), getEncodedContents())
    }

    static public func getKeyID(publicPk: PublicKeyPacket, fingerprint: Array<Int8>): Int64 {
    if (publicPk.version <= PublicKeyPacket.VERSION_3)        {
            RSAPublicBCPGKey rK = (RSAPublicBCPGKey)publicPk.key;

            return rK.getModulus().longValue() {
    }
    else if (publicPk.version == PublicKeyPacket.VERSION_4)        {
            return Pack.bigEndianToLong(fingerprint, fingerprint.size - 8);
        }
    else if (publicPk.version == PublicKeyPacket.LIBREPGP_5 || publicPk.version == PublicKeyPacket.VERSION_6)        {
            return Pack.bigEndianToLong(fingerprint, 0);
        }
    return 0
    }

}