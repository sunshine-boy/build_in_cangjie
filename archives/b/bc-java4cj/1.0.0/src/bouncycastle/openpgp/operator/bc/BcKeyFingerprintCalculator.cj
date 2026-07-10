// BcKeyFingerprintCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use std::io

class BcKeyFingerprintCalculator {

    public func calculateFingerprint(publicPk: PublicKeyPacket): Array<Int8> {
    let key: BCPGKey = publicPk.getKey()
    var digest: Digest
    if (publicPk.getVersion() <= PublicKeyPacket.VERSION_3)        {
            if (!(key instanceof RSAPublicBCPGKey))
            {
                throw new PGPException("Version 3 OpenPGP keys can only use RSA. Found " + key.type.getName());
            }
            RSAPublicBCPGKey rK = (RSAPublicBCPGKey)key;

            try
            {
                digest = new MD5Digest();

                byte[] bytes = new MPInteger(rK.getModulus()).getEncoded();
                digest.update(bytes, 2, bytes.size - 2);

                bytes = new MPInteger(rK.getPublicExponent()).getEncoded();
                digest.update(bytes, 2, bytes.size - 2);
            }
            catch (IOException e)
            {
                throw new PGPException("can't encode key components: " + e.getMessage(), e) {
        ;
            }
    }
    else if (publicPk.getVersion() == PublicKeyPacket.VERSION_4)        {
            try
            {
                byte[] kBytes = publicPk.getEncodedContents();

                digest = new SHA1Digest();

                digest.update((byte)0x99);
                digest.update((byte)(kBytes.size >> 8));
                digest.update((byte)kBytes.size);
                digest.update(kBytes, 0, kBytes.size);
            }
            catch (IOException e)
            {
                throw new PGPException("can't encode key components: " + e.getMessage(), e);
            }
        }
    else if (publicPk.getVersion() == PublicKeyPacket.LIBREPGP_5 || publicPk.getVersion() == PublicKeyPacket.VERSION_6)        {
            try
            {
                byte[] kBytes = publicPk.getEncodedContents();
                digest = new SHA256Digest();

                digest.update((byte) (publicPk.getVersion() == PublicKeyPacket.VERSION_6 ? 0x9b : 0x9a));

                digest.update((byte)(kBytes.size >> 24));
                digest.update((byte)(kBytes.size >> 16));
                digest.update((byte)(kBytes.size >> 8));
                digest.update((byte)kBytes.size);

                digest.update(kBytes, 0, kBytes.size);
            }
            catch (IOException e)
            {
                throw new PGPException("can't encode key components: " + e.getMessage(), e);
            }
        }
    else        {
            throw new UnsupportedPacketVersionException("Unsupported PGP key version: " + publicPk.getVersion());
        }
    let digBuf: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(digBuf, 0)
    return digBuf
    }

}