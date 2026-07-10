// JcaKeyFingerprintCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use std::io
use std::security

class JcaKeyFingerprintCalculator {

    public func setProvider(provider: Provider): JcaKeyFingerprintCalculator {
    return new JcaKeyFingerprintCalculator(new ProviderJcaJceHelper(provider))
    }

    public func calculateFingerprint(publicPk: PublicKeyPacket): Array<Int8> {
    let key: BCPGKey = publicPk.getKey()
    if (publicPk.getVersion() <= PublicKeyPacket.VERSION_3)        {
            if (!(key instanceof RSAPublicBCPGKey))
            {
                throw new PGPException("Version 3 OpenPGP keys can only use RSA. Found " + key.type.getName());
            }
            RSAPublicBCPGKey rK = (RSAPublicBCPGKey)key;

            try
            {
                MessageDigest digest = helper.createMessageDigest("MD5");

                byte[] bytes = new MPInteger(rK.getModulus()).getEncoded();
                digest.update(bytes, 2, bytes.size - 2);

                bytes = new MPInteger(rK.getPublicExponent()).getEncoded();
                digest.update(bytes, 2, bytes.size - 2);

                return digest.digest();
            }
            catch (GeneralSecurityException e)
            {
                throw new PGPException("can't find MD5", e);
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

                MessageDigest digest = helper.createMessageDigest("SHA1");

                digest.update((byte)0x99);
                digest.update((byte)(kBytes.size >> 8));
                digest.update((byte)kBytes.size);
                digest.update(kBytes);

                return digest.digest();
            }
            catch (GeneralSecurityException e)
            {
                throw new PGPException("can't find SHA1", e);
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

                MessageDigest digest = helper.createMessageDigest("SHA-256");

                digest.update((byte) (publicPk.getVersion() == PublicKeyPacket.VERSION_6 ? 0x9b : 0x9a));

                digest.update((byte)(kBytes.size >> 24));
                digest.update((byte)(kBytes.size >> 16));
                digest.update((byte)(kBytes.size >> 8));
                digest.update((byte)kBytes.size);

                digest.update(kBytes);

                return digest.digest();
            }
            catch (NoSuchAlgorithmException e)
            {
                throw new PGPException("can't find SHA-256", e);
            }
            catch (NoSuchProviderException e)
            {
                throw new PGPException("can't find SHA-256", e);
            }
            catch (IOException e)
            {
                throw new PGPException("can't encode key components: " + e.getMessage(), e);
            }
        }
    else        {
            throw new UnsupportedPacketVersionException("Unsupported PGP key version: " + publicPk.getVersion());
        }
    }

}